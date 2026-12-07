// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Checks how representative SAN shapes consume the shared per-attempt query
 * budget, and how resource rejection is reported without one message per name.
 * Clients are deterministic and do no DNS work.
 */
public class CAASanBudgetTest {
    private static final Duration TOTAL_TIMEOUT = Duration.ofSeconds(30);
    private static final Duration QUERY_TIMEOUT = Duration.ofSeconds(5);
    private static final List<Integer> SIZES = List.of(1, 32, 64, 128);

    @Test
    void directGrantsCostOneLookupPerName() {
        for (int size : SIZES) {
            List<CAARequest.CertificateName> names = TestCAASanProfile.directNames(size, "direct.test.");
            Set<DNSDomainName> grants = new HashSet<>();
            for (CAARequest.CertificateName name : names) {
                grants.add(name.baseName());
            }
            assertScenario(names, grants, size, CAADecision.Outcome.ALLOW);
        }
    }

    @Test
    void sharedParentCostsOneLookupPerNamePlusParent() {
        for (int size : SIZES) {
            assertScenario(TestCAASanProfile.sharedNames(size),
                    Set.of(TestCAASanProfile.domain("shared.test.")),
                    size + 1, CAADecision.Outcome.ALLOW);
        }
    }

    @Test
    void separateParentsWithSharedTldCostTwoPerNamePlusTld() {
        for (int size : SIZES) {
            assertScenario(TestCAASanProfile.unrelatedNames(size),
                    Set.of(), 2 * size + 1, CAADecision.Outcome.ALLOW);
        }
    }

    @Test
    void deeperSeparateParentsCostThreePerNamePlusTld() {
        for (int size : SIZES) {
            assertScenario(TestCAASanProfile.deepUnrelatedNames(size),
                    Set.of(), 3 * size + 1, CAADecision.Outcome.ALLOW);
        }
    }

    @Test
    void separateTldsCostThreeLookupsPerName() {
        for (int size : SIZES) {
            assertScenario(TestCAASanProfile.unrelatedNamesAcrossTlds(size),
                    Set.of(), 3 * size, CAADecision.Outcome.ALLOW);
        }
    }

    @Test
    void wildcardAndBaseNamePairsReuseOneObservation() {
        for (int size : List.of(1, 16, 32, 64)) {
            List<CAARequest.CertificateName> names =
                    TestCAASanProfile.wildcardPairs(size, "wild.test.");
            Set<DNSDomainName> grants = new HashSet<>();
            for (CAARequest.CertificateName name : names) {
                grants.add(name.baseName());
            }
            assertScenario(names, grants, size, CAADecision.Outcome.ALLOW);
        }
    }

    @Test
    void defaultQueryLimitCoversMeasuredLargeSanShapes() {
        assertDefaultAllows(TestCAASanProfile.sharedNames(128),
                Set.of(TestCAASanProfile.domain("shared.test.")), 129);
        assertDefaultAllows(TestCAASanProfile.unrelatedNames(128), Set.of(), 257);
        assertDefaultAllows(TestCAASanProfile.deepUnrelatedNames(128), Set.of(), 385);
        assertDefaultAllows(TestCAASanProfile.unrelatedNamesAcrossTlds(128), Set.of(), 384);
    }

    @Test
    void lowerConfiguredQueryLimitStillStopsOrdinaryLargeSanShapes() {
        assertQueryLimitRejected(TestCAASanProfile.sharedNames(128),
                Set.of(TestCAASanProfile.domain("shared.test.")));
        assertQueryLimitRejected(TestCAASanProfile.unrelatedNames(128), Set.of());
    }

    /** The 128-name unrelated-parent model needs 257 queries, so 256 must reject. */
    @Test
    void unrelatedNamesRequireExactly257Queries() {
        assertExactQueryBoundary(TestCAASanProfile.unrelatedNames(128), 257);
    }

    /** The deeper model needs 385 queries, so 384 must reject. */
    @Test
    void deepUnrelatedNamesRequireExactly385Queries() {
        assertExactQueryBoundary(TestCAASanProfile.deepUnrelatedNames(128), 385);
    }

    /** Rejected reservations must not inflate usage or change the exhausted allowance. */
    @Test
    void queryReservationsStayAtTheCapAfterRepeatedRejections() throws Exception {
        DefaultCAAValidator.Budget budget = new DefaultCAAValidator.Budget(limits(1), () -> 0L);
        budget.reserveQuery();
        for (int i = 0; i < 4; i++) {
            assertEquals(DNSLookupException.Reason.LIMIT_EXCEEDED,
                    assertThrows(DNSLookupException.class, budget::reserveQuery).failure().reason());
            assertEquals(1, budget.queriesUsed());
        }
    }

    /** One exhausted attempt retains every name's error but emits a single limit summary. */
    @Test
    void queryExhaustionLogsOnceAcrossAllRemainingNames() {
        try (LimitLogs logs = new LimitLogs()) {
            TestCAASanProfile.Result result = TestCAASanProfile.run(
                    TestCAASanProfile.unrelatedNames(128), Set.of(), limits(1), 0);

            assertEquals(1, result.queries());
            assertEquals(128, result.decision().names().size());
            assertTrue(result.decision().names().stream()
                    .allMatch(name -> name.outcome() == CAADecision.Outcome.ERROR));
            assertEquals(1, logs.messages.size());
            String message = logs.messages.get(0);
            assertTrue(message.contains("limit=QUERY_BUDGET"));
            assertTrue(message.contains("names=128"));
            assertTrue(message.contains("cachedCandidates=1"));
            assertTrue(message.contains("queriesReserved=1/1"));
        }
    }

    /** Adapter resource rejection must not be reported as the engine's query allowance being exhausted. */
    @Test
    void adapterLimitsAreClassifiedWithoutLoggingRawDiagnostics() {
        for (int maxQueries : List.of(1, 512)) {
            try (LimitLogs logs = new LimitLogs();
                    DefaultCAAValidator validator = new DefaultCAAValidator(grantClient(() -> {
                        throw DefaultCAAValidator.failure(DNSLookupException.Reason.LIMIT_EXCEEDED,
                                "private resolver diagnostic");
                    }), new CAAPolicy(Set.of(TestCAASanProfile.ISSUER), limits(maxQueries)))) {
                CAADecision result = validator.validate(new CAARequest(TestCAASanProfile.sharedNames(32), Map.of()));

                assertEquals(CAADecision.Outcome.ERROR, result.outcome());
                assertEquals(32, result.names().size());
                assertEquals(1, logs.messages.size());
                String message = logs.messages.get(0);
                // Preserve the first adapter rejection even if a later name
                // also exhausts the engine's query allowance.
                assertTrue(message.contains("limit=DNS_ADAPTER"));
                assertTrue(message.contains("queriesReserved=" + Math.min(32, maxQueries) + "/" + maxQueries));
                assertFalse(message.contains("private resolver diagnostic"));
                assertFalse(message.contains("shared.test"));
            }
        }
    }

    /** A saturated validator reports capacity once, with no DNS reservations for the rejected request. */
    @Test
    @Timeout(15)
    void admissionRejectionLogsOnceWithoutChargingQueries() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        ExecutorService workers = Executors.newSingleThreadExecutor();
        CAAPolicy policy = new CAAPolicy(Set.of(TestCAASanProfile.ISSUER),
                new CAAPolicy.Limits(TOTAL_TIMEOUT, QUERY_TIMEOUT, 128, 1));
        try (LimitLogs logs = new LimitLogs();
                DefaultCAAValidator validator = new DefaultCAAValidator(grantClient(() -> {
            entered.countDown();
            try {
                assertTrue(release.await(5, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw DefaultCAAValidator.failure(DNSLookupException.Reason.CANCELLED, "Fixture interrupted");
            }
        }), policy)) {
            CAARequest request = new CAARequest(List.of(TestCAASanProfile.name("one.test.")), Map.of());
            Future<CAADecision> active = workers.submit(() -> validator.validate(request));
            try {
                assertTrue(entered.await(3, TimeUnit.SECONDS));
                CAADecision rejected = validator.validate(
                        new CAARequest(TestCAASanProfile.sharedNames(128), Map.of()));

                assertEquals(128, rejected.names().size());
                assertTrue(rejected.names().stream().allMatch(name -> name.outcome() == CAADecision.Outcome.ERROR));
                assertEquals(1, logs.messages.size());
                assertTrue(logs.messages.get(0).contains("limit=VALIDATION_CAPACITY"));
                assertTrue(logs.messages.get(0).contains("queriesReserved=0/128"));
                assertTrue(logs.messages.get(0).contains("maxConcurrentChecks=1"));
            } finally {
                release.countDown();
            }
            assertEquals(CAADecision.Outcome.ALLOW, active.get(3, TimeUnit.SECONDS).outcome());
            assertEquals(CAADecision.Outcome.ALLOW, validator.validate(request).outcome());
            assertEquals(1, logs.messages.size(), "Successful recovery must not add a limit message");
        } finally {
            release.countDown();
            workers.shutdownNow();
            assertTrue(workers.awaitTermination(3, TimeUnit.SECONDS));
        }
    }

    @FunctionalInterface
    private interface LookupAction {
        void run() throws DNSLookupException;
    }

    private static CAADNSClient grantClient(LookupAction action) {
        return new CAADNSClient() {
            @Override
            public LookupResult resolveCaa(DNSDomainName candidate, LookupBudget budget) throws DNSLookupException {
                budget.reserveQuery();
                action.run();
                CAARecord record = new CAARecord(candidate, 60, 0, "issue",
                        TestCAASanProfile.ISSUER.getBytes(StandardCharsets.US_ASCII));
                ResponseObservation observation = new ResponseObservation(
                        "fixture", candidate, 0, false, "fixture", Optional.empty());
                return new LookupResult(candidate, LookupKind.RRSET, List.of(record),
                        ValidationStatus.UNCLASSIFIED, List.of(observation));
            }

            @Override
            public void close() {}
        };
    }

    /** Captures this test thread's JUL messages and restores the handler and logger level. */
    private static final class LimitLogs extends Handler implements AutoCloseable {
        private final java.util.logging.Logger logger =
                java.util.logging.Logger.getLogger(DefaultCAAValidator.class.getName());
        private final Level previousLevel = logger.getLevel();
        private final long threadID = Thread.currentThread().threadId();
        private final List<String> messages = new CopyOnWriteArrayList<>();

        private LimitLogs() {
            logger.addHandler(this);
            logger.setLevel(Level.INFO);
        }

        @Override
        public void publish(LogRecord record) {
            if (record.getLongThreadID() == threadID
                    && record.getMessage().startsWith("CAA limit exhausted:")) {
                messages.add(record.getMessage());
            }
        }

        @Override
        public void flush() {}

        @Override
        public void close() {
            logger.removeHandler(this);
            logger.setLevel(previousLevel);
        }
    }

    private static void assertDefaultAllows(List<CAARequest.CertificateName> names,
            Set<DNSDomainName> grants, int expectedQueries) {
        // Measure the default query allowance without qualifying the real
        // submission deadline or coupling this count assertion to CI speed.
        TestCAASanProfile.Result result = TestCAASanProfile.run(
                names, grants, limits(CAAPolicy.DEFAULT_LIMITS.maxQueries()), 0);

        assertEquals(CAADecision.Outcome.ALLOW, result.decision().outcome());
        assertEquals(expectedQueries, result.queries());
    }

    private static void assertExactQueryBoundary(List<CAARequest.CertificateName> names, int requiredQueries) {
        TestCAASanProfile.Result rejected = TestCAASanProfile.run(
                names, Set.of(), limits(requiredQueries - 1), 0);
        assertEquals(CAADecision.Outcome.ERROR, rejected.decision().outcome());
        assertEquals(requiredQueries - 1, rejected.queries());
        assertEquals(DNSLookupException.Reason.LIMIT_EXCEEDED,
                rejected.decision().names().get(names.size() - 1).failure().orElseThrow().reason());

        TestCAASanProfile.Result allowed = TestCAASanProfile.run(
                names, Set.of(), limits(requiredQueries), 0);
        assertEquals(CAADecision.Outcome.ALLOW, allowed.decision().outcome());
        assertEquals(requiredQueries, allowed.queries());
    }

    private static void assertQueryLimitRejected(List<CAARequest.CertificateName> names,
            Set<DNSDomainName> grants) {
        CAAPolicy.Limits limits = limits(128);
        TestCAASanProfile.Result result = TestCAASanProfile.run(names, grants, limits, 0);

        assertEquals(CAADecision.Outcome.ERROR, result.decision().outcome());
        assertEquals(limits.maxQueries(), result.queries());
    }

    private static void assertScenario(List<CAARequest.CertificateName> names,
            Set<DNSDomainName> grants, int expectedQueries, CAADecision.Outcome expectedOutcome) {
        TestCAASanProfile.Result result = TestCAASanProfile.run(
                names, grants, limits(expectedQueries + 2), 0);

        assertEquals(expectedOutcome, result.decision().outcome());
        assertEquals(expectedQueries, result.queries());
    }

    private static CAAPolicy.Limits limits(int maxQueries) {
        return new CAAPolicy.Limits(TOTAL_TIMEOUT, QUERY_TIMEOUT, maxQueries, 4);
    }
}
