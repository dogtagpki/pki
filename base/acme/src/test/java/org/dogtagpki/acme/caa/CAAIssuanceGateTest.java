// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Tests the boundary between CAA evaluation and permission to submit an
 * issuance request. The gate applies instance configuration, owns the
 * validator, reports decisions and blocks submission when approval is unusable.
 * An in-memory DNS provider drives the real engine, and a submission callable
 * stands in for the issuer. This covers check-then-submit behavior without
 * exercising ACME HTTP processing or actual CA signing.
 */
class CAAIssuanceGateTest {
    private static final DNSDomainName NAME = new DNSDomainName("www.example.com.");
    private static final CAARequest REQUEST = new CAARequest(
            List.of(new CAARequest.CertificateName(NAME, false)), Map.of());

    @BeforeEach
    void reset() {
        TestDNSProvider.opens.set(0);
        TestDNSProvider.closes.set(0);
        TestDNSProvider.lookups.set(0);
        TestDNSProvider.settings = Map.of();
        TestDNSProvider.issuer = "ca.example";
        TestDNSProvider.deniedName = null;
        TestDNSProvider.onLookup = () -> {};
        TestDNSProvider.error = false;
        TestDNSProvider.untrusted = false;
        TestDNSProvider.absent = false;
    }

    /**
     * Disable CAA while supplying an absent adapter and unusable settings.
     * Submission must proceed without opening DNS or producing a decision.
     */
    @Test
    void disabledPolicyDoesNotLoadAnAbsentProviderOrValidateItsSettings() throws Exception {
        Properties properties = properties();
        properties.setProperty("enabled", "false");
        properties.setProperty("dns.class", "not.installed.Provider");
        properties.setProperty("issuerIdentifiers", "not an issuer");
        properties.setProperty("dns.settings.not-supported", "private-value");
        properties.setProperty("limits.totalTimeout", "not-a-number");
        properties.setProperty("limits.maxQueries", "0");

        try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties, getClass().getClassLoader())) {
            String result = TestCAAIssuance.submit(gate, null, () -> "issued");

            assertFalse(gate.isEnabled());
            assertEquals("issued", result);
        }
        assertEquals(0, TestDNSProvider.opens.get());
    }

    /**
     * Supply unknown configuration keys, including a misspelled enable flag.
     * Reject them rather than silently leaving enforcement disabled.
     */
    @Test
    void misspelledAndLegacySettingsFailBeforeOpeningAProvider() {
        for (String key : List.of("enabeld", "validationMode", "version", "params.accept", "dns.server", "limits.unknown")) {
            Properties properties = properties();
            properties.setProperty(key, "value");
            if (key.equals("enabeld")) {
                properties.remove("enabled");
            }

            DNSLookupException error = assertThrows(DNSLookupException.class,
                    () -> CAAIssuanceGate.open(properties, getClass().getClassLoader()));
            assertEquals(DNSLookupException.Reason.CONFIGURATION, error.failure().reason());
        }
        assertEquals(0, TestDNSProvider.opens.get());
    }

    /**
     * Programmatic Properties entries must not disappear during string-only
     * enumeration. Exercise explicit values and inherited defaults alike.
     */
    @Test
    void nonStringSettingsFailBeforeDefaultsCanDisableCaa() {
        record InvalidSetting(Object key, Object value) {}
        List<InvalidSetting> cases = List.of(
                new InvalidSetting("enabled", Boolean.TRUE),
                new InvalidSetting("issuerIdentifiers", 123),
                new InvalidSetting("dns.class", 123),
                new InvalidSetting("dns.settings.port", 1053),
                new InvalidSetting("limits.maxQueries", 64),
                new InvalidSetting("unknown", Boolean.FALSE),
                new InvalidSetting(123, "value"));

        for (InvalidSetting test : cases) {
            Properties invalid = new Properties();
            invalid.put(test.key(), test.value());
            for (Properties settings : List.of(invalid, new Properties(invalid))) {
                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> CAAIssuanceGate.open(settings, getClass().getClassLoader()), test.toString());
                assertEquals(DNSLookupException.Reason.CONFIGURATION, error.failure().reason(), test.toString());
            }
        }
        assertEquals(0, TestDNSProvider.opens.get());
    }

    /**
     * Valid string defaults still enable checking. An explicit malformed value
     * must be rejected even if getProperty() would fall back to a string default.
     */
    @Test
    void stringDefaultsWorkButCannotHideMalformedExplicitValues() throws Exception {
        Properties settings = new Properties(properties());
        try (CAAIssuanceGate gate = CAAIssuanceGate.open(settings, getClass().getClassLoader())) {
            assertTrue(gate.isEnabled());
            assertEquals(CAADecision.Outcome.ALLOW,
                    gate.check(REQUEST).decision().orElseThrow().outcome());
        }

        settings.put("enabled", Boolean.TRUE);
        DNSLookupException error = assertThrows(DNSLookupException.class,
                () -> CAAIssuanceGate.open(settings, getClass().getClassLoader()));
        assertEquals(DNSLookupException.Reason.CONFIGURATION, error.failure().reason());
        assertEquals(1, TestDNSProvider.opens.get());
    }

    /**
     * An inherited Boolean must not be skipped in favor of a deeper string
     * default. Exercise the enable flag and provider settings through both an
     * enabled and disabled fallback before any provider can open.
     */
    @Test
    void inheritedMalformedValuesCannotFallBackToStrings() {
        for (String fallback : List.of("true", "false")) {
            for (String key : List.of("enabled", "issuerIdentifiers", "dns.class", "dns.settings.port")) {
                Properties defaults = properties();
                defaults.setProperty("enabled", fallback);
                // Keep fallback values valid so only the inherited type can fail.
                if (key.equals("dns.settings.port")) {
                    defaults.setProperty(key, "1053");
                }
                Properties malformed = new Properties(defaults);
                malformed.put(key, Boolean.TRUE);
                Properties settings = new Properties(malformed);

                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> CAAIssuanceGate.open(settings, getClass().getClassLoader()),
                        key + " with enabled=" + fallback);
                assertEquals(DNSLookupException.Reason.CONFIGURATION, error.failure().reason());
            }
        }
        assertEquals(0, TestDNSProvider.opens.get());
    }

    /**
     * Try empty list elements and URL-shaped issuers in enabled configuration.
     * All must fail before opening DNS, including leading and trailing commas.
     */
    @Test
    void malformedIssuerListsCannotOpenDnsOrBecomePermissive() {
        for (String value : List.of("", ",ca.example", "ca.example,", "ca.example,,other.test", "https://ca.example")) {
            Properties properties = properties();
            properties.setProperty("issuerIdentifiers", value);

            assertThrows(DNSLookupException.class,
                    () -> CAAIssuanceGate.open(properties, getClass().getClassLoader()));
        }
        assertEquals(0, TestDNSProvider.opens.get());
    }

    /**
     * Accept explicit resource limits and apply the query cap to one attempt.
     * Two independent names need two queries, so the second name must fail.
     */
    @Test
    void configuredQueryLimitAppliesAcrossNames() throws Exception {
        Properties properties = properties();
        properties.setProperty("limits.totalTimeout", "2500");
        properties.setProperty("limits.queryTimeout", "250");
        properties.setProperty("limits.maxQueries", "1");
        properties.setProperty("limits.maxConcurrentChecks", "2");
        DNSDomainName other = new DNSDomainName("other.example.net.");
        CAARequest request = new CAARequest(List.of(
                new CAARequest.CertificateName(NAME, false),
                new CAARequest.CertificateName(other, false)), Map.of());

        try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties, getClass().getClassLoader())) {
            CAAApprovalException failure = assertThrows(
                    CAAApprovalException.class,
                    () -> gate.check(request));

            assertEquals(CAADecision.Outcome.ERROR, failure.decision().outcome());
            assertEquals(CAADecision.Reason.ISSUER_AUTHORIZED,
                    failure.decision().names().get(0).reason());
            assertEquals(DNSLookupException.Reason.LIMIT_EXCEEDED,
                    failure.decision().names().get(1).failure().orElseThrow().reason());
            assertEquals(1, TestDNSProvider.lookups.get());
        }
        assertEquals(1, TestDNSProvider.opens.get());
    }

    /**
     * Reject malformed timeout and count values before opening a provider.
     */
    @Test
    void malformedLimitsFailBeforeOpeningProvider() {
        for (Map.Entry<String, String> setting : List.of(
                Map.entry("limits.totalTimeout", "not-a-number"),
                Map.entry("limits.queryTimeout", ""),
                Map.entry("limits.maxQueries", "0"),
                Map.entry("limits.maxConcurrentChecks", "-1"),
                Map.entry("limits.maxQueries", "2147483648"),
                Map.entry("limits.totalTimeout", "28800001"),
                Map.entry("limits.totalTimeout", "9223372036854775807"))) {
            Properties properties = properties();
            properties.setProperty(setting.getKey(), setting.getValue());

            DNSLookupException error = assertThrows(DNSLookupException.class,
                    () -> CAAIssuanceGate.open(properties, getClass().getClassLoader()),
                    setting.toString());
            assertEquals(DNSLookupException.Reason.CONFIGURATION,
                    error.failure().reason(), setting.toString());
        }
        assertEquals(0, TestDNSProvider.opens.get());
    }

    /**
     * Configure two issuer identifiers and namespaced adapter settings. Verify
     * that settings are copied, the prefix is removed, and the alternate issuer grants.
     */
    @Test
    void acceptsTrimmedMultipleIssuersAndPreservesProviderSettings() throws Exception {
        Properties properties = properties();
        properties.setProperty("issuerIdentifiers", " ca.example , OTHER.example ");
        properties.setProperty("dns.settings.server", "127.0.0.1");
        properties.setProperty("dns.settings.port", "1053");
        TestDNSProvider.issuer = "other.example";

        try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties, getClass().getClassLoader())) {
            assertEquals(Map.of("server", "127.0.0.1", "port", "1053"), TestDNSProvider.settings);
            properties.setProperty("dns.settings.server", "changed-after-open");

            assertEquals("127.0.0.1", TestDNSProvider.settings.get("server"));
            assertEquals(CAADecision.Outcome.ALLOW,
                    gate.check(REQUEST).decision().orElseThrow().outcome());
        }
    }

    /**
     * Expose both requested identities, including wildcard status, for host
     * reporting without installing a decision observer in the gate.
     */
    @Test
    void exposesTheOriginalDecisionForHostReporting() throws Exception {
        List<CAARequest.CertificateName> names = List.of(new CAARequest.CertificateName(NAME, false),
                new CAARequest.CertificateName(new DNSDomainName("other.example.net."), true));
        CAARequest request = new CAARequest(names, Map.of());
        try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties(), getClass().getClassLoader())) {
            CAAIssuanceGate.SubmissionCheck checked = gate.check(request);
            CAADecision decision = checked.decision().orElseThrow();

            assertEquals(names, decision.names().stream().map(CAADecision.NameDecision::name).toList());
            assertEquals(CAADecision.Outcome.ALLOW, decision.outcome());
            checked.checkStillValidBeforeSubmission();
            assertSame(decision, checked.decision().orElseThrow());
        }
    }

    /**
     * Deny only the second identity. The refusal must retain both exact names
     * and their separate outcomes, and no submission may run.
     */
    @Test
    void deniedSecondIdentityIsReportedAndBlocksSubmission() throws Exception {
        DNSDomainName other = new DNSDomainName("other.example.net.");
        List<CAARequest.CertificateName> names = List.of(new CAARequest.CertificateName(NAME, false),
                new CAARequest.CertificateName(other, true));
        CAARequest request = new CAARequest(names, Map.of());
        TestDNSProvider.deniedName = other;
        AtomicInteger submissions = new AtomicInteger();

        try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties(), getClass().getClassLoader())) {
            CAAApprovalException error = assertThrows(CAAApprovalException.class,
                    () -> TestCAAIssuance.submit(gate, request, submissions::incrementAndGet));
            assertEquals(CAAIssuanceGate.RejectionReason.EVALUATION, error.reason());
            assertTrue(error.getMessage().contains("EVALUATION"));
            assertEquals(names, error.decision().names().stream()
                    .map(CAADecision.NameDecision::name).toList());
            assertEquals(List.of(CAADecision.Outcome.ALLOW, CAADecision.Outcome.DENY),
                    error.decision().names().stream().map(CAADecision.NameDecision::outcome).toList());
            assertEquals(CAADecision.Reason.ISSUER_NOT_AUTHORIZED, error.decision().names().get(1).reason());
            assertEquals(0, submissions.get());
        }
    }

    /** An expired decision is refused by check() itself. */
    @Test
    void expiredDecisionBlocksCheck() throws Exception {
        MutableClock clock = new MutableClock();
        try (CAAIssuanceGate gate = timedGate(clock)) {
            clock.onElapsedRead = () -> clock.elapsedNanos += CAAPolicy.DEFAULT_LIMITS.totalTimeout().toNanos();
            CAAApprovalException expired = assertThrows(CAAApprovalException.class,
                    () -> gate.check(REQUEST));
            assertEquals(CAAIssuanceGate.RejectionReason.EXPIRED, expired.reason());
            assertTrue(expired.getMessage().contains("EXPIRED"));
        }
    }

    /** Reporting and issuer preparation must use the original approval deadline. */
    @Test
    void retainedGuardKeepsTheOriginalDecisionAndDeadlineWithoutDns() throws Exception {
        MutableClock clock = new MutableClock();
        try (CAAIssuanceGate gate = timedGate(clock)) {
            CAAIssuanceGate.SubmissionCheck checked = gate.check(REQUEST);
            CAADecision decision = checked.decision().orElseThrow();
            int queries = TestDNSProvider.lookups.get();

            clock.elapsedNanos += CAAPolicy.DEFAULT_LIMITS.totalTimeout().minusNanos(1).toNanos();
            checked.checkStillValidBeforeSubmission();
            clock.elapsedNanos++;
            CAAApprovalException expired = assertThrows(CAAApprovalException.class,
                    checked::checkStillValidBeforeSubmission);

            assertEquals(CAAIssuanceGate.RejectionReason.EXPIRED, expired.reason());
            assertSame(decision, expired.decision());
            assertEquals(queries, TestDNSProvider.lookups.get());

            // A new attempt gets fresh DNS evidence; the old guard stays expired.
            gate.check(REQUEST).checkStillValidBeforeSubmission();
            assertTrue(TestDNSProvider.lookups.get() > queries);
            assertThrows(CAAApprovalException.class, checked::checkStillValidBeforeSubmission);
        }
    }

    /** A pause between initial approval and issuer handoff must prevent submission. */
    @Test
    void checkThenSubmitHelperRejectsExpiryBeforeTheCallable() throws Exception {
        MutableClock clock = new MutableClock();
        DefaultCAAValidator validator = new DefaultCAAValidator(new TestDNSProvider(),
                new CAAPolicy(Set.of("ca.example")), clock, () -> clock.elapsedNanos);
        try (CAAIssuanceGate gate = new CAAIssuanceGate(validator, () -> {
            long sample = clock.elapsedNanos;
            clock.elapsedNanos += CAAPolicy.DEFAULT_LIMITS.totalTimeout().toNanos();
            return sample;
        })) {
            CAAApprovalException error = assertThrows(CAAApprovalException.class,
                    () -> TestCAAIssuance.submit(gate, REQUEST,
                            () -> fail("Expired attempt reached the issuer")));
            assertEquals(CAAIssuanceGate.RejectionReason.EXPIRED, error.reason());
        }
    }

    /** An enabled guard must detect shutdown after logging or issuer preparation. */
    @Test
    void enabledGuardRejectsShutdownBeforeIssuerHandoff() throws Exception {
        try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties(), getClass().getClassLoader())) {
            CAAIssuanceGate.SubmissionCheck checked = gate.check(REQUEST);
            gate.close();
            Thread.currentThread().interrupt();
            try {
                assertThrows(CAAGateClosedException.class, checked::checkStillValidBeforeSubmission);
                assertThrows(CAAGateClosedException.class, checked::checkStillValidBeforeSubmission);
                assertTrue(Thread.currentThread().isInterrupted());
                assertEquals(1, TestDNSProvider.lookups.get());
                assertEquals(1, TestDNSProvider.closes.get());
            } finally {
                Thread.interrupted();
            }
        }
    }

    /** Disabled guards still detect shutdown without DNS or interrupt handling. */
    @Test
    void disabledGuardRechecksShutdownWithoutDns() throws Exception {
        try (CAAIssuanceGate gate = CAAIssuanceGate.open(new Properties(), getClass().getClassLoader())) {
            CAAIssuanceGate.SubmissionCheck checked = gate.check(null);
            assertTrue(checked.decision().isEmpty());
            Thread.currentThread().interrupt();
            try {
                checked.checkStillValidBeforeSubmission();
                gate.close();
                assertThrows(CAAGateClosedException.class, checked::checkStillValidBeforeSubmission);
                assertTrue(Thread.currentThread().isInterrupted());
                assertEquals(0, TestDNSProvider.opens.get());
                assertEquals(0, TestDNSProvider.lookups.get());
            } finally {
                Thread.interrupted();
            }
        }
    }

    /** Rechecking must detect shutdown triggered by its own final clock read. */
    @Test
    void retainedGuardDetectsShutdownDuringElapsedRead() throws Exception {
        MutableClock clock = new MutableClock();
        try (CAAIssuanceGate gate = timedGate(clock)) {
            CAAIssuanceGate.SubmissionCheck checked = gate.check(REQUEST);
            clock.onElapsedRead = gate::close;
            assertThrows(CAAGateClosedException.class, checked::checkStillValidBeforeSubmission);
        }
    }

    /** Interruption after initial approval must also block the retained guard. */
    @Test
    void retainedGuardDetectsInterruptionDuringElapsedRead() throws Exception {
        MutableClock clock = new MutableClock();
        try (CAAIssuanceGate gate = timedGate(clock)) {
            CAAIssuanceGate.SubmissionCheck checked = gate.check(REQUEST);
            clock.onElapsedRead = Thread.currentThread()::interrupt;
            CAAApprovalException cancelled = assertThrows(CAAApprovalException.class,
                    checked::checkStillValidBeforeSubmission);
            assertEquals(CAAIssuanceGate.RejectionReason.CANCELLED, cancelled.reason());
            assertTrue(cancelled.getMessage().contains("CANCELLED"));
            assertSame(checked.decision().orElseThrow(), cancelled.decision());
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    /** Closing during the last clock read must block an otherwise fresh approval. */
    @Test
    void shutdownDuringFinalElapsedReadBlocksSubmission() throws Exception {
        MutableClock clock = new MutableClock();
        try (CAAIssuanceGate gate = timedGate(clock)) {
            clock.onElapsedRead = gate::close;
            assertThrows(CAAGateClosedException.class,
                    () -> TestCAAIssuance.submit(gate, REQUEST, () -> fail("Submitted after shutdown")));
        }
    }

    /** Interruption during the last clock read remains visible to the caller. */
    @Test
    void interruptionDuringFinalElapsedReadBlocksSubmission() throws Exception {
        MutableClock clock = new MutableClock();
        try (CAAIssuanceGate gate = timedGate(clock)) {
            clock.onElapsedRead = Thread.currentThread()::interrupt;
            CAAApprovalException error = assertThrows(CAAApprovalException.class,
                    () -> TestCAAIssuance.submit(gate, REQUEST,
                            () -> fail("Interrupted caller submitted")));
            assertEquals(CAAIssuanceGate.RejectionReason.CANCELLED, error.reason());
            assertEquals(CAADecision.Outcome.ALLOW, error.decision().outcome());
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    /** Shares one controllable elapsed clock between the validator and gate. */
    private CAAIssuanceGate timedGate(MutableClock clock) {
        CAAPolicy policy = new CAAPolicy(Set.of("ca.example"));
        CAAValidator validator = new DefaultCAAValidator(
                new TestDNSProvider(), policy, clock, () -> clock.elapsedNanos);
        return new CAAIssuanceGate(validator, clock::readElapsed);
    }

    /**
     * Keeps wall time independent of elapsed time to model host-clock corrections.
     */
    private static final class MutableClock extends Clock {
        Instant wallTime = Instant.parse("2026-11-23T12:00:00Z");
        long elapsedNanos;
        Runnable onElapsedRead = () -> {};

        long readElapsed() {
            onElapsedRead.run();
            return elapsedNanos;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return Clock.fixed(wallTime, zone);
        }

        @Override
        public Instant instant() {
            return wallTime;
        }
    }

    /** Shutdown during DNS remains a lifecycle failure with no approval returned. */
    @Test
    void closeDuringDnsUsesTheSameLifecycleException() throws Exception {
        try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties(), getClass().getClassLoader())) {
            TestDNSProvider.onLookup = gate::close;
            assertThrows(CAAGateClosedException.class,
                    () -> TestCAAIssuance.submit(gate, REQUEST,
                            () -> fail("Shutdown during DNS permitted submission")));
            assertEquals(1, TestDNSProvider.lookups.get());
            assertEquals(1, TestDNSProvider.closes.get());
        }
    }

    /**
     * Enabled and disabled gates reject use after shutdown with the same type,
     * without consulting DNS or reaching submission.
     */
    @Test
    void closedGatesRejectSubmissionBeforeAnyEvaluation() throws Exception {
        for (boolean enabled : List.of(false, true)) {
            Properties properties = properties();
            properties.setProperty("enabled", Boolean.toString(enabled));
            try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties, getClass().getClassLoader())) {
                gate.close();

                assertThrows(CAAGateClosedException.class,
                        () -> TestCAAIssuance.submit(gate, null,
                                () -> fail("Closed gate submitted")));
                assertEquals(0, TestDNSProvider.lookups.get());
            }
        }
    }

    /**
     * No enabled setting means no CAA check and no provider allocation.
     */
    @Test
    void configurationDefaultsOff() throws Exception {
        Properties properties = new Properties();

        try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties, getClass().getClassLoader())) {
            assertTrue(gate.check(null).decision().isEmpty());

            assertFalse(gate.isEnabled());
            assertEquals(0, TestDNSProvider.opens.get());
        }
    }

    /**
     * A misspelled enabled value must fail before a DNS provider is opened.
     */
    @Test
    void invalidEnabledValueFailsConfiguration() {
        Properties properties = properties();
        properties.setProperty("enabled", "ture");

        DNSLookupException failure = assertThrows(DNSLookupException.class,
                () -> CAAIssuanceGate.open(properties, getClass().getClassLoader()));
        assertEquals(DNSLookupException.Reason.CONFIGURATION, failure.failure().reason());
        assertEquals(0, TestDNSProvider.opens.get());
    }

    /**
     * Explicit enablement must fail when the selected provider is not installed.
     */
    @Test
    void enabledWithMissingProviderFailsConfiguration() {
        Properties properties = properties();
        properties.setProperty("dns.class", "missing.Adapter");

        DNSLookupException failure = assertThrows(DNSLookupException.class,
                () -> CAAIssuanceGate.open(properties, getClass().getClassLoader()));
        assertEquals(DNSLookupException.Reason.CONFIGURATION, failure.failure().reason());
        assertEquals(0, TestDNSProvider.opens.get());
    }

    /**
     * Change the fixture from grant to denial to DNS error between attempts.
     * Every attempt must consult DNS, and only the grant can invoke the issuer.
     */
    @Test
    void submissionRequiresAllowWithoutCachingAcrossRequests() throws Exception {
        AtomicInteger submissions = new AtomicInteger();

        try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties(), getClass().getClassLoader())) {
            int submitted = TestCAAIssuance.submit(gate, REQUEST, submissions::incrementAndGet);

            assertEquals(1, submitted);

            TestDNSProvider.issuer = ";";

            CAAApprovalException denial = assertThrows(CAAApprovalException.class,
                    () -> TestCAAIssuance.submit(gate, REQUEST, submissions::incrementAndGet));
            assertEquals(CAADecision.Outcome.DENY, denial.decision().outcome());
            assertEquals(CAAIssuanceGate.RejectionReason.EVALUATION, denial.reason());

            TestDNSProvider.error = true;

            CAAApprovalException failure = assertThrows(CAAApprovalException.class,
                    () -> TestCAAIssuance.submit(gate, REQUEST, submissions::incrementAndGet));
            assertEquals(CAADecision.Outcome.ERROR, failure.decision().outcome());
            assertEquals(CAAIssuanceGate.RejectionReason.EVALUATION, failure.reason());
            assertEquals(1, submissions.get());
            assertEquals(3, TestDNSProvider.lookups.get());
            gate.close();

            assertThrows(CAAGateClosedException.class,
                    () -> TestCAAIssuance.submit(gate, REQUEST, submissions::incrementAndGet));
            assertEquals(1, submissions.get());
        }
    }

    /**
     * Untrusted grants and apparent absence must both stop at the gate. Either
     * response could hide restrictions; neither may reach issuer submission.
     */
    @Test
    void missingAssuranceBlocksSubmissionForGrantsAndAbsence() throws Exception {
        for (boolean absent : List.of(false, true)) {
            TestDNSProvider.untrusted = true;
            TestDNSProvider.absent = absent;
            TestDNSProvider.lookups.set(0);
            AtomicInteger submissions = new AtomicInteger();
            try (CAAIssuanceGate gate = CAAIssuanceGate.open(properties(), getClass().getClassLoader())) {
                CAAApprovalException failure = assertThrows(CAAApprovalException.class,
                        () -> TestCAAIssuance.submit(gate, REQUEST, submissions::incrementAndGet));

                String scenario = absent ? "absence" : "grant";
                assertEquals(CAADecision.Outcome.ERROR, failure.decision().outcome(), scenario);
                assertEquals(DNSLookupException.Reason.VALIDATION_FAILURE,
                        failure.decision().names().get(0).failure().orElseThrow().reason(), scenario);
                assertEquals(0, submissions.get(), scenario);
                assertEquals(1, TestDNSProvider.lookups.get(), scenario);
            }
        }
    }

    private Properties properties() {
        Properties properties = new Properties();
        properties.setProperty("enabled", "true");
        properties.setProperty("issuerIdentifiers", "ca.example");
        properties.setProperty("dns.class", TestDNSProvider.class.getName());
        return properties;
    }

    /**
     * Public no-argument provider for class-name loading. Each test resets its
     * policy, timestamps and counters. No real DNS traffic occurs.
     */
    public static final class TestDNSProvider implements CAADNSClientProvider, CAADNSClient {
        static final AtomicInteger opens = new AtomicInteger();
        static final AtomicInteger closes = new AtomicInteger();
        static final AtomicInteger lookups = new AtomicInteger();
        static Map<String, String> settings;
        static String issuer;
        static DNSDomainName deniedName;
        static Runnable onLookup;
        static boolean error;
        static boolean untrusted;
        static boolean absent;

        @Override
        public CAADNSClient open(Config config) {
            opens.incrementAndGet();
            settings = config.settings();
            return this;
        }

        @Override
        public LookupResult resolveCaa(DNSDomainName candidate, LookupBudget budget) throws DNSLookupException {
            budget.reserveQuery();
            lookups.incrementAndGet();
            onLookup.run();
            if (error) {
                throw DefaultCAAValidator.failure(DNSLookupException.Reason.UNREACHABLE, "Fixture DNS unavailable");
            }
            String authorizedIssuer = candidate.equals(deniedName) ? "other-ca.example" : issuer;
            CAARecord record = new CAARecord(candidate, 60, 0, "issue",
                    authorizedIssuer.getBytes(StandardCharsets.US_ASCII));
            ValidationStatus status = untrusted ? ValidationStatus.UNTRUSTED : ValidationStatus.UNCLASSIFIED;
            ResponseObservation response = new ResponseObservation("fixture", candidate, 0, false,
                    "fixture", Optional.empty());
            LookupKind kind = absent ? LookupKind.ABSENT : LookupKind.RRSET;
            List<CAARecord> records = absent ? List.of() : List.of(record);
            return new LookupResult(candidate, kind, records, status, List.of(response));
        }

        @Override
        public void close() {
            closes.incrementAndGet();
        }
    }
}
