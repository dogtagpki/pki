// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Opt-in profile for comparing CAA limit candidates. It reports query and
 * elapsed costs for representative SAN shapes. The in-memory client models
 * elapsed time but does not enforce queryTimeout(); this is a planning aid and
 * not a production latency or per-query-timeout qualification.
 *
 * Use the normal Dogtag Java build prerequisites: JDK 21 or newer, Maven and
 * the project's build dependencies. No devcontainer, installed CA, optional
 * DNS adapter, BIND or Unbound is required. Run from the repository root.
 *
 * Run the deterministic query-count matrix, including the deeper-name,
 * separate-TLD and wildcard/base-name cases:
 * <pre>{@code
 * mvn -B -ntp -pl base/acme -am -Dapi.v1=true \
 *   -Dtest=CAASanBudgetTest \
 *   -Dsurefire.failIfNoSpecifiedTests=false test
 * }</pre>
 *
 * Run that matrix and the opt-in profile with 128 names and a simulated
 * 25-millisecond delay for each lookup:
 * <pre>{@code
 * mvn -B -ntp -pl base/acme -am -Dapi.v1=true \
 *   -Dtest=CAASanBudgetTest,CAALimitProfileTest \
 *   -Dsurefire.failIfNoSpecifiedTests=false \
 *   -Dcaa.test.profile=true \
 *   -Dcaa.profile.names=128 \
 *   -Dcaa.profile.queryDelayMillis=25 test
 * }</pre>
 * Add -o only if the required Maven dependencies and plugins are cached.
 * The profile is skipped unless caa.test.profile=true is supplied.
 *
 * Properties:
 * - caa.test.profile=true
 * - caa.profile.names: default 64; use 2 through 128. The single-name
 *   baseline always uses one name.
 * - caa.profile.queryDelayMillis: default 0; use a nonnegative delay.
 *
 * CALIBRATION lines report the scenario, name count, query count and cap,
 * configured synthetic delay, elapsed milliseconds and outcome. The shared-
 * parent profile requires N + 1 queries; unrelated parents sharing a TLD
 * require 2N + 1. Query-count assertions determine success; elapsed times are
 * reported without a performance threshold. Surefire reports are written to
 * base/acme/target/surefire-reports.
 *
 * Profile scenarios use relaxed total/per-query timeouts. Only the final
 * scenario uses the default query allowance; passing does not establish that
 * production's default submission deadline will accommodate the workload.
 * Real resolver latency, warm/cold cache behavior, DNSSEC cost, concurrency,
 * logging and issuer preparation require separate deployment qualification.
 */
@Timeout(300)
@EnabledIfSystemProperty(named = "caa.test.profile", matches = "true")
public class CAALimitProfileTest {
    private static final int NAME_COUNT =
            Integer.getInteger("caa.profile.names", 64);
    private static final long QUERY_DELAY_MILLIS =
            Long.getLong("caa.profile.queryDelayMillis", 0L);
    private static final Duration QUERY_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration TOTAL_TIMEOUT = Duration.ofMillis(Math.max(30_000L,
            QUERY_DELAY_MILLIS * (2L * NAME_COUNT + 3) + 5_000L));

    @Test
    void profilesRepresentativeSanShapes() {
        profile("single-name-parent-grant",
                List.of(TestCAASanProfile.name("www.single.test.")),
                Set.of(TestCAASanProfile.domain("single.test.")),
                limits(256), 2, CAADecision.Outcome.ALLOW);

        int shared = Math.max(2, NAME_COUNT);
        profile("shared-parent",
                TestCAASanProfile.sharedNames(shared),
                Set.of(TestCAASanProfile.domain("shared.test.")),
                limits(shared + 2), shared + 1, CAADecision.Outcome.ALLOW);

        int unrelated = Math.max(2, NAME_COUNT);
        int requiredQueries = 2 * unrelated + 1;
        profile("unrelated-configured",
                TestCAASanProfile.unrelatedNames(unrelated),
                Set.of(),
                limits(requiredQueries + 1), requiredQueries, CAADecision.Outcome.ALLOW);

        CAAPolicy.Limits defaultQueryLimit = new CAAPolicy.Limits(
                TOTAL_TIMEOUT, QUERY_TIMEOUT,
                CAAPolicy.DEFAULT_LIMITS.maxQueries(),
                CAAPolicy.DEFAULT_LIMITS.maxConcurrentChecks());
        // Supported sizes fit the current default. Keep the rejection branch
        // for comparisons that lower the candidate default query allowance.
        CAADecision.Outcome expected = requiredQueries > defaultQueryLimit.maxQueries()
                ? CAADecision.Outcome.ERROR : CAADecision.Outcome.ALLOW;
        int expectedQueries = expected == CAADecision.Outcome.ALLOW
                ? requiredQueries : defaultQueryLimit.maxQueries();
        profile("unrelated-default-queries",
                TestCAASanProfile.unrelatedNames(unrelated),
                Set.of(), defaultQueryLimit, expectedQueries, expected);
    }

    private static void profile(String scenario, List<CAARequest.CertificateName> names,
            Set<DNSDomainName> grants, CAAPolicy.Limits limits,
            int expectedQueries, CAADecision.Outcome expectedOutcome) {
        TestCAASanProfile.Result result = TestCAASanProfile.run(
                names, grants, limits, QUERY_DELAY_MILLIS);
        System.out.printf(
                "CALIBRATION scenario=%-26s names=%3d queries=%4d maxQueries=%4d "
                        + "delayMillis=%3d elapsedMillis=%5d outcome=%s%n",
                scenario, names.size(), result.queries(), limits.maxQueries(),
                QUERY_DELAY_MILLIS, result.elapsedMillis(), result.decision().outcome());
        assertEquals(expectedOutcome, result.decision().outcome(), scenario);
        assertEquals(expectedQueries, result.queries(), scenario);
    }

    private static CAAPolicy.Limits limits(int maxQueries) {
        return new CAAPolicy.Limits(TOTAL_TIMEOUT, QUERY_TIMEOUT, maxQueries, 4);
    }
}
