// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Defines issuer identities, shared property rules, and validator limits.
 *
 * Issuer selection:
 * - The host selects these identifiers for the CA that will actually issue.
 *   Enrollment input must not broaden this set.
 * - Multiple identifiers are alternative identities of that same authority,
 *   not a list of unrelated CAs. A grant matching any configured identifier
 *   can authorize issuance if its other restrictions also pass.
 * - The set must be nonempty and is copied to prevent later modification.
 * - Identifiers are ASCII DNS names without a final root dot. No whitespace
 *   trimming or IDNA conversion is performed here. Configured spelling is
 *   retained; the policy engine compares issuer identifiers ignoring case.
 *
 * Identifier examples:
 *
 * Value                         Result
 * "ca.example"                  accepted
 * "CA.Example"                  accepted; matches "ca.example" in CAA
 * "ca.example."                 rejected: final root dot
 * "https://ca.example"          rejected: URL rather than issuer identifier
 * "_ca.example"                 rejected: underscore
 * "*.example"                   rejected: wildcard
 * ""                            rejected: empty identifier
 *
 * Example policy:
 *   new CAAPolicy(Set.of("ca.example", "legacy-ca.example"))
 * Both identifiers must represent the intended issuing authority. This type
 * checks syntax; it cannot verify CPS declarations or which CA signs later.
 *
 * Resource limits:
 * - CAARequest bounds each attempt to 128 distinct certificate identities so
 *   rejected and timed-out attempts still have bounded per-name reporting work.
 * - Limits are supplied with the policy. The single-argument constructor uses
 *   the documented initial defaults; hosts may pass calibrated values instead.
 * - maxQueries is independent of CAARequest.MAX_NAMES. The name limit does not
 *   guarantee completion for every DNS shape; size the query allowance against
 *   the supported name count, parent depth and alias behavior.
 * - One attempt shares its deadline and query allowance across all requested
 *   names, including parent discovery and adapter alias traversal.
 * - Concurrency is bounded per validator instance, not across the deployment.
 *   When full, the validator rejects admission rather than queuing requests.
 * - New attempts require new DNS observations. The submission deadline
 *   is shared with DNS discovery and policy evaluation.
 * - DNSSEC behavior belongs to the selected DNS provider, not this policy.
 */
public record CAAPolicy(Set<String> issuerIdentifiers, Limits limits) {
    private static final Duration MAX_TIMEOUT = Duration.ofNanos(Long.MAX_VALUE);
    private static final Duration MAX_TOTAL_TIMEOUT = Duration.ofHours(8);

    /**
     * Initial query-budget calibration from the deterministic SAN matrix.
     * Timeouts and concurrency remain provisional.
     *
     * Limit                         Default      Scope
     * totalTimeout                  5 seconds    entire validation attempt
     * queryTimeout                  1 second     each query, capped by time left
     * maxQueries                    512          entire validation attempt
     * maxConcurrentChecks           8            one validator instance
     *
     * The 512-query allowance is an initial calibration from the deterministic
     * SAN matrix, not a production optimum. CAASanBudgetTest shows that 256
     * cannot complete the 128-name unrelated-parent model at 257 queries, and
     * 385 exactly fits the deeper 3N + 1 model with no alias margin. The
     * relevant supported workload combines name count, parent depth and alias
     * behavior. Timeouts, concurrency, resolver load, logging volume and
     * capacity rejection still require deployment qualification.
     */
    static final Limits DEFAULT_LIMITS =
            new Limits(Duration.ofSeconds(5), Duration.ofSeconds(1), 512, 8);

    /** Uses the initial default limits. */
    public CAAPolicy(Set<String> issuerIdentifiers) {
        this(issuerIdentifiers, DEFAULT_LIMITS);
    }

    public CAAPolicy {
        issuerIdentifiers = Set.copyOf(issuerIdentifiers);
        if (issuerIdentifiers.isEmpty()) {
            throw new IllegalArgumentException("Missing issuer identifiers");
        }

        for (String issuer : issuerIdentifiers) {
            validateIssuerIdentifier(issuer);
        }
        limits = Objects.requireNonNull(limits);
    }

    /** RFC 8659 critical-property rule used during policy evaluation. */
    static boolean hasUnknownCriticalProperty(List<CAADNSClient.CAARecord> records) {
        // iodef is recognized even when report delivery is not implemented.
        Set<String> known = Set.of("issue", "issuewild", "iodef");
        return records.stream().anyMatch(record -> (record.flags() & 128) != 0
                && !known.contains(record.tag().toLowerCase(Locale.ROOT)));
    }

    /** Select the applicable issuance properties, including wildcard precedence. */
    static List<CAADNSClient.CAARecord> applicableRecords(List<CAADNSClient.CAARecord> records, boolean wildcard) {
        boolean wildcardPolicy = wildcard && records.stream().anyMatch(r -> r.tag().equalsIgnoreCase("issuewild"));
        String tag = wildcardPolicy ? "issuewild" : "issue";
        return records.stream().filter(record -> record.tag().equalsIgnoreCase(tag)).toList();
    }

    /**
     * Validates configured issuer syntax without treating the issuer as a certificate name.
     */
    static void validateIssuerIdentifier(String issuer) {
        // Configuration uses a domain without the terminating root dot. Parse
        // the absolute form for syntax checking; retain the configured spelling.
        String absoluteName = new DNSDomainName(issuer + ".").asciiAbsoluteName();
        if (absoluteName.equals(".") || absoluteName.contains("_")) {
            throw new IllegalArgumentException("Expected issuer DNS identifier");
        }
    }

    /**
     * Bounds the time, query count, and concurrency of CAA checks.
     *
     * - Durations and counts must be positive.
     * - Durations must fit signed long nanoseconds for deadline accounting.
     * - totalTimeout cannot exceed eight hours. This conservatively bounds
     *   submission approval under TLS BR 4.2.2.1 without extending it for DNS
     *   TTLs. The host must also bound the time through actual issuance.
     * - A query's effective timeout cannot exceed the attempt's remaining time,
     *   even if queryTimeout is larger than totalTimeout.
     * - These bound validation work and submission, not DNS TTLs.
     */
    public record Limits(
            Duration totalTimeout, Duration queryTimeout,
            int maxQueries, int maxConcurrentChecks) {
        public Limits {
            validateTimeout(totalTimeout, "Total timeout");
            validateTimeout(queryTimeout, "Query timeout");
            if (totalTimeout.compareTo(MAX_TOTAL_TIMEOUT) > 0) {
                throw new IllegalArgumentException("Total timeout must not exceed eight hours");
            }
            if (maxQueries < 1 || maxConcurrentChecks < 1) {
                throw new IllegalArgumentException("CAA query and concurrency limits must be positive");
            }
        }

        private static void validateTimeout(Duration timeout, String description) {
            Objects.requireNonNull(timeout, description);
            if (timeout.isZero() || timeout.isNegative()) {
                throw new IllegalArgumentException(description + " must be positive");
            }

            // Deadline accounting uses signed long nanoseconds. Check its range
            // explicitly rather than invoking toNanos() solely for its exception.
            if (timeout.compareTo(MAX_TIMEOUT) > 0) {
                throw new IllegalArgumentException(description + " exceeds the nanosecond deadline range");
            }
        }
    }
}
