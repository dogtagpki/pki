// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;

import org.dogtagpki.acme.caa.CAADNSClient.LookupResult;
import org.dogtagpki.acme.caa.CAADecision.NameDecision;
import org.dogtagpki.acme.caa.CAADecision.Reason;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Discovers and evaluates CAA policy for all DNS names in one issuance request.
 * The consuming subsystem supplies the intended certificate names and trusted
 * binding context; this implementation combines DNS observations with its
 * configured issuer policy to return a CAADecision.
 *
 * Responsibilities:
 * - The DNS client resolves one candidate through aliases. This validator finds
 *   the relevant RRset by walking the original candidate's parents on absence.
 * - The discovered policy is evaluated separately for each name, including
 *   wildcard status and account/method restrictions. Every name must allow.
 * - One Budget bounds the entire attempt. A semaphore separately limits the
 *   number of concurrent attempts; admission rejects rather than queues.
 * - DNS observations are reused within an attempt, never across requests.
 *   A DNS failure becomes an ERROR decision, not permission based on absence.
 *
 * Lifecycle
 * The subsystem creates a long-lived validator with a DNS client and immutable
 * CAAPolicy, then closes it at shutdown. The validator owns and closes the client.
 *
 * DNS trust
 * The CAADNSClient implementation owns resolver trust and DNSSEC enforcement.
 * This validator enforces the result contract: UNTRUSTED evidence cannot enter
 * policy evaluation, including alias and established-absence lookups.
 *
 * Submission
 * The consuming subsystem submits certificates and preserves the checked names,
 * issuer policy and decision freshness through signing.
 */
public final class DefaultCAAValidator implements CAAValidator {
    private static final Logger logger = LoggerFactory.getLogger(DefaultCAAValidator.class);
    private final CAADNSClient client;
    private final CAAPolicy policy;
    private final Semaphore checks;
    private final Clock clock;
    private final LongSupplier nanoTime;
    private final AtomicBoolean closed = new AtomicBoolean();

    /**
     * Creates a validator using the system UTC clock.
     *
     * Parameters:
     * - client supplies trusted DNS discovery evidence and must support concurrent
     *   lookups. The validator owns this client and closes it during shutdown.
     * - policy supplies the issuer identifiers and resource limits for every attempt.
     *
     * Both parameters are required. The caller retains the validator across
     * issuance attempts and closes it when the consuming subsystem shuts down.
     */
    public DefaultCAAValidator(CAADNSClient client, CAAPolicy policy) {
        this(client, policy, Clock.systemUTC());
    }

    /**
     * Creates a validator with an explicit clock for deterministic timing tests.
     *
     * Parameters:
     * - client supplies trusted DNS discovery evidence for concurrent attempts.
     *   The validator owns the client and closes it during shutdown.
     * - policy supplies the issuer identifiers and resource limits for every attempt.
     * - clock supplies UTC timestamps for audit.
     *
     * All parameters are required. DNS response timestamps come from the client.
     * Resource deadlines use monotonic elapsed time in Budget independently of
     * this clock.
     */
    DefaultCAAValidator(CAADNSClient client, CAAPolicy policy, Clock clock) {
        this(client, policy, clock, System::nanoTime);
    }

    /**
     * Supplies both clocks for tests that advance completion past the deadline.
     *
     * Parameters:
     * - client supplies concurrent trusted DNS lookups and is owned by this validator.
     * - policy supplies issuer identifiers and resource limits.
     * - clock supplies wall-clock start and completion timestamps.
     * - nanoTime supplies monotonic nanoseconds for each attempt's resource budget.
     *
     * All parameters are required. Tests can share these clocks with the gate
     * and DNS fixture without sleeping or changing the host's system time.
     */
    DefaultCAAValidator(CAADNSClient client, CAAPolicy policy, Clock clock, LongSupplier nanoTime) {
        this.clock = java.util.Objects.requireNonNull(clock);
        this.nanoTime = java.util.Objects.requireNonNull(nanoTime);
        this.client = java.util.Objects.requireNonNull(client);
        this.policy = java.util.Objects.requireNonNull(policy);
        checks = new Semaphore(policy.limits().maxConcurrentChecks());
    }

    /**
     * Discovers policy for each name, then combines the per-name decisions.
     * DNS observations are reused only within this attempt; wildcard and binding
     * rules are evaluated separately for each certificate name. Continue after
     * a name fails so the result describes every requested name.
     *
     * Certificate name
     *       |
     *       v
     * Resolve candidate, following aliases
     *       |
     *       +-- DNS failure ----------> ERROR
     *       |
     *       +-- CAA RRset ------------> Evaluate policy
     *       |
     *       +-- Established absence
     *                 |
     *                 v
     *        Original candidate's parent
     *                 |
     *                 +-- Not root --> Repeat lookup
     *                 |
     *                 +-- Root ------> No restriction
     */
    @Override
    public CAADecision validate(CAARequest request) {
        // One resource budget covers the entire attempt, including all names,
        // parent lookups and alias traversal, starting before wall-clock reads.
        // Starting another name does not reset it.
        Budget budget = new Budget(policy.limits(), nanoTime);
        Instant started = clock.instant();
        List<NameDecision> decisions = new ArrayList<>();
        Map<DNSDomainName, LookupResult> observations = new HashMap<>();
        String firstLimit = null;

        boolean admitted = !closed.get() && checks.tryAcquire();
        try {
            for (CAARequest.CertificateName name : request.names()) {
                List<LookupResult> discovery = new ArrayList<>();
                Optional<DNSDomainName> owner = Optional.empty();

                try {
                    if (!admitted || closed.get()) {
                        throw failure(closed.get() ? DNSLookupException.Reason.CANCELLED
                                : DNSLookupException.Reason.LIMIT_EXCEEDED, "CAA checker unavailable");
                    }

                    DNSDomainName candidate = name.baseName();
                    Reason reason = Reason.NO_RESTRICTION;
                    while (!candidate.asciiAbsoluteName().equals(".")) {
                        // Stop on interruption or the total lookup deadline, even
                        // when this candidate reuses an observation from this attempt.
                        // The DNS client charges actual queries to the shared budget.
                        budget.check();
                        LookupResult result = observations.get(candidate);
                        if (result == null) {
                            result = client.resolveCaa(candidate, budget);
                            verifyAssurance(candidate, result);
                            observations.put(candidate, result);
                        }

                        discovery.add(result);

                        if (result.kind() == CAADNSClient.LookupKind.RRSET) {
                            owner = Optional.of(result.records().get(0).owner());
                            reason = evaluate(result.records(), name, request.contexts().get(name));
                            break;
                        }

                        // RFC 8659 Section 3: climb the original candidate, never an alias target.
                        candidate = candidate.parent();
                    }

                    // A lookup or policy evaluation may have used the remaining
                    // time. Check again before accepting this name's outcome.
                    budget.check();
                    decisions.add(new NameDecision(name, reason, owner, discovery, Optional.empty()));
                } catch (DNSLookupException e) {
                    // Retain every per-name failure, and identify the first
                    // limit for a single summary after all names are checked.
                    if (firstLimit == null && e.failure().reason() == DNSLookupException.Reason.LIMIT_EXCEEDED) {
                        firstLimit = !admitted ? "VALIDATION_CAPACITY"
                                : budget.queryLimitExceeded ? "QUERY_BUDGET" : "DNS_ADAPTER";
                    }
                    decisions.add(new NameDecision(name, Reason.DNS_FAILURE,
                            owner, discovery, Optional.of(e.failure())));
                }
            }

            if (firstLimit != null) {
                logLimitExhaustion(firstLimit, request.names().size(), observations.size(), budget, policy);
            }
            Instant finished = clock.instant();
            long deadline = budget.started + policy.limits().totalTimeout().toNanos();
            CAADecision decision = new CAADecision(decisions, started, finished, deadline);
            try {
                budget.check();
                if (closed.get()) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "CAA checker closed");
                }
                return decision;
            } catch (DNSLookupException e) {
                DNSLookupException.Failure cause = closed.get()
                        ? failure(DNSLookupException.Reason.CANCELLED, "CAA checker closed").failure()
                        : e.failure();
                decisions = invalidateApprovals(decisions, cause);
                return new CAADecision(decisions, started, finished, deadline);
            }
        } finally {
            if (admitted) {
                checks.release();
            }
        }
    }

    /**
     * Reports one summary for an attempt that hit a resource limit, identifying
     * its first limit rejection and total admitted query reservations. Adapter
     * limits are grouped without guessing which provider allowance failed.
     * Reservations need not send DNS packets. Raw DNS and certificate-name
     * data are omitted. This summary covers LIMIT_EXCEEDED failures only;
     * deadline TIMEOUT failures remain in the per-name decision diagnostics.
     */
    private static void logLimitExhaustion(String limit, int names, int cachedCandidates,
            Budget budget, CAAPolicy policy) {
        logger.info("CAA limit exhausted: limit={} names={} cachedCandidates={} "
                        + "queriesReserved={}/{} maxConcurrentChecks={}",
                limit, names, cachedCandidates,
                budget.queriesUsed(), policy.limits().maxQueries(), policy.limits().maxConcurrentChecks());
    }

    /**
     * Invalidates pending approvals without replacing prior denials or errors.
     * Keep each name's selected owner and discovery evidence for diagnostics.
     */
    private static List<NameDecision> invalidateApprovals(List<NameDecision> decisions,
            DNSLookupException.Failure failure) {
        List<NameDecision> invalidated = new ArrayList<>();
        for (NameDecision decision : decisions) {
            if (decision.outcome() == CAADecision.Outcome.ALLOW) {
                invalidated.add(new NameDecision(decision.name(), Reason.DNS_FAILURE,
                        decision.relevantOwner(), decision.discovery(), Optional.of(failure)));
            } else {
                invalidated.add(decision);
            }
        }
        return invalidated;
    }

    /**
     * Rejects discovery without trusted assurance before policy evaluation.
     * This applies to the whole lookup, including aliases and absence.
     */
    private void verifyAssurance(DNSDomainName candidate, LookupResult result) throws DNSLookupException {
        if (!candidate.equals(result.candidate())) {
            throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE, "CAA candidate mismatch");
        }
        if (result.assurance() == CAADNSClient.ValidationStatus.UNTRUSTED) {
            throw new DNSLookupException(new DNSLookupException.Failure(
                    DNSLookupException.Reason.VALIDATION_FAILURE, "Missing required DNS assurance",
                    result.observations()));
        }
    }

    /**
     * Evaluates the first discovered RRset. For wildcards, any issuewild record
     * takes precedence over all issue records. An RRset containing only iodef
     * or other non-applicable properties stops discovery without restricting
     * issuance. Applicable grants are additive: one passing grant is sufficient.
     *
     * Unrecognized property with critical flag set? -- yes --> DENY
     *           |
     *           no
     *           v
     * Wildcard and issuewild present?
     *           |
     *           +-- yes --> Evaluate issuewild records
     *           |
     *           +-- no ---> Evaluate issue records
     *                               |
     *                               +-- None applicable --> No restriction
     *                               |
     *                               +-- Any grant passes -> Authorized
     *                               |
     *                               +-- No grant passes --> DENY
     */
    private Reason evaluate(List<CAADNSClient.CAARecord> records, CAARequest.CertificateName name,
            CAARequest.IssuanceContext context) {
        if (CAAPolicy.hasUnknownCriticalProperty(records)) {
            return Reason.UNKNOWN_CRITICAL_PROPERTY;
        }
        List<CAADNSClient.CAARecord> applicable = CAAPolicy.applicableRecords(records, name.wildcard());

        if (applicable.isEmpty()) {
            return Reason.NO_RESTRICTION;
        }

        // RFC 8659 Section 4.2: applicable records grant independently.
        Reason denied = Reason.ISSUER_NOT_AUTHORIZED;
        for (CAADNSClient.CAARecord record : applicable) {
            Reason result = grant(record.value(), context);
            if (result == Reason.ISSUER_AUTHORIZED) {
                return result;
            }
            if (result != Reason.ISSUER_NOT_AUTHORIZED) {
                denied = result;
            }
        }

        return denied;
    }

    /**
     * A malformed or unsatisfied property grants nothing; another property may
     * grant. Unknown or duplicate parameters conservatively reject this grant
     * rather than ignoring a possible restriction or choosing an ambiguous value.
     * Issuer matching ignores case; account URI matching preserves the exact
     * string supplied in the trusted issuance context.
     */
    private Reason grant(byte[] bytes, CAARequest.IssuanceContext context) {
        for (byte b : bytes) {
            int value = Byte.toUnsignedInt(b);
            if (value > 126 || (value < 32 && value != 9)) {
                return Reason.ISSUER_NOT_AUTHORIZED;
            }
        }

        String[] parts = new String(bytes, StandardCharsets.US_ASCII).split(";", -1);
        String issuer = parts[0].strip();
        try {
            CAAPolicy.validateIssuerIdentifier(issuer);
        } catch (IllegalArgumentException e) {
            return Reason.ISSUER_NOT_AUTHORIZED;
        }

        if (policy.issuerIdentifiers().stream().noneMatch(issuer::equalsIgnoreCase)) {
            return Reason.ISSUER_NOT_AUTHORIZED;
        }

        Map<String, String> parameters = new HashMap<>();
        for (int i = 1; i < parts.length; i++) {
            String part = parts[i].strip();
            if (part.isEmpty() && parts.length == 2) continue;

            int separator = part.indexOf('=');
            if (separator < 0) {
                return Reason.ISSUER_NOT_AUTHORIZED;
            }

            String key = part.substring(0, separator).stripTrailing();
            String value = part.substring(separator + 1).stripLeading();
            if (!validParameterTag(key)) {
                return Reason.ISSUER_NOT_AUTHORIZED;
            }

            for (int j = 0; j < value.length(); j++) {
                if (value.charAt(j) < 0x21 || value.charAt(j) > 0x7e) {
                    return Reason.ISSUER_NOT_AUTHORIZED;
                }
            }

            if (parameters.putIfAbsent(key, value) != null) {
                return Reason.UNSUPPORTED_PARAMETERS;
            }
        }

        for (Map.Entry<String, String> parameter : parameters.entrySet()) {
            if (!Set.of("accounturi", "validationmethods").contains(parameter.getKey())) {
                return Reason.UNSUPPORTED_PARAMETERS;
            }
            if (context == null) {
                return Reason.MISSING_BINDING_CONTEXT;
            }
            if (parameter.getKey().equals("accounturi")) {
                // RFC 8657 Section 3 requires the URI to identify the requesting account.
                // This implementation uses exact string comparison without normalization.
                if (context.accountUri().isEmpty()) {
                    return Reason.MISSING_BINDING_CONTEXT;
                }
                if (!context.accountUri().get().toString().equals(parameter.getValue())) {
                    return Reason.ACCOUNT_NOT_AUTHORIZED;
                }
            } else {
                if (context.validationMethod().isEmpty()) {
                    return Reason.MISSING_BINDING_CONTEXT;
                }
                // RFC 8657 Section 4: require the method used for this name.
                String methods = parameter.getValue();
                if (!matchesValidationMethod(methods, context.validationMethod().get())) {
                    return Reason.VALIDATION_METHOD_NOT_AUTHORIZED;
                }
            }
        }

        return Reason.ISSUER_AUTHORIZED;
    }

    /**
     * Parses attacker-controlled parameter tags without recursive regular expressions.
     */
    private static boolean validParameterTag(String tag) {
        if (tag.isEmpty() || !isAlphaNumeric(tag.charAt(0))
                || !isAlphaNumeric(tag.charAt(tag.length() - 1))) {
            return false;
        }

        for (int i = 1; i < tag.length() - 1; i++) {
            char c = tag.charAt(i);
            if (!isAlphaNumeric(c) && c != '-') {
                return false;
            }
        }

        return true;
    }

    /**
     * Validates every label, including labels after a matching method.
     */
    private static boolean matchesValidationMethod(String methods, String method) {
        boolean matched = false;
        for (String label : methods.split(",", -1)) {
            if (label.isEmpty()) {
                return false;
            }

            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                if (!isAlphaNumeric(c) && c != '-') {
                    return false;
                }
            }

            matched |= label.equals(method);
        }

        return matched;
    }

    private static boolean isAlphaNumeric(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9';
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            client.close();
        }
    }

    static DNSLookupException failure(DNSLookupException.Reason reason, String message) {
        return new DNSLookupException(new DNSLookupException.Failure(reason, message, List.of()));
    }

    /**
     * Tracks how much time and DNS work one CAA validation attempt may consume.
     * Bounds slow or excessive resolution so a request cannot keep following
     * parents, aliases or retries indefinitely.
     *
     * Lifetime and configuration:
     * - validate() creates one budget for the entire request. Every certificate
     *   name, parent lookup and alias follow-up uses that same budget.
     * - A new validation attempt gets a new budget. This mutable instance is
     *   used sequentially within its attempt, not shared between concurrent calls.
     * - Limits come from CAAPolicy.limits(), using defaults or host-configured
     *   overrides. Provisional defaults are 5 seconds total, 1 second per query,
     *   and 512 query reservations across the entire attempt.
     * - The validator's semaphore separately limits concurrent attempts.
     *
     * Accounting and enforcement:
     * - The deadline starts at construction and never resets. Production uses
     *   System.nanoTime() so wall-clock adjustments do not affect elapsed time;
     *   the alternate constructor accepts a controllable clock for tests.
     * - DNS adapters call reserveQuery() before each query, including retries.
     *   Reservations consume allowance even if the subsequent operation fails.
     * - The validator calls check() between discovery steps, before accepting
     *   a name's result and after constructing the completed decision. Reusing
     *   an observation costs no query allowance, but does not bypass the shared
     *   deadline or interruption check.
     * - Adapters must cap each query timeout at the smaller of queryTimeout()
     *   and remaining(). For example, 300 ms left permits at most a 300 ms query,
     *   even though the per-query cap is 1 second.
     * - Exhausted allowances, elapsed time and interruption produce typed
     *   failures that prevent approval. The budget does not itself interrupt
     *   blocked I/O; adapters must enforce transport timeouts and cancellation.
     *
     * The deadline also applies at submission. Another name never restarts it.
     */
    static final class Budget implements CAADNSClient.LookupBudget {
        private final long started;
        private final LongSupplier clock;
        private final CAAPolicy.Limits limits;
        private int queries;
        private boolean queryLimitExceeded;

        Budget(CAAPolicy.Limits limits) {
            this(limits, System::nanoTime);
        }

        /**
         * Injects a monotonic clock for deadline tests without sleeping.
         */
        Budget(CAAPolicy.Limits limits, LongSupplier clock) {
            this.limits = limits;
            this.clock = clock;
            started = clock.getAsLong();
        }

        @Override
        public Duration remaining() {
            return remaining(clock.getAsLong());
        }

        private Duration remaining(long now) {
            long elapsed = now - started;
            return elapsed < 0 || elapsed >= limits.totalTimeout().toNanos() ? Duration.ZERO
                    : Duration.ofNanos(limits.totalTimeout().toNanos() - elapsed);
        }

        @Override
        public Duration queryTimeout() {
            return limits.queryTimeout();
        }

        @Override
        public void reserveQuery() throws DNSLookupException {
            check();
            if (queries >= limits.maxQueries()) {
                queryLimitExceeded = true;
                throw failure(DNSLookupException.Reason.LIMIT_EXCEEDED,
                        "CAA query limit exceeded");
            }
            queries++;
        }

        /** Returns admitted query reservations, excluding requests rejected at the cap. */
        int queriesUsed() {
            return queries;
        }

        /**
         * Checks cancellation and returns the sampled tick without consuming an allowance.
         * reserveQuery() additionally charges its counter before the DNS client
         * performs the corresponding work.
         */
        long check() throws DNSLookupException {
            long now = clock.getAsLong();
            if (Thread.currentThread().isInterrupted()) {
                throw failure(DNSLookupException.Reason.CANCELLED, "CAA check interrupted");
            }
            if (remaining(now).isZero()) {
                throw failure(DNSLookupException.Reason.TIMEOUT, "CAA deadline exceeded");
            }
            return now;
        }
    }
}
