// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import java.io.PrintWriter;
import java.io.Writer;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;
import java.util.stream.Collectors;

/**
 * Connects CAA evaluation to the consuming subsystem's issuance sequence.
 * The host calls check() before submitting a certificate request to its issuer;
 * the gate evaluates policy and refuses submission when approval is unusable.
 * It does not invoke the issuer or update enrollment/order state.
 *
 * Configuration and ownership:
 * - open() accepts trusted host properties and a class loader. It does not read
 *   a configuration file or retain the properties for dynamic reload.
 * - enabled defaults to false. A disabled gate opens no DNS provider and skips
 *   validation; returning normally in this mode is not a CAA authorization.
 * - When enabled, issuerIdentifiers defines the intended authority's policy,
 *   optional limits.* values override the initial resource defaults, dns.class
 *   selects its DNS provider, and dns.settings.* configures that provider.
 *   Initialization failures propagate instead of disabling checking. See
 *   CAADNSClient for the resolver trust contract.
 * - Reuse one gate for an issuer policy. It owns the validator and DNS client;
 *   the host closes the gate at shutdown, not after each enrollment request.
 *
 * Evaluation and submission:
 * - check() evaluates policy, then checks shutdown, interruption, outcome and
 *   approval freshness. A normal return means the decision is usable now.
 * - Every closure throws CAAGateClosedException, including use after close()
 *   and shutdown during an enabled or disabled attempt's preparation. The host
 *   handles this lifecycle failure separately from CAA approval refusals. It
 *   does not require a decision or imply a policy denial.
 * - The returned SubmissionCheck retains the decision for host reporting and
 *   rechecks that same approval at issuer handoff. Logging and blocking issuer
 *   preparation can consume its remaining time or race with shutdown.
 * - Call the returned guard's checkStillValidBeforeSubmission() immediately
 *   before every operation that can trigger signing, including approval of a
 *   pending request. It performs local checks only, without querying DNS or
 *   restarting the deadline.
 */
public final class CAAIssuanceGate implements AutoCloseable {
    private final CAAValidator validator;
    private final LongSupplier nanoTime;
    private final AtomicBoolean closed = new AtomicBoolean();

    private CAAIssuanceGate(CAAValidator validator) {
        this(validator, System::nanoTime);
    }

    /**
     * Supplies the monotonic clock used by the validator.
     */
    CAAIssuanceGate(CAAValidator validator, LongSupplier nanoTime) {
        this.validator = validator;
        this.nanoTime = nanoTime;
    }

    /**
     * Disabled by default, including when upgrading an instance without caa.conf.
     */
    public static CAAIssuanceGate open(Properties properties, ClassLoader loader) throws DNSLookupException {
        validatePropertyTypes(properties);
        Set<String> keys = Set.of("enabled", "issuerIdentifiers",
                "limits.totalTimeout", "limits.queryTimeout",
                "limits.maxQueries", "limits.maxConcurrentChecks",
                "dns.class");
        for (String key : properties.stringPropertyNames()) {
            if (!keys.contains(key) && !key.startsWith("dns.settings.")) {
                throw DefaultCAAValidator.failure(DNSLookupException.Reason.CONFIGURATION, "Unknown CAA setting");
            }
        }

        String enabled = properties.getProperty("enabled", "false").strip();
        if (!Set.of("true", "false").contains(enabled)) {
            throw DefaultCAAValidator.failure(DNSLookupException.Reason.CONFIGURATION, "CAA enabled must be true or false");
        }

        if (enabled.equals("false")) {
            return new CAAIssuanceGate(null);
        }

        CAAPolicy.Limits limits = limits(properties);
        CAAPolicy policy;

        try {
            policy = new CAAPolicy(Arrays.stream(properties.getProperty("issuerIdentifiers", "").split(",", -1))
                    .map(String::strip).collect(Collectors.toSet()), limits);
        } catch (IllegalArgumentException e) {
            throw DefaultCAAValidator.failure(DNSLookupException.Reason.CONFIGURATION, "Invalid CAA issuer identifiers");
        }

        Map<String, String> settings = new HashMap<>();
        for (String key : properties.stringPropertyNames()) {
            if (key.startsWith("dns.settings.")) {
                settings.put(key.substring(13), properties.getProperty(key));
            }
        }

        CAADNSClient client = CAADNSClientLoader.open(properties.getProperty("dns.class", ""), loader,
                new CAADNSClientProvider.Config(settings));
        return new CAAIssuanceGate(new DefaultCAAValidator(client, policy));
    }

    /**
     * Reads optional millisecond timeout and positive count settings for an
     * enabled gate. Absent values keep the defaults; malformed values prevent
     * enabled initialization. Disabled gates do not parse these limit values.
     */
    private static CAAPolicy.Limits limits(Properties properties) throws DNSLookupException {
        CAAPolicy.Limits defaults = CAAPolicy.DEFAULT_LIMITS;
        try {
            return new CAAPolicy.Limits(
                    milliseconds(properties, "limits.totalTimeout", defaults.totalTimeout()),
                    milliseconds(properties, "limits.queryTimeout", defaults.queryTimeout()),
                    count(properties, "limits.maxQueries", defaults.maxQueries()),
                    count(properties, "limits.maxConcurrentChecks", defaults.maxConcurrentChecks()));
        } catch (IllegalArgumentException e) {
            throw DefaultCAAValidator.failure(DNSLookupException.Reason.CONFIGURATION,
                    "Invalid CAA limit: " + e.getMessage());
        }
    }

    private static Duration milliseconds(Properties properties, String key, Duration fallback) {
        String value = properties.getProperty(key);
        if (value == null) {
            return fallback;
        }
        try {
            return Duration.ofMillis(Long.parseLong(value.strip()));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key, e);
        }
    }

    private static int count(Properties properties, String key, int fallback) {
        String value = properties.getProperty(key);
        if (value == null) {
            return fallback;
        }
        try {
            return Integer.parseInt(value.strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key, e);
        }
    }

    public boolean isEnabled() {
        return validator != null;
    }

    /**
     * Rejects malformed programmatic settings before defaults can disable CAA.
     * Check explicit entries, then the effective inherited key/value pairs.
     * String-only accessors can skip a malformed inherited value and fall back
     * to a deeper default, silently disabling enforcement.
     */
    private static void validatePropertyTypes(Properties properties) throws DNSLookupException {
        for (Map.Entry<Object, Object> entry : properties.entrySet()) {
            if (!(entry.getKey() instanceof String) || !(entry.getValue() instanceof String)) {
                throw DefaultCAAValidator.failure(DNSLookupException.Reason.CONFIGURATION,
                        "CAA settings must be strings");
            }
        }
        try {
            // list() checks effective values in the defaults chain as strings.
            // propertyNames() exposes only keys, while getProperty() skips
            // non-string values. Discard output so no settings are logged.
            properties.list(new PrintWriter(Writer.nullWriter()));
        } catch (ClassCastException e) {
            // Properties throws for an effective non-string key or value.
            throw DefaultCAAValidator.failure(DNSLookupException.Reason.CONFIGURATION,
                    "CAA settings must be strings");
        }
    }

    /**
     * Evaluates once and returns a guard bound to this gate and that decision.
     *
     * - The host reads decision() for reporting. It is empty when CAA is
     *   disabled. A CAAApprovalException retains the refused decision instead.
     * - With CAA enabled, caller interruption blocks approval. With CAA
     *   disabled, the host handles interruption and cancellation. The gate
     *   leaves the interrupt flag intact and performs no DNS lookup.
     * - A successful return establishes approval now. Retain the guard while
     *   logging and preparing the issuer request, then call
     *   checkStillValidBeforeSubmission() immediately before each operation
     *   that can sign. If it throws, do not submit.
     * - Checks are cooperative: shutdown after the final lifecycle check cannot
     *   revoke work already handed to the issuer.
     *
     * @return the original evaluation evidence and its final submission guard
     * @throws CAAGateClosedException if this call observes a closed gate,
     *         before or after evaluation
     * @throws CAAApprovalException if enabled evaluation refuses approval or
     *         the caller is interrupted or the submission deadline has expired
     */
    public SubmissionCheck check(CAARequest request) throws CAAApprovalException {
        checkOpen();
        Optional<CAADecision> decision = validator == null
                ? Optional.empty() : Optional.of(validator.validate(request));
        SubmissionCheck submission = new SubmissionCheck(decision);
        submission.checkStillValidBeforeSubmission();
        return submission;
    }

    /**
     * Retains one attempt's decision and the gate that approved it. Only the
     * gate constructs these guards; callers cannot substitute another decision.
     * Use it only for the original request and issuer policy, never persist it
     * or share it across attempts.
     */
    public final class SubmissionCheck {
        private final Optional<CAADecision> decision;

        private SubmissionCheck(Optional<CAADecision> decision) {
            this.decision = decision;
        }

        /** Evaluation evidence for host reporting, empty when CAA is disabled. */
        public Optional<CAADecision> decision() {
            return decision;
        }

        /**
         * Rechecks immediately before an operation that can trigger signing.
         * The first check can precede logging, network preparation or request
         * review. Those steps may outlive the approval or overlap shutdown.
         * This method checks the original decision without new DNS work or a
         * new deadline. It may be called again before pending-request approval.
         * Disabled guards still check shutdown; the host handles interruption.
         *
         * @throws CAAGateClosedException if the gate has closed
         * @throws CAAApprovalException if enabled approval has expired or the
         *         caller is interrupted
         */
        public void checkStillValidBeforeSubmission() throws CAAApprovalException {
            if (decision.isPresent()) {
                checkDecision(decision.get());
            } else {
                checkOpen();
            }
        }
    }

    /**
     * Checks that the gate is still open without evaluating a request.
     * Callers use this to report closure before context work whose own
     * failures would otherwise mask the lifecycle condition.
     *
     * @throws CAAGateClosedException if this call observes a closed gate
     */
    public void checkOpen() {
        if (closed.get()) {
            throw new CAAGateClosedException();
        }
    }

    private void checkDecision(CAADecision decision) throws CAAApprovalException {
        long now = nanoTime.getAsLong();
        checkOpen();
        if (Thread.currentThread().isInterrupted()) {
            throw new CAAApprovalException(decision, RejectionReason.CANCELLED);
        }
        if (decision.outcome() != CAADecision.Outcome.ALLOW) {
            throw new CAAApprovalException(decision, RejectionReason.EVALUATION);
        }
        if (now - decision.submissionDeadlineNanos() >= 0) {
            throw new CAAApprovalException(decision, RejectionReason.EXPIRED);
        }
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true) && validator != null) validator.close();
    }

    /**
     * Separates evaluation failure from expiry or caller cancellation.
     * Shutdown is reported through CAAGateClosedException instead.
     */
    public enum RejectionReason {
        // The validator returned DENY or ERROR; inspect its per-name reasons.
        EVALUATION,

        // The decision expired before submission, even if evaluation returned ALLOW.
        EXPIRED,

        // The caller was interrupted before permission to submit was returned.
        CANCELLED
    }

}
