// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * DNS adapter boundary used by the shared CAA policy engine. Implementations
 * translate library-specific DNS messages into this interface's result model,
 * keeping DNS library types out of the validator and consuming subsystem.
 *
 * Resolver trust contract, stated once for all implementations and consumers:
 * - Every implementation must use a trusted DNSSEC-validating resolver that
 *   withholds bogus answers. Delegated implementations must protect the
 *   channel to that resolver.
 * - The provider establishes and validates its deployment. Callers do not
 *   re-verify DNSSEC; they reject UNTRUSTED results before policy evaluation.
 *
 * Resolution scope:
 * - One resolveCaa() call starts at one candidate and follows CNAME/DNAME aliases
 *   to a terminal RRset or established absence. It may require multiple queries.
 * - The client does not search parents. On absence, DefaultCAAValidator selects
 *   the original candidate's parent and makes another call with the same budget.
 * - The adapter establishes response relevance and completeness, enforces its
 *   DNSSEC enforcement contract, and reports failures through DNSLookupException.
 *   Empty or incomplete data must not be substituted for established absence.
 *
 * A client is opened once for a configured provider and owned through the
 * validator's lifecycle. It supports concurrent calls with separate attempt
 * budgets. Resolver configuration remains fixed until the client is replaced.
 * Each call charges queries to its supplied budget and must honor deadlines
 * and cancellation in the underlying transport. Alias handling belongs to the
 * adapter; the engine only supplies the shared query and time budget.
 */
public interface CAADNSClient extends AutoCloseable {
    /**
     * Returns a complete relevant RRset or established absence, or throws a
     * typed failure. An empty record list alone does not establish absence;
     * incomplete or failed lookups must not be reported as absence.
     * Aggregate assurance must cover every response used, including alias
     * traversal and absence. SECURE and UNCLASSIFIED rely on a trusted enforcing
     * resolver. The validator rejects UNTRUSTED lookup results before policy
     * evaluation.
     * Charge queries to the caller's attempt budget and honor its deadline.
     * The budget is not retained after this call.
     */
    LookupResult resolveCaa(DNSDomainName candidate, LookupBudget budget)
            throws DNSLookupException;

    /**
     * Rejects new lookups and cancels waiting callers. Must be idempotent and
     * safe alongside active calls. Library-owned transport operations may
     * finish separately under their query timeouts; they must remain bounded.
     * The host does not wait for transport cleanup before returning from close().
     */
    void close();

    /**
     * Carries the result of one candidate lookup after the adapter has followed
     * any aliases. This is DNS evidence for policy evaluation, not an issuance
     * decision.
     *
     * Fields:
     * - candidate is the original name supplied to resolveCaa().
     * - kind distinguishes a CAA RRset from established absence.
     * - records contains the terminal CAA RRset; absence has no records.
     * - assurance is the adapter's aggregate trust decision for this lookup.
     * - observations retains the responses used for audit and diagnostics.
     *   The engine does not re-derive alias, RCODE or per-response trust
     *   semantics; the adapter owns DNS resolution semantics.
     *
     * Example: www.customer.example. is a CNAME for edge.hosting.example.
     * If the target has CAA, records carry the target as their owner. If the
     * target has no CAA, return absence here. The validator next searches
     * customer.example., not hosting.example.
     *
     * The constructor checks only the result shape. It does not establish
     * completeness or DNS authenticity; the adapter must establish those
     * properties under its configured validation contract.
     */
    public record LookupResult(
            DNSDomainName candidate,
            LookupKind kind,
            List<CAARecord> records,
            ValidationStatus assurance,
            List<ResponseObservation> observations) {
        public LookupResult {
            Objects.requireNonNull(candidate);
            Objects.requireNonNull(kind);
            Objects.requireNonNull(assurance);
            records = List.copyOf(records);
            observations = List.copyOf(observations);
            if (observations.isEmpty()) {
                throw new IllegalArgumentException("Missing DNS response observations");
            }
            if (assurance == ValidationStatus.SECURE
                    && observations.stream().anyMatch(observation -> !observation.authenticatedData())) {
                throw new IllegalArgumentException("Secure lookup requires authenticated observations");
            }

            if (kind == LookupKind.RRSET) {
                if (records.isEmpty()) {
                    throw new IllegalArgumentException("Positive lookup requires CAA records");
                }
                DNSDomainName owner = records.get(0).owner();
                if (records.stream().anyMatch(record -> !record.owner().equals(owner))) {
                    throw new IllegalArgumentException("CAA records have different owners");
                }
            } else if (!records.isEmpty()) {
                throw new IllegalArgumentException("Absence lookup cannot contain CAA records");
            }
        }
    }

    /**
     * Distinguishes a positive RRset from established absence.
     */
    public enum LookupKind {
        // A complete relevant CAA record set was found.
        RRSET,

        // Resolution established that no CAA records apply at the terminal name.
        ABSENT
    }

    /**
     * Preserves a CAA resource record's owner, TTL, flags, tag, and value.
     */
    public record CAARecord(
            DNSDomainName owner, long ttlSeconds, int flags,
            String tag, byte[] value) {
        public CAARecord {
            Objects.requireNonNull(owner);
            Objects.requireNonNull(tag);
            value = value.clone();
            // TTL is a nonnegative 31-bit value. RDATA permits 65535 octets:
            // one flags octet, one tag-length octet, then the tag and value.
            if (ttlSeconds < 0 || ttlSeconds > 0x7fffffffL || flags < 0 || flags > 255
                    || !tag.matches("[A-Za-z0-9]{1,255}") || tag.length() + value.length > 65533) {
                throw new IllegalArgumentException("Invalid CAA record fields");
            }
        }

        @Override
        public byte[] value() {
            return value.clone();
        }

        /** Compare immutable RDATA by contents, including when reconstructed from accessors. */
        @Override
        public boolean equals(Object other) {
            return other instanceof CAARecord record
                    && owner.equals(record.owner) && ttlSeconds == record.ttlSeconds
                    && flags == record.flags && tag.equals(record.tag)
                    && Arrays.equals(value, record.value);
        }

        @Override
        public int hashCode() {
            return 31 * Objects.hash(owner, ttlSeconds, flags, tag) + Arrays.hashCode(value);
        }

    }

    /**
     * Records resolver, transport, timing, and authenticated-data observations.
     *
     * - receivedAt is the UTC receipt time for audit. Each attempt obtains
     *   new observations from the trusted resolver, which may use its DNS cache.
     *   Never replay or re-timestamp observations from an earlier attempt.
     * - authenticatedData is the observed AD flag. Aggregate trust is carried
     *   by LookupResult.assurance, not re-derived from individual observations.
     * - Extended errors are diagnostics, not proof of security or insecurity.
     *   Avoid logging raw diagnostic text by default.
     */
    public record ResponseObservation(
            String resolverId,
            DNSDomainName question, int rcode, boolean authenticatedData,
            Instant receivedAt, String transport,
            Optional<ExtendedError> diagnostic) {
        /** Captures a live observation before either the client or validator can reuse it. */
        public ResponseObservation(String resolverId, DNSDomainName question, int rcode,
                boolean authenticatedData, String transport, Optional<ExtendedError> diagnostic) {
            this(resolverId, question, rcode, authenticatedData,
                    Instant.now(), transport, diagnostic);
        }

        public ResponseObservation {
            Objects.requireNonNull(resolverId);
            Objects.requireNonNull(question);
            Objects.requireNonNull(receivedAt);
            Objects.requireNonNull(transport);
            Objects.requireNonNull(diagnostic);
            if (rcode < 0 || rcode > 4095 || resolverId.isBlank()) {
                throw new IllegalArgumentException("Invalid DNS response identity or RCODE");
            }
        }
    }

    /**
     * Carries an optional DNS extended-error code and diagnostic text.
     */
    public record ExtendedError(int code, Optional<String> text) {
        public ExtendedError {
            Objects.requireNonNull(text);
            if (code < 0 || code > 65535 || text.map(String::length).orElse(0) > 1024) {
                throw new IllegalArgumentException("Invalid or oversized extended error");
            }
        }
    }

    /**
     * Describes aggregate DNSSEC assurance for a lookup, including aliases
     * and absence.
     * SECURE and UNCLASSIFIED both rely on a trusted enforcing resolver and
     * protected channel. UNCLASSIFIED does not independently prove that the
     * domain is insecure or unsigned. UNTRUSTED cannot authorize issuance.
     */
    public enum ValidationStatus {
        // The trusted enforcing resolver reports authenticated data (AD set).
        SECURE,

        // The trusted enforcing resolver accepted the answer without AD.
        UNCLASSIFIED,

        // Required DNSSEC assurance was not established; reject this evidence.
        UNTRUSTED
    }

    /**
     * Shares one deadline and query allowance across a CAA attempt.
     */
    public interface LookupBudget {
        /**
         * Returns time left on the monotonic attempt deadline, clamped at zero.
         */
        Duration remaining();
        /**
         * Returns the per-query cap; a client must also respect remaining().
         */
        Duration queryTimeout();
        /**
         * Reserves allowance before issuing each DNS query, including retries.
         */
        void reserveQuery() throws DNSLookupException;
    }
}
