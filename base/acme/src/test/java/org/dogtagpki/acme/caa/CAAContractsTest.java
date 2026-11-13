// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.AbstractList;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * Tests the shared data contracts used to pass certificate names, issuer
 * policy, DNS evidence and decisions through the CAA feature. These checks
 * protect the boundaries between the consuming subsystem, DNS adapter and
 * policy engine: inputs retain their intended meaning, copied data cannot be
 * changed by callers, and contradictory evidence or decisions are rejected.
 * Policy evaluation is covered separately by DefaultCAAValidatorTest.
 */
public class CAAContractsTest {
    private static final DNSDomainName NAME = new DNSDomainName("www.example.test.");

    /**
     * Build a policy from a mutable issuer set, then clear the original set.
     * The policy must retain the supplied spelling and expose an unmodifiable copy.
     */
    @Test
    void validatesIssuerIdentifiersWithoutChangingConfiguredSpelling() {
        Set<String> issuers = new HashSet<>(Set.of("CA.Example", "other.test"));
        CAAPolicy policy = new CAAPolicy(issuers);
        issuers.clear();

        assertEquals(Set.of("CA.Example", "other.test"), policy.issuerIdentifiers());
        assertThrows(UnsupportedOperationException.class, () -> policy.issuerIdentifiers().clear());
    }

    /**
     * Try empty policies and issuer values containing URL, wildcard, Unicode or
     * invalid DNS syntax. Construction must reject them before any DNS lookup.
     */
    @Test
    void rejectsIssuerIdentifiersThatAreNotPlainDomainNames() {
        assertThrows(IllegalArgumentException.class, () -> new CAAPolicy(Set.of()));

        for (String issuer : List.of("", ".", "issuer.test.", "bad_issuer.test", "*.test",
                "https://issuer.test", "bad-.test", "\u00e9.test")) {
            assertThrows(IllegalArgumentException.class, () -> new CAAPolicy(Set.of(issuer)), issuer);
        }
    }

    /**
     * Exercise both timeout fields at their representable nanosecond boundary.
     * Zero, negative and overflowing durations must fail during construction.
     */
    @Test
    void timeoutLimitsRejectInvalidOrUnrepresentableDurations() {
        Duration valid = Duration.ofSeconds(1);
        Duration maximum = Duration.ofNanos(Long.MAX_VALUE);

        assertEquals(maximum, new CAAPolicy.Limits(maximum, valid, 1, 1).totalTimeout());

        for (Duration invalid : List.of(Duration.ZERO, Duration.ofNanos(-1), maximum.plusNanos(1))) {
            assertThrows(IllegalArgumentException.class, () -> new CAAPolicy.Limits(invalid, valid, 1, 1));
            assertThrows(IllegalArgumentException.class, () -> new CAAPolicy.Limits(valid, invalid, 1, 1));
        }
    }

    /**
     * Combine one denied name with one DNS failure in both list orders.
     * The aggregate must remain ERROR; ordering must not conceal an unusable check.
     */
    @Test
    void evaluationErrorTakesPrecedenceOverPolicyDenialInEitherOrder() {
        Instant now = Instant.now();
        CAADecision.NameDecision denied = new CAADecision.NameDecision(new CAARequest.CertificateName(NAME, false),
                CAADecision.Reason.ISSUER_NOT_AUTHORIZED,
                Optional.empty(), List.of(), Optional.empty());
        CAARequest.CertificateName otherName = new CAARequest.CertificateName(new DNSDomainName("other.test."), false);
        CAADecision.NameDecision failed = new CAADecision.NameDecision(otherName,
                CAADecision.Reason.DNS_FAILURE,
                Optional.empty(), List.of(), Optional.of(new DNSLookupException.Failure(
                        DNSLookupException.Reason.TIMEOUT, "deadline", List.of())));

        assertEquals(CAADecision.Outcome.DENY, new CAADecision(List.of(denied), now, now, 0L).outcome());
        for (List<CAADecision.NameDecision> names : List.of(List.of(denied, failed), List.of(failed, denied))) {
            assertEquals(CAADecision.Outcome.ERROR, new CAADecision(names, now, now, 0L).outcome());
        }
    }

    /**
     * Compare a mixed-case absolute name with its lowercase form, then supply
     * unsupported inputs. DNS root is valid for discovery but not a certificate name.
     */
    @Test
    void normalizesNamesAndRejectsRelativeUnicodeAndMalformedNames() {
        assertEquals(NAME, new DNSDomainName("WWW.EXAMPLE.TEST."));

        for (String invalid : List.of("example.test", "a..test.", "*.test.", "bad-.test.", "\u00e9.test.", "\u212a.test.")) {
            assertThrows(IllegalArgumentException.class, () -> new DNSDomainName(invalid));
        }
        assertThrows(IllegalArgumentException.class, () -> new CAARequest.CertificateName(new DNSDomainName("."), false));
    }

    /**
     * A wildcard adds two wire octets to its base. Exercise the exact limit
     * and both larger valid bases while ordinary names retain their full range.
     */
    @Test
    void wildcardLengthIncludesTheWildcardLabel() {
        String prefix = "a".repeat(63) + "." + "b".repeat(63) + "." + "c".repeat(63) + ".";
        for (int lastLabelLength : List.of(59, 60, 61)) {
            DNSDomainName base = new DNSDomainName(prefix + "d".repeat(lastLabelLength) + ".");
            assertEquals(193 + lastLabelLength, base.asciiAbsoluteName().length());
            assertEquals(base, new CAARequest.CertificateName(base, false).baseName());

            if (lastLabelLength == 59) {
                assertTrue(new CAARequest.CertificateName(base, true).wildcard());
            } else {
                assertThrows(IllegalArgumentException.class, () -> new CAARequest.CertificateName(base, true),
                        "Wildcard base length " + base.asciiAbsoluteName().length());
            }
        }
    }

    /**
     * Accept an internationalized name already converted to ASCII by the
     * consumer. The request preserves its A-label form and ordinary-name status.
     */
    @Test
    void acceptsAsciiIdnCertificateName() {
        DNSDomainName domain = new DNSDomainName("xn--bcher-kva.example.");
        CAARequest.CertificateName name = new CAARequest.CertificateName(domain, false);

        CAARequest request = new CAARequest(List.of(name), Map.of());

        assertEquals("xn--bcher-kva.example.", request.names().get(0).baseName().asciiAbsoluteName());
        assertFalse(request.names().get(0).wildcard());
    }

    /**
     * Mutate the original name/context collections after creating a request.
     * The request must keep its snapshot and reject context for an unrequested name.
     */
    @Test
    void copiesRequestCollectionsAndRejectsUnrelatedContext() {
        List<CAARequest.CertificateName> names = new ArrayList<>(List.of(new CAARequest.CertificateName(NAME, false)));
        Map<CAARequest.CertificateName, CAARequest.IssuanceContext> contexts = new HashMap<>();
        CAARequest request = new CAARequest(names, contexts);
        names.clear();
        CAARequest.CertificateName unrelated = new CAARequest.CertificateName(NAME, true);
        CAARequest.IssuanceContext emptyContext = new CAARequest.IssuanceContext(Optional.empty(), Optional.empty());
        contexts.put(unrelated, emptyContext);

        assertEquals(1, request.names().size());
        assertEquals(Map.of(), request.contexts());
        assertThrows(UnsupportedOperationException.class, () -> request.names().clear());
        assertThrows(IllegalArgumentException.class, () -> new CAARequest(request.names(), contexts));
    }

    /**
     * Accept the exact name limit with binding context for every identity,
     * then reject one additional distinct name at the request boundary.
     */
    @Test
    void requestNameLimitAcceptsTheBoundaryAndRejectsAnAdditionalName() {
        List<CAARequest.CertificateName> names = new ArrayList<>();
        Map<CAARequest.CertificateName, CAARequest.IssuanceContext> contexts = new HashMap<>();
        for (int i = 0; i < CAARequest.MAX_NAMES; i++) {
            CAARequest.CertificateName name = new CAARequest.CertificateName(
                    new DNSDomainName("name-" + i + ".example.test."), false);
            names.add(name);
            contexts.put(name, new CAARequest.IssuanceContext(Optional.empty(), Optional.empty()));
        }
        CAARequest request = new CAARequest(names, contexts);
        assertEquals(CAARequest.MAX_NAMES, request.names().size());
        assertEquals(CAARequest.MAX_NAMES, request.contexts().size());

        names.add(new CAARequest.CertificateName(new DNSDomainName("overflow.example.test."), false));
        assertThrows(IllegalArgumentException.class, () -> new CAARequest(names, contexts));
    }

    /**
     * Oversized inputs must be rejected by size before their entries are copied
     * or validated. These fixtures fail immediately if iteration is attempted.
     */
    @Test
    void oversizedRequestCollectionsAreRejectedBeforeCopyingEntries() {
        List<CAARequest.CertificateName> oversized = new AbstractList<>() {
            @Override
            public int size() {
                return CAARequest.MAX_NAMES + 1;
            }

            @Override
            public CAARequest.CertificateName get(int index) {
                throw new AssertionError("Oversized name list was traversed");
            }
        };
        assertThrows(IllegalArgumentException.class, () -> new CAARequest(oversized, Map.of()));

        Map<CAARequest.CertificateName, CAARequest.IssuanceContext> oversizedContexts = new AbstractMap<>() {
            @Override
            public int size() {
                return CAARequest.MAX_NAMES + 1;
            }

            @Override
            public Set<Entry<CAARequest.CertificateName, CAARequest.IssuanceContext>> entrySet() {
                throw new AssertionError("Oversized context map was traversed");
            }
        };
        List<CAARequest.CertificateName> names = List.of(new CAARequest.CertificateName(NAME, false));
        assertThrows(IllegalArgumentException.class, () -> new CAARequest(names, oversizedContexts));
    }

    /**
     * Model a collection changing between size inspection and iteration. The
     * iterator supplies the actual snapshot, including the empty and over-limit
     * cases. A growing source must be rejected by the first excess entry.
     */
    @Test
    void rejectsEmptyOrOversizedSnapshotAfterInitialSizeCheck() {
        for (int actualSize : List.of(0, CAARequest.MAX_NAMES + 2)) {
            List<CAARequest.CertificateName> changing = new AbstractList<>() {
                @Override
                public int size() {
                    return 1;
                }

                @Override
                public Iterator<CAARequest.CertificateName> iterator() {
                    return java.util.stream.IntStream.range(0, actualSize).mapToObj(this::get).iterator();
                }

                @Override
                public CAARequest.CertificateName get(int index) {
                    assertTrue(index <= CAARequest.MAX_NAMES, "Read beyond the first excess name");
                    return new CAARequest.CertificateName(new DNSDomainName("n" + index + ".test."), false);
                }
            };
            assertThrows(IllegalArgumentException.class, () -> new CAARequest(changing, Map.of()),
                    "Actual snapshot size " + actualSize);
        }
    }

    /**
     * Modify both the input byte array and an array returned by value().
     * Neither mutation may alter the record, which must own its value bytes.
     */
    @Test
    void copiesCaaValueBytesAtBothBoundaries() {
        byte[] input = { 1, 2 };
        CAADNSClient.CAARecord record = new CAADNSClient.CAARecord(NAME, 30, 0, "issue", input);
        input[0] = 3;
        record.value()[1] = 4;

        assertArrayEquals(new byte[] { 1, 2 }, record.value());
    }

    /**
     * Put a sensitive-looking setting in the provider configuration. Its string
     * representation must omit the value so incidental diagnostics do not expose it.
     */
    @Test
    void doesNotExposeAdapterSettingsThroughToString() {
        CAADNSClientProvider.Config config = new CAADNSClientProvider.Config(Map.of("secret", "sensitive-value"));

        assertFalse(config.toString().contains("sensitive-value"));
    }

    /**
     * A SECURE aggregate requires every observation used for the lookup to be AD-set.
     */
    @Test
    void rejectsSecureLookupWithUnauthenticatedObservation() {
        var record = new CAADNSClient.CAARecord(NAME, 60, 0, "issue", new byte[0]);
        assertThrows(IllegalArgumentException.class, () -> new CAADNSClient.LookupResult(
                NAME, CAADNSClient.LookupKind.RRSET, List.of(record),
                CAADNSClient.ValidationStatus.SECURE, List.of(observation(false))));
    }

    /**
     * The AD bit remains available for audit without carrying a per-response
     * policy status. Aggregate trust is a property of the lookup.
     */
    @Test
    void observationRetainsAuthenticatedData() {
        CAADNSClient.ResponseObservation response = observation(true);
        assertTrue(response.authenticatedData());

        var record = new CAADNSClient.CAARecord(NAME, 60, 0, "issue", new byte[0]);
        var result = new CAADNSClient.LookupResult(NAME, CAADNSClient.LookupKind.RRSET,
                List.of(record), CAADNSClient.ValidationStatus.UNTRUSTED, List.of(response));
        assertEquals(CAADNSClient.ValidationStatus.UNTRUSTED, result.assurance());
    }

    /**
     * AD-clear trusted delegation is UNCLASSIFIED; it must not claim SECURE.
     */
    @Test
    void acceptsUnclassifiedDelegatedEvidence() {
        var result = new CAADNSClient.LookupResult(NAME, CAADNSClient.LookupKind.ABSENT,
                List.of(), CAADNSClient.ValidationStatus.UNCLASSIFIED, List.of(observation(false)));
        assertEquals(CAADNSClient.ValidationStatus.UNCLASSIFIED, result.assurance());
    }

    /**
     * A positive lookup cannot claim a CAA RRset without any records.
     */
    @Test
    void rejectsEmptyPositiveAnswer() {
        assertThrows(IllegalArgumentException.class, () -> lookup(NAME, CAADNSClient.LookupKind.RRSET));
    }

    /**
     * Established absence is a single result kind and carries no records.
     * The DNS adapter is responsible for establishing that absence is real.
     */
    @Test
    void allowsEstablishedAbsence() {
        CAADNSClient.LookupResult result = lookup(NAME, CAADNSClient.LookupKind.ABSENT);
        assertEquals(CAADNSClient.LookupKind.ABSENT, result.kind());
    }

    /**
     * The adapter may return an RRset at an alias target. The record owner is
     * the terminal name even though the candidate is the original name.
     */
    @Test
    void acceptsRrsetAtAliasTarget() {
        DNSDomainName target = new DNSDomainName("target.test.");
        CAADNSClient.LookupResult result = grantLookup(target);
        assertEquals(NAME, result.candidate());
        assertEquals(target, result.records().get(0).owner());
    }

    /** All records in one RRset result must agree on their owner. */
    @Test
    void rejectsRrsetWithMixedOwners() {
        DNSDomainName target = new DNSDomainName("target.test.");
        var first = new CAADNSClient.CAARecord(NAME, 60, 0, "issue", new byte[0]);
        var second = new CAADNSClient.CAARecord(target, 60, 0, "issue", new byte[0]);
        assertThrows(IllegalArgumentException.class, () -> new CAADNSClient.LookupResult(
                NAME, CAADNSClient.LookupKind.RRSET, List.of(first, second),
                CAADNSClient.ValidationStatus.UNCLASSIFIED, List.of(observation(false))));
    }

    /**
     * Derive an aggregate DENY from a denied per-name result. There is no
     * separate aggregate outcome argument that could contradict it.
     */
    @Test
    void derivesDenyAggregateFromDeniedName() {
        Instant now = Instant.now();
        CAARequest.CertificateName name = new CAARequest.CertificateName(NAME, false);
        CAADecision.NameDecision denied = new CAADecision.NameDecision(name,
                CAADecision.Reason.ISSUER_NOT_AUTHORIZED, Optional.empty(), List.of(), Optional.empty());

        assertEquals(CAADecision.Outcome.DENY,
                new CAADecision(List.of(denied), now, now, 0L).outcome());
    }

    /**
     * An approval without DNS evidence remains invalid even though its outcome
     * is now derived from the reason.
     */
    @Test
    void refusesAnAllowDecisionWithoutDiscovery() {
        CAARequest.CertificateName name = new CAARequest.CertificateName(NAME, false);

        assertThrows(IllegalArgumentException.class, () -> new CAADecision.NameDecision(name,
                CAADecision.Reason.NO_RESTRICTION, Optional.empty(), List.of(), Optional.empty()));
    }

    /**
     * An issuer grant needs a selected RRset, not merely some DNS observations.
     * Missing/mismatched owners and an RRset before a final absence are invalid.
     */
    @Test
    void issuerAuthorizationRequiresTheSelectedOwnersRrset() {
        CAARequest.CertificateName name = new CAARequest.CertificateName(NAME, false);
        CAADNSClient.LookupResult absence = lookup(NAME, CAADNSClient.LookupKind.ABSENT);
        CAADNSClient.LookupResult grant = grantLookup(NAME);

        for (Optional<DNSDomainName> owner : List.of(Optional.<DNSDomainName>empty(), Optional.of(NAME))) {
            assertThrows(IllegalArgumentException.class, () -> new CAADecision.NameDecision(name,
                    CAADecision.Reason.ISSUER_AUTHORIZED,
                    owner, List.of(absence), Optional.empty()));
        }
        for (Optional<DNSDomainName> owner : List.of(Optional.<DNSDomainName>empty(),
                Optional.of(new DNSDomainName("other.test.")))) {
            assertThrows(IllegalArgumentException.class, () -> new CAADecision.NameDecision(name,
                    CAADecision.Reason.ISSUER_AUTHORIZED,
                    owner, List.of(grant), Optional.empty()));
        }
        assertThrows(IllegalArgumentException.class, () -> new CAADecision.NameDecision(name,
                CAADecision.Reason.ISSUER_AUTHORIZED,
                Optional.of(NAME), List.of(grant, absence), Optional.empty()));
    }

    /**
     * Keep legitimate grants at an alias target usable, and continue accepting
     * established absence as NO_RESTRICTION rather than demanding a grant.
     */
    @Test
    void approvalsRetainAliasOwnerAndEstablishedAbsence() {
        CAARequest.CertificateName name = new CAARequest.CertificateName(NAME, false);
        DNSDomainName target = new DNSDomainName("target.test.");
        CAADecision.NameDecision authorized = new CAADecision.NameDecision(name,
                CAADecision.Reason.ISSUER_AUTHORIZED,
                Optional.of(target), List.of(grantLookup(target)), Optional.empty());
        assertEquals(target, authorized.relevantOwner().orElseThrow());

        CAADecision.NameDecision unrestricted = new CAADecision.NameDecision(name,
                CAADecision.Reason.NO_RESTRICTION,
                Optional.empty(), completeAbsence(), Optional.empty());
        Instant now = Instant.now();
        assertEquals(CAADecision.Outcome.ALLOW, new CAADecision(
                List.of(unrestricted), now, now, 0L).outcome());
    }

    /**
     * Reject multiline/control text at the adapter boundary, including Unicode
     * separators that Character.isISOControl() does not identify as controls.
     */
    @Test
    void failureMessagesRejectControlsAndUnicodeLineSeparators() {
        for (String invalid : List.of("line\nbreak", "line\rbreak", "tab\there", "nul\u0000here",
                "next\u0085line", "line\u2028separator", "paragraph\u2029separator", "x".repeat(1025))) {
            assertThrows(IllegalArgumentException.class, () -> new DNSLookupException.Failure(
                    DNSLookupException.Reason.MALFORMED_RESPONSE, invalid, List.of()));
        }
    }

    /** Keep ordinary single-line Unicode and the existing length boundary usable. */
    @Test
    void failureMessagesPreserveSingleLineUnicodeAndMaximumLength() {
        for (String valid : List.of("Resolver: \u00e9chec", "x".repeat(1024))) {
            DNSLookupException.Failure failure = new DNSLookupException.Failure(
                    DNSLookupException.Reason.MALFORMED_RESPONSE, valid, List.of());
            assertEquals(valid, new DNSLookupException(failure).getMessage());
        }
    }

    /** Defensive copies still represent the same record and lookup evidence. */
    @Test
    void caaRecordEqualityUsesAllFieldsAndValueContents() {
        byte[] bytes = "ca.example".getBytes(StandardCharsets.US_ASCII);
        var original = new CAADNSClient.CAARecord(NAME, 60, 0, "issue", bytes);
        var copy = new CAADNSClient.CAARecord(original.owner(), original.ttlSeconds(),
                original.flags(), original.tag(), original.value());
        bytes[0] = 'x';
        copy.value()[0] = 'y';
        assertEquals(original, copy);
        assertEquals(original.hashCode(), copy.hashCode());
        assertEquals(1, new HashSet<>(List.of(original, copy)).size());

        // Each component participates in equality independently.
        for (var changed : List.of(
                new CAADNSClient.CAARecord(new DNSDomainName("other.test."), 60, 0, "issue", original.value()),
                new CAADNSClient.CAARecord(NAME, 61, 0, "issue", original.value()),
                new CAADNSClient.CAARecord(NAME, 60, 128, "issue", original.value()),
                new CAADNSClient.CAARecord(NAME, 60, 0, "issuewild", original.value()),
                new CAADNSClient.CAARecord(NAME, 60, 0, "issue", new byte[] {0}))) {
            assertFalse(original.equals(changed));
        }
        var observation = observation(false);
        var first = new CAADNSClient.LookupResult(NAME, CAADNSClient.LookupKind.RRSET,
                List.of(original), CAADNSClient.ValidationStatus.UNCLASSIFIED, List.of(observation));
        var second = new CAADNSClient.LookupResult(NAME, CAADNSClient.LookupKind.RRSET,
                List.of(copy), CAADNSClient.ValidationStatus.UNCLASSIFIED, List.of(observation));
        assertEquals(first, second);
        assertEquals(first.hashCode(), second.hashCode());
    }

    /** Applicable issuance properties require a policy decision even when their values are empty. */
    @Test
    void noRestrictionRequiresNonrestrictiveSelectedPolicy() {
        for (boolean wildcard : List.of(false, true)) {
            var name = new CAARequest.CertificateName(NAME, wildcard);
            for (String tag : List.of("issue", "ISSUE", "issuewild", "ISSUEWILD", "iodef", "unknown")) {
                var record = new CAADNSClient.CAARecord(NAME, 60, 0, tag,
                        ";".getBytes(StandardCharsets.US_ASCII));
                var lookup = new CAADNSClient.LookupResult(NAME, CAADNSClient.LookupKind.RRSET,
                        List.of(record), CAADNSClient.ValidationStatus.UNCLASSIFIED, List.of(observation(false)));
                boolean restricted = tag.equalsIgnoreCase("issue")
                        || wildcard && tag.equalsIgnoreCase("issuewild");
                if (restricted) {
                    assertThrows(IllegalArgumentException.class, () -> new CAADecision.NameDecision(name,
                            CAADecision.Reason.NO_RESTRICTION,
                            Optional.of(NAME), List.of(lookup), Optional.empty()), tag);
                } else {
                    var decision = new CAADecision.NameDecision(name,
                            CAADecision.Reason.NO_RESTRICTION, Optional.of(NAME), List.of(lookup), Optional.empty());
                    assertEquals(CAADecision.Outcome.ALLOW, decision.outcome());
                }
            }
        }
    }

    /** Absence requires every original parent through the TLD; the first RRset ends discovery. */
    @Test
    void approvalsRequireCompleteOrderedDiscovery() {
        var leaf = lookup(NAME, CAADNSClient.LookupKind.ABSENT);
        var parent = absence(new DNSDomainName("example.test."));
        var tld = absence(new DNSDomainName("test."));
        var grant = grantLookup(NAME);
        for (var incomplete : List.of(List.of(leaf), List.of(leaf, tld),
                List.of(parent, tld), List.of(leaf, leaf, parent, tld), List.of(grant, parent, tld))) {
            assertThrows(IllegalArgumentException.class, () -> approved(false, CAADecision.Reason.NO_RESTRICTION,
                    incomplete), incomplete.toString());
        }
        assertEquals(CAADecision.Outcome.ALLOW,
                approved(false, CAADecision.Reason.NO_RESTRICTION, completeAbsence()).outcome());
        assertEquals(CAADecision.Outcome.ALLOW,
                approved(false, CAADecision.Reason.ISSUER_AUTHORIZED, List.of(grant)).outcome());
    }

    /** Unknown critical properties block both approval reasons; recognized reporting properties remain valid. */
    @Test
    void approvalReasonsRejectUnknownCriticalProperties() {
        for (var reason : List.of(CAADecision.Reason.NO_RESTRICTION, CAADecision.Reason.ISSUER_AUTHORIZED)) {
            for (int flags : List.of(0, 1, 128)) {
                var records = new ArrayList<CAADNSClient.CAARecord>();
                records.add(new CAADNSClient.CAARecord(NAME, 60, flags, "UNKNOWN", new byte[0]));
                if (reason == CAADecision.Reason.ISSUER_AUTHORIZED) {
                    records.addAll(grantLookup(NAME).records());
                }
                var lookup = rrset(records);
                if (flags == 128) {
                    assertThrows(IllegalArgumentException.class, () -> approved(false, reason, List.of(lookup)));
                } else {
                    assertEquals(CAADecision.Outcome.ALLOW, approved(false, reason, List.of(lookup)).outcome());
                }
            }
        }
        var iodef = new CAADNSClient.CAARecord(NAME, 60, 128, "IODEF", new byte[0]);
        assertEquals(CAADecision.Outcome.ALLOW, approved(false, CAADecision.Reason.NO_RESTRICTION,
                List.of(rrset(List.of(iodef)))).outcome());
    }

    /** issuewild alone applies to a wildcard; ordinary names remain unrestricted by it. */
    @Test
    void issuerAuthorizationRequiresApplicableProperties() {
        var wildcardOnly = rrset(List.of(new CAADNSClient.CAARecord(NAME, 60, 0, "ISSUEWILD", new byte[0])));
        assertThrows(IllegalArgumentException.class, () -> approved(false,
                CAADecision.Reason.ISSUER_AUTHORIZED, List.of(wildcardOnly)));
        assertEquals(CAADecision.Outcome.ALLOW, approved(false, CAADecision.Reason.NO_RESTRICTION,
                List.of(wildcardOnly)).outcome());
        assertEquals(CAADecision.Outcome.ALLOW, approved(true, CAADecision.Reason.ISSUER_AUTHORIZED,
                List.of(wildcardOnly)).outcome());
        var reportingOnly = rrset(List.of(new CAADNSClient.CAARecord(NAME, 60, 0, "iodef", new byte[0])));
        assertThrows(IllegalArgumentException.class, () -> approved(true,
                CAADecision.Reason.ISSUER_AUTHORIZED, List.of(reportingOnly)));
    }

    /** An AD bit cannot repair untrusted leaf, parent, or alias observations in an approval. */
    @Test
    void approvalsRequireTrustedEvidenceAcrossAllDiscovery() {
        var trusted = observation(false);
        var untrusted = observation(true);
        var grant = grantLookup(NAME);
        for (var responses : List.of(List.of(untrusted), List.of(untrusted, trusted), List.of(trusted, untrusted))) {
            var result = new CAADNSClient.LookupResult(NAME, CAADNSClient.LookupKind.RRSET,
                    grant.records(), CAADNSClient.ValidationStatus.UNTRUSTED, responses);
            assertThrows(IllegalArgumentException.class,
                    () -> approved(false, CAADecision.Reason.ISSUER_AUTHORIZED, List.of(result)));
        }
        // A trusted leaf cannot hide an untrusted parent or TLD absence.
        for (int position = 0; position < completeAbsence().size(); position++) {
            var discovery = new ArrayList<>(completeAbsence());
            var original = discovery.get(position);
            var badResponse = new CAADNSClient.ResponseObservation("fixture", original.candidate(), 0, true,
                    "fixture", Optional.empty());
            discovery.set(position, new CAADNSClient.LookupResult(original.candidate(),
                    original.kind(), List.of(), CAADNSClient.ValidationStatus.UNTRUSTED, List.of(badResponse)));
            assertThrows(IllegalArgumentException.class,
                    () -> approved(false, CAADecision.Reason.NO_RESTRICTION, discovery));
        }
        DNSDomainName target = new DNSDomainName("target.test.");
        var aliased = grantLookup(target);
        var untrustedTarget = new CAADNSClient.ResponseObservation("fixture", target, 0, true,
                "fixture", Optional.empty());
        var aliasLookup = new CAADNSClient.LookupResult(NAME, CAADNSClient.LookupKind.RRSET,
                aliased.records(), CAADNSClient.ValidationStatus.UNTRUSTED,
                List.of(trusted, untrustedTarget));
        Instant now = Instant.now();
        assertThrows(IllegalArgumentException.class, () -> new CAADecision(
                List.of(approved(false, CAADecision.Reason.ISSUER_AUTHORIZED, List.of(aliasLookup))), now, now, 0));
        var failed = new CAADecision.NameDecision(new CAARequest.CertificateName(NAME, false),
                CAADecision.Reason.DNS_FAILURE, Optional.empty(), List.of(),
                Optional.of(new DNSLookupException.Failure(DNSLookupException.Reason.VALIDATION_FAILURE,
                        "untrusted response", List.of(untrusted))));
        assertEquals(List.of(untrusted), failed.failure().orElseThrow().partialObservations());
    }

    private static CAADecision.NameDecision approved(boolean wildcard, CAADecision.Reason reason,
            List<CAADNSClient.LookupResult> discovery) {
        var last = discovery.get(discovery.size() - 1);
        var owner = last.kind() == CAADNSClient.LookupKind.RRSET
                ? Optional.of(last.records().get(0).owner()) : Optional.<DNSDomainName>empty();
        return new CAADecision.NameDecision(new CAARequest.CertificateName(NAME, wildcard),
                reason, owner, discovery, Optional.empty());
    }

    private static CAADNSClient.LookupResult rrset(List<CAADNSClient.CAARecord> records) {
        DNSDomainName owner = records.get(0).owner();
        return new CAADNSClient.LookupResult(NAME, CAADNSClient.LookupKind.RRSET, records,
                CAADNSClient.ValidationStatus.UNCLASSIFIED, List.of(observation(owner)));
    }

    private static CAADNSClient.LookupResult absence(DNSDomainName name) {
        var response = new CAADNSClient.ResponseObservation("fixture", name, 0, false,
                "fixture", Optional.empty());
        return new CAADNSClient.LookupResult(name, CAADNSClient.LookupKind.ABSENT,
                List.of(), CAADNSClient.ValidationStatus.UNCLASSIFIED, List.of(response));
    }

    private static List<CAADNSClient.LookupResult> completeAbsence() {
        return List.of(absence(NAME), absence(new DNSDomainName("example.test.")), absence(new DNSDomainName("test.")));
    }

    private static CAADNSClient.ResponseObservation observation(boolean ad) {
        return new CAADNSClient.ResponseObservation("fixture", NAME, 0, ad,
                "fixture", Optional.empty());
    }

    private static CAADNSClient.ResponseObservation observation(DNSDomainName question) {
        return new CAADNSClient.ResponseObservation("fixture", question, 0, false,
                "fixture", Optional.empty());
    }

    private static CAADNSClient.LookupResult grantLookup(DNSDomainName terminal) {
        CAADNSClient.CAARecord record = new CAADNSClient.CAARecord(terminal, 60, 0, "issue",
                "ca.example".getBytes(StandardCharsets.US_ASCII));
        return new CAADNSClient.LookupResult(NAME, CAADNSClient.LookupKind.RRSET,
                List.of(record), CAADNSClient.ValidationStatus.UNCLASSIFIED, List.of(observation(terminal)));
    }

    private static CAADNSClient.LookupResult lookup(DNSDomainName candidate, CAADNSClient.LookupKind kind) {
        return new CAADNSClient.LookupResult(candidate, kind, List.of(),
                CAADNSClient.ValidationStatus.UNCLASSIFIED, List.of(observation(candidate)));
    }
}
