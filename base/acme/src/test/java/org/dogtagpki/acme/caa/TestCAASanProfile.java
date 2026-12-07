// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Shared deterministic DNS client and scenario builders for CAA budget tests
 * and the opt-in limit profile. It performs no real DNS work.
 */
public final class TestCAASanProfile {
    public static final String ISSUER = "ca.example";

    private TestCAASanProfile() {
    }

    public static DNSDomainName domain(String value) {
        return new DNSDomainName(value);
    }

    public static CAARequest.CertificateName name(String value) {
        return new CAARequest.CertificateName(domain(value), false);
    }

    public static List<CAARequest.CertificateName> sharedNames(int count) {
        List<CAARequest.CertificateName> names = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            names.add(name("n" + i + ".shared.test."));
        }
        return names;
    }

    public static List<CAARequest.CertificateName> directNames(int count, String suffix) {
        List<CAARequest.CertificateName> names = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            names.add(name("n" + i + "." + suffix));
        }
        return names;
    }

    public static List<CAARequest.CertificateName> unrelatedNames(int count) {
        List<CAARequest.CertificateName> names = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            names.add(name("n" + i + ".d" + i + ".test."));
        }
        return names;
    }

    public static List<CAARequest.CertificateName> deepUnrelatedNames(int count) {
        List<CAARequest.CertificateName> names = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            names.add(name("n" + i + ".d" + i + ".sub" + i + ".test."));
        }
        return names;
    }

    public static List<CAARequest.CertificateName> unrelatedNamesAcrossTlds(int count) {
        List<CAARequest.CertificateName> names = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            names.add(name("n" + i + ".d" + i + ".tld" + i + "."));
        }
        return names;
    }

    public static List<CAARequest.CertificateName> wildcardPairs(int count, String suffix) {
        List<CAARequest.CertificateName> names = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            DNSDomainName base = domain("n" + i + "." + suffix);
            names.add(new CAARequest.CertificateName(base, false));
            names.add(new CAARequest.CertificateName(base, true));
        }
        return names;
    }

    public static Result run(List<CAARequest.CertificateName> names,
            Set<DNSDomainName> grants, CAAPolicy.Limits limits, long queryDelayMillis) {
        Client client = new Client(grants, queryDelayMillis);
        CAAPolicy policy = new CAAPolicy(Set.of(ISSUER), limits);
        long started = System.nanoTime();
        CAADecision decision;
        try (DefaultCAAValidator validator = new DefaultCAAValidator(client, policy)) {
            decision = validator.validate(new CAARequest(names, Map.of()));
        }
        return new Result(decision, client.queries,
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
    }

    public record Result(CAADecision decision, int queries, long elapsedMillis) {
    }

    private static final class Client implements CAADNSClient {
        private final Set<DNSDomainName> grants;
        private final long queryDelayMillis;
        private int queries;

        private Client(Set<DNSDomainName> grants, long queryDelayMillis) {
            this.grants = grants;
            this.queryDelayMillis = queryDelayMillis;
        }

        @Override
        public LookupResult resolveCaa(DNSDomainName candidate, LookupBudget budget)
                throws DNSLookupException {
            budget.reserveQuery();
            queries++;
            if (queryDelayMillis > 0) {
                try {
                    Thread.sleep(queryDelayMillis);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw DefaultCAAValidator.failure(
                            DNSLookupException.Reason.CANCELLED, "CAA profile interrupted");
                }
            }

            if (!grants.contains(candidate)) {
                return new LookupResult(candidate, LookupKind.ABSENT, List.of(),
                        ValidationStatus.UNCLASSIFIED, List.of(observation(candidate, 3)));
            }
            CAARecord record = new CAARecord(candidate, 60, 0, "issue",
                    ISSUER.getBytes(StandardCharsets.US_ASCII));
            return new LookupResult(candidate, LookupKind.RRSET, List.of(record),
                    ValidationStatus.UNCLASSIFIED, List.of(observation(candidate, 0)));
        }

        private static ResponseObservation observation(DNSDomainName candidate, int rcode) {
            return new ResponseObservation("profile", candidate, rcode, false,
                    "fixture", Optional.empty());
        }

        @Override
        public void close() {
        }
    }
}
