// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.server;

import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Optional;

import org.dogtagpki.acme.ACMEAccount;
import org.dogtagpki.acme.ACMEAuthorization;
import org.dogtagpki.acme.ACMEChallenge;
import org.dogtagpki.acme.ACMEIdentifier;
import org.dogtagpki.acme.ACMEOrder;
import org.dogtagpki.acme.caa.CAADNSClient;
import org.dogtagpki.acme.caa.CAADNSClientProvider;
import org.dogtagpki.acme.caa.DNSDomainName;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.dogtagpki.acme.database.InMemoryDatabase;
import org.mozilla.jss.netscape.security.pkcs.PKCS10;

/** Engine and DNS doubles shared by the CAA host-boundary tests. */
final class ACMEEngineCAATestFixture {

    static final List<String> EVENTS = new ArrayList<>();

    /**
     * Public CSR fixtures contain no private keys; signature verification is a separate stage.
     */
    static PKCS10 readCSR(String resource) throws Exception {
        String pem;
        try (InputStream stream = ACMEEngineCAATestFixture.class.getResourceAsStream(resource)) {
            assertNotNull(stream);
            pem = new String(stream.readAllBytes(), StandardCharsets.US_ASCII);
        }
        String encoded = pem.replace("-----BEGIN CERTIFICATE REQUEST-----", "")
                .replace("-----END CERTIFICATE REQUEST-----", "");
        byte[] der = Base64.getMimeDecoder().decode(encoded);
        return new PKCS10(der, false);
    }

    /**
     * Creates one current account-owned DNS authorization with a successful DNS-01 challenge.
     */
    static ACMEAuthorization authorization() {
        ACMEAuthorization authz = new ACMEAuthorization();
        authz.setID("authz-1");
        authz.setAccountID("account-1");
        authz.setStatus("valid");
        authz.setIdentifier(new ACMEIdentifier("dns", "www.example.com"));
        authz.setExpirationTime(new Date(System.currentTimeMillis() + 60000));
        ACMEChallenge challenge = new ACMEChallenge();
        challenge.setType("dns-01");
        challenge.setStatus("valid");
        challenge.setValidationTime(new Date(1));
        authz.setChallenges(List.of(challenge));
        return authz;
    }

    /**
     * Records engine boundaries while isolating CA submission. Terminal order
     * writes go through the real validation and persistence path so tests can
     * configure retention policy; the recording database reports them.
     */
    static final class Engine extends ACMEEngine {
        ACMEPolicy policy = new ACMEPolicy(new ACMEPolicyConfig());

        private final InMemoryDatabase database =
                new InMemoryDatabase() {
                    @Override
                    public void updateOrder(ACMEOrder order) throws Exception {
                        EVENTS.add("persist-" + order.getStatus());
                        super.updateOrder(order);
                    }
                };

        Engine() {
            setDatabase(database);
        }

        @Override
        public ACMEPolicy getPolicy() {
            return policy;
        }
    }

    /**
     * Public for configuration loading; this provider exists only in the test classpath.
     */
    public static final class Provider implements CAADNSClientProvider, CAADNSClient {
        static String value;
        static boolean fail;
        static int opens;
        static int closes;
        static DNSLookupException.Reason failureReason;
        static ACMEOrder orderToExpire;

        @Override
        public CAADNSClient open(Config config) {
            opens++;
            return this;
        }

        @Override
        public LookupResult resolveCaa(DNSDomainName name, LookupBudget budget)
                throws DNSLookupException {
            EVENTS.add("dns");
            budget.reserveQuery();
            if (orderToExpire != null) {
                // Expire processing retention during DNS without a timed wait.
                orderToExpire.setExpirationTime(new Date(1));
                EVENTS.add("expire-processing");
            }
            if (fail) {
                throw new DNSLookupException(new DNSLookupException.Failure(
                        failureReason, "fixture failure", List.of()));
            }
            CAARecord record = new CAARecord(name, 60, 0, "issue", value.getBytes(StandardCharsets.US_ASCII));
            ResponseObservation response = new ResponseObservation("fixture", name, 0, false,
                    "fixture", Optional.empty());
            return new LookupResult(name, LookupKind.RRSET, List.of(record),
                    ValidationStatus.UNCLASSIFIED, List.of(response));
        }

        @Override
        public void close() {
            closes++;
        }
    }
}
