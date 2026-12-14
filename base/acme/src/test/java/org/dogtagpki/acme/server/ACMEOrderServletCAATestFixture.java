// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.dogtagpki.acme.ACMEAccount;
import org.dogtagpki.acme.ACMENonce;
import org.dogtagpki.acme.ACMEOrder;
import org.dogtagpki.acme.JWK;
import org.dogtagpki.acme.JWS;
import org.dogtagpki.acme.caa.CAADNSClient;
import org.dogtagpki.acme.caa.CAADNSClientProvider;
import org.dogtagpki.acme.caa.DNSDomainName;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.dogtagpki.acme.database.InMemoryDatabase;
import org.dogtagpki.acme.issuer.ACMEIssuer;
import org.mozilla.jss.netscape.security.pkcs.PKCS10;

/** HTTP, engine and DNS doubles for the CAA finalization servlet tests. */
final class ACMEOrderServletCAATestFixture {

    /**
     * Builds an ACME finalize payload from a real CSR and invokes the actual servlet handler.
     */
    static void finalizeOrder(RecordingEngine engine, String csrResource) throws Exception {
        String pem;
        try (InputStream input = ACMEOrderServletCAATestFixture.class.getResourceAsStream(csrResource)) {
            assertNotNull(input);
            pem = new String(input.readAllBytes(), StandardCharsets.US_ASCII);
        }
        String encoded = pem.replace("-----BEGIN CERTIFICATE REQUEST-----", "")
                .replace("-----END CERTIFICATE REQUEST-----", "");
        byte[] csr = Base64.getMimeDecoder().decode(encoded);
        String payload =
                "{\"csr\":\"" + Base64.getUrlEncoder().withoutPadding().encodeToString(csr) + "\"}";
        ACMEOrderServlet servlet = new ACMEOrderServlet();
        servlet.engine = engine;
        servlet.finalizeOrder(
                request("/order-1/finalize", jws(payload)), response(new HashMap<>()));
    }

    /**
     * Encodes the handler input; the recording engine replaces JWS authentication, not CSR
     * verification.
     */
    static String jws(String payload) throws Exception {
        JWS jws = new JWS();
        String header =
                "{\"kid\":\"https://acme.example/acme/acct/account-1\",\"nonce\":\"test\",\"alg\":\"RS256\"}";
        jws.setProtectedHeader(Base64.getUrlEncoder().withoutPadding()
                .encodeToString(header.getBytes(StandardCharsets.UTF_8)));
        jws.setPayload(Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.getBytes(StandardCharsets.UTF_8)));
        return jws.toJSON();
    }

    /**
     * Supplies only the HTTP request methods used by these handlers; unexpected access fails the
     * test.
     */
    static HttpServletRequest request(String path, String body) {
        // Implement the small servlet interface surface needed here. Each
        // unexpected method fails visibly instead of returning a mock default.
        ClassLoader loader = ACMEOrderServletCAATestFixture.class.getClassLoader();
        return (HttpServletRequest) Proxy.newProxyInstance(
                loader, new Class<?>[] {HttpServletRequest.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getPathInfo":
                            return path;
                        case "getContextPath":
                            return "/acme";
                        case "getRequestURL":
                            return new StringBuffer("http://internal-proxy.example/acme" + path);
                        case "getReader":
                            return new BufferedReader(new StringReader(body));
                        default:
                            throw new AssertionError("Unexpected request method: " + method.getName());
                    }
                });
    }

    /**
     * Captures headers and accepts the response writer without a servlet container.
     */
    static HttpServletResponse response(Map<String, String> headers) {
        return response(headers, new StringWriter());
    }

    static HttpServletResponse response(Map<String, String> headers, StringWriter body) {
        PrintWriter writer = new PrintWriter(body);
        ClassLoader loader = ACMEOrderServletCAATestFixture.class.getClassLoader();
        return (HttpServletResponse) Proxy.newProxyInstance(
                loader, new Class<?>[] {HttpServletResponse.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getWriter":
                            return writer;
                        case "setHeader":
                        case "addHeader":
                            headers.put((String) args[0], (String) args[1]);
                            return null;
                        case "setStatus":
                            return null;
                        default:
                            throw new AssertionError("Unexpected response method: " + method.getName());
                    }
                });
    }

    /**
     * Replaces HTTP authentication and persistence boundaries while retaining
     * actual CSR validation.
     */
    static final class RecordingEngine extends ACMEEngine {
        final ACMEAccount account = new ACMEAccount();
        final ACMEOrder order = new ACMEOrder();
        final List<String> events = new ArrayList<>();
        Runnable onIssuerAccess = () -> {};
        boolean failInvalidPersistence;

        private final InMemoryDatabase database =
                new InMemoryDatabase() {
                    @Override
                    public void updateOrder(ACMEOrder order) throws Exception {
                        events.add("persist-" + order.getStatus());
                        if (failInvalidPersistence && "invalid".equals(order.getStatus())) {
                            throw new IllegalStateException("Fixture persistence failed");
                        }
                        super.updateOrder(order);
                    }
                };

        RecordingEngine() {
            setDatabase(database);
        }

        @Override
        public ACMEIssuer getIssuer() {
            onIssuerAccess.run();
            return super.getIssuer();
        }

        @Override
        public void validateNonce(String value) {
            events.add("nonce");
        }

        @Override
        public void validateJWS(JWS jws, String algorithm, JWK key) {
            events.add("jws");
        }

        @Override
        public String generateThumbprint(JWK key) {
            return account.getID();
        }

        @Override
        public ACMEAccount getAccount(String id) {
            assertEquals(account.getID(), id);
            return account;
        }

        @Override
        public ACMEAccount getAccount(String id, boolean validate) {
            return getAccount(id);
        }

        @Override
        public ACMEOrder getOrder(ACMEAccount account, String id) {
            assertEquals(order.getID(), id);
            return order;
        }

        @Override
        public void updateOrder(ACMEAccount account, ACMEOrder order) {
            events.add("persist-" + order.getStatus());
        }

        @Override
        public void validateCSR(ACMEAccount account, ACMEOrder order, PKCS10 csr) throws Exception {
            events.add("csr");
            super.validateCSR(account, order, csr);
        }

        @Override
        public ACMEPolicy getPolicy() {
            return new ACMEPolicy(new ACMEPolicyConfig());
        }

        @Override
        public ACMENonce createNonce() {
            ACMENonce nonce = new ACMENonce();
            nonce.setID("next");
            return nonce;
        }
    }

    /**
     * Public for configuration loading; this deterministic provider is test-only.
     */
    public static final class Provider implements CAADNSClientProvider, CAADNSClient {
        static RecordingEngine engine;
        static String value;
        static DNSLookupException.Reason failure;
        static int rcode;
        static Optional<CAADNSClient.ExtendedError> extendedError;
        static Runnable onLookup;

        @Override
        public CAADNSClient open(Config config) {
            return this;
        }

        @Override
        public void close() {}

        @Override
        public LookupResult resolveCaa(DNSDomainName name, LookupBudget budget)
                throws DNSLookupException {
            engine.events.add("dns");
            budget.reserveQuery();
            onLookup.run();
            ResponseObservation observation =
                    new ResponseObservation("fixture", name, rcode, false, "fixture", extendedError);
            if (failure != null) {
                throw new DNSLookupException(
                        new DNSLookupException.Failure(
                                failure, "fixture error", List.of(observation)));
            }
            CAARecord record = new CAARecord(name, 60, 0, "issue", value.getBytes(StandardCharsets.US_ASCII));
            return new LookupResult(name, LookupKind.RRSET, List.of(record),
                    ValidationStatus.UNCLASSIFIED, List.of(observation));
        }
    }
}
