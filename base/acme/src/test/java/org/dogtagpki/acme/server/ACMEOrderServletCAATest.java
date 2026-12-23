// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.server;

import static org.dogtagpki.acme.server.ACMEEngineCAATestFixture.authorization;
import static org.dogtagpki.acme.server.ACMEOrderServletCAATestFixture.jws;
import static org.dogtagpki.acme.server.ACMEOrderServletCAATestFixture.request;
import static org.dogtagpki.acme.server.ACMEOrderServletCAATestFixture.response;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.logging.Handler;
import java.util.logging.LogRecord;

import javax.servlet.http.HttpServletResponse;

import org.dogtagpki.acme.ACMEAuthorization;
import org.dogtagpki.acme.ACMEException;
import org.dogtagpki.acme.ACMEIdentifier;
import org.dogtagpki.acme.ACMEOrder;
import org.dogtagpki.acme.caa.CAADNSClient;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.dogtagpki.acme.issuer.ACMEIssuer;
import org.dogtagpki.acme.server.ACMEOrderServletCAATestFixture.Provider;
import org.dogtagpki.acme.server.ACMEOrderServletCAATestFixture.RecordingEngine;
import org.dogtagpki.acme.validator.DNS01Validator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.mozilla.jss.CryptoManager;
import org.mozilla.jss.InitializationValues;
import org.mozilla.jss.netscape.security.pkcs.PKCS10;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Tests CAA enforcement in the actual ACME finalization servlet.
 *
 * Requests use real CSR fixtures and signature verification. HTTP request and
 * response doubles avoid a servlet container, while the recording engine
 * replaces JWS authentication, persistence and CA submission. Assertions pin
 * the CSR -> CAA -> issuer sequence, persisted order outcomes, canonical account
 * URLs and operator-facing CAA logs. Full HTTP/JWS and CA enrollment remain the
 * responsibility of external system testing.
 */
public class ACMEOrderServletCAATest {
    @TempDir
    Path directory;
    private RecordingEngine engine;
    private ACMEEngine previousEngine;
    private final List<String> logs = new ArrayList<>();
    private final Handler logCapture =
            new Handler() {
                @Override
                public void publish(LogRecord record) {
                    logs.add(record.getMessage());
                }

                @Override
                public void flush() {}

                @Override
                public void close() {}
            };

    @BeforeAll
    static void initializeSignatureVerification() throws Exception {
        if (!CryptoManager.isInitialized()) {
            InitializationValues values = new InitializationValues("");
            values.noCertDB = true;
            values.noModDB = true;
            CryptoManager.initialize(values);
        }
    }

    /**
     * Starts each case with one current account, authorization and CSR.
     */
    @BeforeEach
    void prepare() throws Exception {
        previousEngine = ACMEEngine.INSTANCE;
        engine = new RecordingEngine();
        engine.setID("acme");
        engine.setContextPath("/acme");
        Path config = directory.resolve("engine.conf");
        // Origin-only configuration must produce the actual /acme account URL.
        Files.writeString(config, "baseURL=https://acme.example\n");
        engine.loadEngineConfig(config.toString());

        engine.account.setID("account-1");
        engine.account.setStatus("valid");
        engine.order.setID("order-1");
        engine.order.setStatus("ready");
        engine.order.setAccountID("account-1");
        engine.order.setAuthzIDs(new String[] {"authz-1"});
        engine.getDatabase().addAuthorization(authorization());

        engine.setIssuer(
                new ACMEIssuer() {
                    @Override
                    public String issueCertificate(PKCS10 csr) {
                        engine.events.add("issue");
                        return "certificate-1";
                    }
                });
        Provider.engine = engine;
        Provider.value =
                "ca.example;accounturi=https://acme.example/acme/acct/account-1;validationmethods=dns-01";
        Provider.failure = null;
        Provider.rcode = 0;
        Provider.extendedError = Optional.empty();
        Provider.onLookup = () -> {};
        java.util.logging.Logger.getLogger(ACMECAAValidator.class.getName()).addHandler(logCapture);
    }

    @AfterEach
    void close() {
        engine.shutdownCAA();
        ACMEEngine.INSTANCE = previousEngine;
        Provider.engine = null;
        java.util.logging.Logger.getLogger(ACMECAAValidator.class.getName())
                .removeHandler(logCapture);
    }

    /**
     * Exercise real finalization and CSR verification, then check event ordering and bounded CAA
     * logs.
     */
    @Test
    void servletChecksCsrAndCaaBeforeIssuingAndPersistingValidOrder() throws Exception {
        configure(true);
        finalizeOrder("caa-issuance.csr");
        // The issuer must appear after DNS, and valid persistence after
        // the issuer. Earlier HTTP/JWS checks still run in their normal order.
        assertEquals(
                List.of(
                        "nonce",
                        "jws",
                        "persist-processing",
                        "csr",
                        "dns",
                        "issue",
                        "persist-valid"),
                engine.events);
        assertEquals("valid", engine.order.getStatus());
        assertEquals("certificate-1", engine.order.getCertID());
        assertTrue(hasLogMessage("evaluation=ALLOW"));
        assertTrue(hasLogMessage("evaluation=accepted"));
        assertFalse(hasLogMessage("/acct/"), "CAA logs must not contain account URLs");
    }

    /** Shutdown at issuer handoff is a service failure and leaves a terminal order error. */
    @Test
    void shutdownDuringIssuerPreparationReportsUnavailableAndInvalidatesOrder() throws Exception {
        configure(true);
        engine.setIssuer(new ACMEIssuer() {
            @Override
            public String issueCertificate(PKCS10 csr, SubmissionCheck submission) throws Exception {
                engine.shutdownCAA();
                submission.check();
                throw new AssertionError("Closed gate permitted enrollment");
            }
        });

        ACMEException error = assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr"));
        assertUnavailableOrder(error);
        assertTrue(hasLogMessage("evaluation=accepted"));
        assertTrue(hasLogMessage("submission=blocked reason=CLOSED"));
        assertFalse(hasLogMessage("submission=permitted"));
    }

    /** A closed gate produces the same service problem before any DNS or issuer work. */
    @Test
    void shutdownBeforeFinalizationReportsUnavailableWithoutDns() throws Exception {
        configure(true);
        engine.shutdownCAA();
        assertUnavailableOrder(assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr")));
        assertFalse(engine.events.contains("dns"));
    }

    /** Cancellation reported by DNS during shutdown must not be translated into a DNS problem. */
    @Test
    void shutdownDuringDnsReportsTheLifecycleProblem() throws Exception {
        configure(true);
        Provider.onLookup = engine::shutdownCAA;
        assertUnavailableOrder(assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr")));
        assertTrue(engine.events.contains("dns"));
        assertFalse(hasLogMessage("evaluation=accepted"));
    }

    /** A disabled gate still rechecks shutdown immediately before calling the legacy issuer. */
    @Test
    void disabledGuardBlocksShutdownBetweenInitialCheckAndIssuerEntry() throws Exception {
        configure(false);
        engine.onIssuerAccess = engine::shutdownCAA;
        assertUnavailableOrder(assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr")));
        assertFalse(engine.events.contains("dns"));
    }

    /** Lifecycle error persistence may fail too; that failure must still suppress submission. */
    @Test
    void shutdownPersistenceFailureStillBlocksIssuerSubmission() throws Exception {
        configure(true);
        engine.shutdownCAA();
        engine.failInvalidPersistence = true;
        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> finalizeOrder("caa-issuance.csr"));
        assertEquals("Fixture persistence failed", error.getMessage());
        assertFalse(engine.events.contains("issue"));
        assertNull(engine.order.getCertID());
    }

    /** Caller cancellation after allowance is a service failure, not a DNS policy error. */
    @Test
    void cancelledApprovalReportsUnavailableAndInvalidatesOrder() throws Exception {
        configure(true);
        engine.setIssuer(new ACMEIssuer() {
            @Override
            public String issueCertificate(PKCS10 csr, SubmissionCheck submission) throws Exception {
                Thread.currentThread().interrupt();
                submission.check();
                throw new AssertionError("Cancelled approval permitted enrollment");
            }
        });
        try {
            ACMEException error = assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr"));
            assertTrue(Thread.currentThread().isInterrupted());
            assertUnavailableOrder(error, "CANCELLED");
            assertTrue(hasLogMessage("reason=CANCELLED evaluation=ALLOW"));
        } finally {
            // Do not leak the simulated request interruption into another test.
            Thread.interrupted();
        }
    }

    /** An allowed decision can expire during preparation without becoming a DNS failure. */
    @Test
    @Timeout(25)
    void expiredApprovalReportsUnavailableAndInvalidatesOrder() throws Exception {
        configure(true);
        engine.setIssuer(new ACMEIssuer() {
            @Override
            public String issueCertificate(PKCS10 csr, SubmissionCheck submission) throws Exception {
                // Use the normal ten-second allowance to reach preparation on
                // slow workers. The real guard ends this loop at its deadline.
                while (true) {
                    submission.check();
                    Thread.sleep(10);
                }
            }
        });
        ACMEException error = assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr"));
        assertUnavailableOrder(error, "EXPIRED");
        assertTrue(hasLogMessage("reason=EXPIRED evaluation=ALLOW"));
    }

    @Test
    void oversizedNewOrderIsRejectedBeforeCreatingAuthorizations() throws Exception {
        configure(true);
        ACMEIdentifier[] names = new ACMEIdentifier[129];
        for (int i = 0; i < names.length; i++) {
            names[i] = new ACMEIdentifier("dns", "name" + i + ".example.com");
        }
        ACMEOrder order = new ACMEOrder();
        order.setIdentifiers(names);
        ACMENewOrderServlet servlet = new ACMENewOrderServlet();
        servlet.engine = engine;
        ACMEException error = assertThrows(ACMEException.class,
                () -> servlet.createNewOrder(request("/new-order", jws(order.toJSON())), response(new HashMap<>())));
        assertEquals(400, error.getCode());
        assertEquals("urn:ietf:params:acme:error:rejectedIdentifier", error.getError().getType());
        assertEquals(List.of("nonce", "jws"), engine.events);
    }

    @Test
    void newOrderCreatesOneAuthorizationPerDistinctIdentifier() throws Exception {
        configure(true);
        engine.random = new SecureRandom();
        engine.addValidator("dns-01", new DNS01Validator());
        ACMEOrder order = new ACMEOrder();
        order.setIdentifiers(new ACMEIdentifier[] {
            new ACMEIdentifier("dns", "example.org"),
            new ACMEIdentifier("dns", "*.example.org"),
            new ACMEIdentifier("dns", "Example.ORG"),
            new ACMEIdentifier("dns", "example.org"),
            new ACMEIdentifier("dns", "*.EXAMPLE.org"),
            new ACMEIdentifier("dns", "www.example.org")
        });
        ACMENewOrderServlet servlet = new ACMENewOrderServlet();
        servlet.engine = engine;
        Map<String, String> headers = new HashMap<>();

        servlet.createNewOrder(request("/new-order", jws(order.toJSON())), response(headers));

        String location = headers.get("Location");
        ACMEOrder stored = engine.getDatabase().getOrder(location.substring(location.lastIndexOf('/') + 1));
        assertEquals(
                List.of("example.org", "*.example.org", "www.example.org"),
                Arrays.stream(stored.getIdentifiers()).map(ACMEIdentifier::getValue).toList());
        List<String> authorized = new ArrayList<>();
        for (String authzID : stored.getAuthzIDs()) {
            ACMEAuthorization authz = engine.getDatabase().getAuthorization(authzID);
            boolean wildcard = authz.getWildcard();
            authorized.add((wildcard ? "*." : "") + authz.getIdentifier().getValue());
        }
        assertEquals(List.of("example.org", "*.example.org", "www.example.org"), authorized);
    }

    private void assertUnavailableOrder(ACMEException error) {
        assertUnavailableOrder(error, "CLOSED");
    }

    private void assertUnavailableOrder(ACMEException error, String reason) {
        assertEquals(HttpServletResponse.SC_SERVICE_UNAVAILABLE, error.getCode());
        assertEquals("urn:ietf:params:acme:error:serverInternal", error.getError().getType());
        assertEquals("invalid", engine.order.getStatus());
        assertTrue(engine.order.getError().contains("acme:error:serverInternal"));
        assertNull(engine.order.getCertID());
        assertFalse(engine.events.contains("issue"));
        assertTrue(engine.events.contains("persist-invalid"));
        assertTrue(hasLogMessage("submission=blocked reason=" + reason));
    }

    /**
     * The actual servlet must persist denial and return without attaching a certificate to the
     * order.
     */
    @Test
    void servletDenialPersistsInvalidOrderAndNeverInvokesIssuer() throws Exception {
        configure(true);
        Provider.value = ";";
        ACMEException error =
                assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr"));
        assertEquals("urn:ietf:params:acme:error:caa", error.getError().getType());
        assertEquals(
                List.of("nonce", "jws", "persist-processing", "csr", "dns", "persist-invalid"),
                engine.events);
        assertEquals("invalid", engine.order.getStatus());
        assertNull(engine.order.getCertID());
        assertTrue(engine.order.getError().contains("acme:error:caa"));

        StringWriter body = new StringWriter();
        ACMEOrderServlet servlet = new ACMEOrderServlet();
        servlet.engine = engine;
        servlet.order(request("/order-1", jws("")), response(new HashMap<>(), body));
        JsonNode stored = new ObjectMapper().readTree(body.toString());
        assertTrue(stored.get("error").isObject());
        assertEquals("urn:ietf:params:acme:error:caa", stored.get("error").get("type").asText());
    }

    /**
     * A timeout retains its typed reason and partial DNS observation while preventing issuer
     * submission.
     */
    @Test
    void servletDnsFailurePreservesTypedOperationalReasonAndBlocksIssuer() throws Exception {
        configure(true);
        Provider.failure = DNSLookupException.Reason.TIMEOUT;
        ACMEException error =
                assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr"));
        assertEquals("urn:ietf:params:acme:error:dns", error.getError().getType());
        assertEquals("invalid", engine.order.getStatus());
        assertNull(engine.order.getCertID());
        assertFalse(engine.events.contains("issue"));
        assertTrue(hasLogMessage("dnsFailure=TIMEOUT"));
        assertTrue(hasLogMessage("ad=false"));
        assertTrue(hasLogMessage("submission=blocked"));
        assertFalse(hasLogMessage("evaluation=accepted"));
    }

    /**
     * Account binding failures should identify the failed restriction without
     * publishing either the requesting account URI or the DNS record value.
     */
    @Test
    void accountMismatchHasItsOwnLogReason() throws Exception {
        configure(true);
        Provider.value = "ca.example;accounturi=https://acme.example/acme/acct/other-account";

        assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr"));

        assertTrue(hasLogMessage("reason=ACCOUNT_NOT_AUTHORIZED"));
        assertTrue(hasLogMessage("submission=blocked reason=EVALUATION evaluation=DENY"));
        assertFalse(hasLogMessage("other-account"));
        assertFalse(hasLogMessage("/acct/"));
        assertFalse(engine.events.contains("issue"));
    }

    /**
     * A method mismatch should show the successful method supplied by ACME,
     * allowing an operator to distinguish it from an issuer mismatch.
     */
    @Test
    void methodMismatchLogsTheMethodUsed() throws Exception {
        configure(true);
        Provider.value = "ca.example;validationmethods=http-01";

        assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr"));

        assertTrue(hasLogMessage("reason=VALIDATION_METHOD_NOT_AUTHORIZED"));
        assertTrue(hasLogMessage("method=dns-01"));
        assertFalse(engine.events.contains("issue"));
    }

    /**
     * Expired ownership facts must stop issuance before DNS and produce a safe
     * context category rather than logging stored authorization contents.
     */
    @Test
    void missingAuthorizationLogsContextFailureBeforeDns() throws Exception {
        configure(true);
        engine.getDatabase().getAuthorization("authz-1").setExpirationTime(new Date(1));

        ACMEException error = assertThrows(ACMEException.class,
                () -> finalizeOrder("caa-issuance.csr"));

        assertEquals("urn:ietf:params:acme:error:unauthorized", error.getError().getType());
        assertTrue(hasLogMessage("submission=blocked reason=CONTEXT contextFailure=MISSING_AUTHORIZATION"));
        assertFalse(hasLogMessage("/acct/"));
        assertFalse(engine.events.contains("dns"));
        assertFalse(engine.events.contains("issue"));
    }

    /**
     * DNSSEC errors keep their numeric codes and gain readable labels. The
     * resolver's optional diagnostic text is untrusted and stays out of logs.
     */
    @Test
    void dnssecFailureLogsCodeNamesWithoutDiagnosticText() throws Exception {
        configure(true);
        Provider.failure = DNSLookupException.Reason.VALIDATION_FAILURE;
        Provider.rcode = 2;
        Map<Integer, String> labels = Map.of(
                1, "UNSUPPORTED_DNSKEY_ALGORITHM",
                2, "UNSUPPORTED_DS_DIGEST_TYPE",
                6, "DNSSEC_BOGUS",
                25, "SIGNATURE_EXPIRED_BEFORE_VALID",
                27, "UNSUPPORTED_NSEC3_ITERATIONS_VALUE");
        for (Map.Entry<Integer, String> entry : labels.entrySet()) {
            engine.order.setStatus("ready");
            engine.events.clear();
            logs.clear();
            Provider.extendedError = Optional.of(new CAADNSClient.ExtendedError(
                    entry.getKey(), Optional.of("private resolver diagnostic\ninjected line")));

            assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr"));
            assertTrue(hasLogMessage("rcode=2 rcodeName=SERVFAIL"));
            assertTrue(hasLogMessage("ede=" + entry.getKey() + " edeName=" + entry.getValue()));
            assertFalse(hasLogMessage("private resolver diagnostic"));
            assertFalse(hasLogMessage("injected line"));
            assertFalse(engine.events.contains("issue"));
        }
    }

    /**
     * Unknown protocol codes must remain visible numerically, even when this
     * version of the host has no mnemonic for them.
     */
    @Test
    void unknownDnsCodesRemainVisible() throws Exception {
        configure(true);
        Provider.failure = DNSLookupException.Reason.VALIDATION_FAILURE;
        Provider.rcode = 4095;
        Provider.extendedError = Optional.of(new CAADNSClient.ExtendedError(65535, Optional.empty()));

        assertThrows(ACMEException.class, () -> finalizeOrder("caa-issuance.csr"));

        assertTrue(hasLogMessage("rcode=4095 rcodeName=UNKNOWN"));
        assertTrue(hasLogMessage("ede=65535 edeName=UNKNOWN"));
    }

    /**
     * Startup should expose the endpoint needed to diagnose an outage, while
     * omitting unrelated provider settings and flattening embedded newlines.
     */
    @Test
    void startupLogsOnlyAllowlistedConfigurationOnOneLine() throws Exception {
        configure(true, "dns.settings.server=127.0.0.1\n"
                + "dns.settings.port=1053\n"
                + "dns.settings.password=provider-secret\n"
                + "issuerIdentifiers=ca.example,\\nca2.example\n");

        assertTrue(hasLogMessage("configuration provider=" + Provider.class.getName()));
        assertTrue(hasLogMessage("issuers=ca.example, ca2.example resolver=127.0.0.1 port=1053"));
        assertFalse(hasLogMessage("provider-secret"));
        assertFalse(hasLogMessage("\n"));
    }

    /** Bound log fields without retaining Unicode line breaks or half a surrogate pair. */
    @Test
    void startupLogFieldsFlattenUnicodeSeparatorsAndTruncateWholeCharacters() throws Exception {
        String padding = "x".repeat(1012);
        configure(true, "dns.settings.server=safe\\u2028value\\u2029" + padding
                + "\uD83D\uDE00unlogged\n");

        assertTrue(hasLogMessage("resolver=safe value " + padding + "... port=provider-default"));
        assertFalse(hasLogMessage("\u2028"));
        assertFalse(hasLogMessage("\u2029"));
        assertFalse(hasLogMessage("unlogged"));
    }

    /**
     * A validly encoded CSR with the wrong order names must fail before any DNS query.
     */
    @Test
    void mismatchedCsrNeverReachesCaaOrIssuer() throws Exception {
        configure(true);
        assertThrows(Exception.class, () -> finalizeOrder("caa-names.csr"));
        assertEquals(List.of("nonce", "jws", "persist-processing", "csr"), engine.events);
    }

    /** Disabled CAA must not bypass the servlet's normal CSR identity checks. */
    @Test
    void disabledCaaStillRejectsMismatchedCsrBeforeIssuance() throws Exception {
        configure(false);
        assertThrows(Exception.class, () -> finalizeOrder("caa-names.csr"));
        assertEquals(List.of("nonce", "jws", "persist-processing", "csr"), engine.events);
        assertNull(engine.order.getCertID());
    }

    /**
     * The servlet continues its normal issuance and persistence sequence when CAA is explicitly
     * disabled.
     */
    @Test
    void disabledCaaPreservesNormalServletIssuance() throws Exception {
        configure(false);
        finalizeOrder("caa-issuance.csr");
        assertEquals(
                List.of("nonce", "jws", "persist-processing", "csr", "issue", "persist-valid"),
                engine.events);
    }

    /**
     * Registration behind a proxy publishes the exact account URI later supplied to CAA policy.
     */
    @Test
    void accountRegistrationPublishesTheSameCanonicalUriUsedForBinding() throws Exception {
        Map<String, String> headers = new HashMap<String, String>();
        ACMENewAccountServlet servlet = new ACMENewAccountServlet();
        servlet.engine = engine;
        servlet.updateAccount(request("/new-account", jws("{}")), response(headers));
        assertEquals(engine.getAccountURI(null, "account-1").toString(), headers.get("Location"));
        assertEquals("https://acme.example/acme/acct/account-1", headers.get("Location"));
    }

    /**
     * Searches only the CAA logger messages captured during this request.
     */
    private boolean hasLogMessage(String fragment) {
        for (String message : logs) {
            if (message.contains(fragment)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Loads the test provider through the same policy-file path as an installed ACME service.
     */
    private void configure(boolean enabled) throws Exception {
        configure(enabled, "");
    }

    private void configure(boolean enabled, String extraSettings) throws Exception {
        Path config = directory.resolve("caa.conf");
        Files.writeString(
                config,
                "enabled="
                        + enabled
                        + "\nissuerIdentifiers=ca.example\ndns.class="
                        + Provider.class.getName()
                        + "\n" + extraSettings);
        engine.initCAA(config.toString());
    }

    private void finalizeOrder(String resource) throws Exception {
        ACMEOrderServletCAATestFixture.finalizeOrder(engine, resource);
    }
}
