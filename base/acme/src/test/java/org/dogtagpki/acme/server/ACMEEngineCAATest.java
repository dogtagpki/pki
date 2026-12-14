// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.server;

import static org.dogtagpki.acme.server.ACMEEngineCAATestFixture.EVENTS;
import static org.dogtagpki.acme.server.ACMEEngineCAATestFixture.authorization;
import static org.dogtagpki.acme.server.ACMEEngineCAATestFixture.readCSR;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.dogtagpki.acme.ACMEAccount;
import org.dogtagpki.acme.ACMEAuthorization;
import org.dogtagpki.acme.ACMEChallenge;
import org.dogtagpki.acme.ACMEException;
import org.dogtagpki.acme.ACMEIdentifier;
import org.dogtagpki.acme.ACMEOrder;
import org.dogtagpki.acme.caa.CAARequest;
import org.dogtagpki.acme.caa.DNSDomainName;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.dogtagpki.acme.database.InMemoryDatabase;
import org.dogtagpki.acme.issuer.ACMEIssuer;
import org.dogtagpki.acme.issuer.PKIIssuer;
import org.dogtagpki.acme.issuer.NSSIssuer;
import org.dogtagpki.acme.server.ACMEEngineCAATestFixture.Engine;
import org.dogtagpki.acme.server.ACMEEngineCAATestFixture.Provider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mozilla.jss.netscape.security.pkcs.PKCS10;

/**
 * Tests the ACME host boundary around the shared CAA issuance gate.
 *
 * The real engine configuration and context mapping use stored account-owned
 * authorizations and CSR fixtures. A deterministic DNS provider and recording
 * issuer isolate context mapping, failure persistence and lifecycle behavior.
 * Servlet tests cover CSR validation and finalization ordering; external system
 * testing covers an installed CA backend.
 */
public class ACMEEngineCAATest {
    @TempDir
    Path directory;
    private static final DNSDomainName NAME = new DNSDomainName("www.example.com.");
    private Engine engine;
    private ACMEOrder order;
    private ACMEAccount account;
    private PKCS10 csr;

    /**
     * Starts each case with one current account, authorization and CSR.
     */
    @BeforeEach
    void prepare() throws Exception {
        EVENTS.clear();
        Provider.value = "ca.example";
        Provider.fail = false;
        Provider.opens = 0;
        Provider.closes = 0;
        Provider.failureReason = DNSLookupException.Reason.RCODE_FAILURE;
        Provider.orderToExpire = null;

        engine = new Engine();
        engine.setID("acme");
        engine.setContextPath("/acme");
        order = new ACMEOrder();
        order.setID("order-1");
        order.setStatus("processing");

        Path engineConfig = directory.resolve("issuance-engine.conf");
        Files.writeString(engineConfig, "baseURL=https://acme.example/acme\n");
        engine.loadEngineConfig(engineConfig.toString());

        account = new ACMEAccount();
        account.setID("account-1");
        csr = readCSR("caa-issuance.csr");
        order.setAccountID(account.getID());
        order.setAuthzIDs(new String[] {"authz-1"});

        engine.getDatabase().addAuthorization(authorization());

        engine.setIssuer(
                new ACMEIssuer() {
                    @Override
                    public String issueCertificate(PKCS10 csr) {
                        EVENTS.add("issue");
                        return "certificate-1";
                    }
                });
    }

    @AfterEach
    void close() {
        engine.shutdownCAA();
    }

    /**
     * An older installation without caa.conf retains ordinary enrollment behavior.
     */
    @Test
    void missingConfigurationDisablesCaaWithoutLoadingAnyProvider() throws Exception {
        engine.initCAA(directory.resolve("does-not-exist.conf").toString());
        assertEquals("certificate-1", issueCertificate());
        assertEquals(List.of("issue"), EVENTS);
    }

    /**
     * Retaining the closed gate must block late finalization instead of disabling CAA.
     */
    @Test
    void shutdownCannotTurnEnforcementIntoBypass() throws Exception {
        configure(true);
        assertShutdownRefused();
    }

    /** Disabling CAA changes policy evaluation, not the lifecycle error returned after shutdown. */
    @Test
    void disabledGateReportsTheSameShutdownFailure() throws Exception {
        configure(false);
        assertShutdownRefused();
    }

    private void assertShutdownRefused() throws Exception {
        engine.shutdownCAA();
        ACMEException error = assertThrows(ACMEException.class, () -> issueCertificate());
        assertEquals(503, error.getCode());
        assertEquals("urn:ietf:params:acme:error:serverInternal", error.getError().getType());
        assertEquals("invalid", order.getStatus());
        assertTrue(order.getError().contains("acme:error:serverInternal"));
        assertEquals(List.of("persist-invalid"), EVENTS);
        assertFalse(EVENTS.contains("issue"));
    }

    /**
     * Unusable stored authorization state must fail before DNS or issuer submission.
     */
    @Test
    void invalidContextPersistsOrderErrorWithoutDnsOrSubmission() throws Exception {
        configure(true);
        ACMEAuthorization authz = authorization();
        authz.setStatus("pending");
        engine.getDatabase().updateAuthorization(authz);

        ACMEException error = assertThrows(ACMEException.class, () -> issueCertificate());
        assertEquals("urn:ietf:params:acme:error:unauthorized", error.getError().getType());
        assertEquals(List.of("persist-invalid"), EVENTS);
    }

    /** Evidence that expires while another authorization is read cannot supply context. */
    @Test
    void authorizationExpiryDuringLaterReadsPreventsContextCreation() throws Exception {
        ACMEAuthorization first = authorization();
        first.setExpirationTime(new Date(Long.MAX_VALUE));
        ACMEAuthorization second = authorization();
        second.setID("authz-2");
        second.setIdentifier(new ACMEIdentifier("dns", "other.example.com"));
        InMemoryDatabase database = new InMemoryDatabase() {
            @Override
            public ACMEAuthorization getAuthorization(String id) throws Exception {
                if ("authz-2".equals(id)) {
                    // Model expiry during the later read without a timed wait.
                    first.setExpirationTime(new Date(1));
                }
                return super.getAuthorization(id);
            }
        };
        database.addAuthorization(first);
        database.addAuthorization(second);
        engine.setDatabase(database);
        order.setAuthzIDs(new String[] {"authz-1", "authz-2"});

        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> ACMECAAValidator.createRequest(engine, account, order,
                        Set.of("www.example.com", "other.example.com")));
        assertEquals("Missing current account-owned authorization for CAA name", error.getMessage());
        assertEquals(List.of(), EVENTS);
    }

    /**
     * A closed gate reports unavailability even when stored authorizations could not
     * supply context; the lifecycle condition must not surface as a per-order problem.
     */
    @Test
    void shutdownReportsUnavailableEvenWhenContextWouldAlsoFail() throws Exception {
        configure(true);
        ACMEAuthorization authz = authorization();
        authz.setStatus("pending");
        engine.getDatabase().updateAuthorization(authz);
        engine.shutdownCAA();

        ACMEException error = assertThrows(ACMEException.class, () -> issueCertificate());
        assertEquals(503, error.getCode());
        assertEquals("urn:ietf:params:acme:error:serverInternal", error.getError().getType());
        assertEquals("invalid", order.getStatus());
        assertTrue(order.getError().contains("acme:error:serverInternal"));
        assertEquals(List.of("persist-invalid"), EVENTS);
    }

    /**
     * Zero-length invalid-order retention must not reject the terminal write itself;
     * the client still receives the selected ACME problem and the order becomes invalid.
     */
    @Test
    void zeroRetentionStillPersistsTheTerminalOrderAndReturnsTheProblem() throws Exception {
        ACMEPolicyConfig config = new ACMEPolicyConfig();
        config.getRetention().getInvalidOrders().setLength(0L);
        engine.policy = new ACMEPolicy(config);
        configure(true);
        Provider.fail = true;
        Provider.failureReason = DNSLookupException.Reason.TIMEOUT;

        ACMEException error = assertThrows(ACMEException.class, () -> issueCertificate());
        assertEquals("urn:ietf:params:acme:error:dns", error.getError().getType());
        assertEquals("invalid", order.getStatus());
        assertTrue(order.getError().contains("acme:error:dns"));
        assertNotNull(order.getExpirationTime());
        assertEquals(List.of("dns", "persist-invalid"), EVENTS);
    }

    /**
     * Evaluation may outlast processing retention; the terminal problem must still
     * be written instead of failing an expired-access re-check.
     */
    @Test
    void expiredProcessingRetentionStillPersistsTheTerminalProblem() throws Exception {
        configure(true);
        order.setExpirationTime(new Date(Long.MAX_VALUE));
        assertEquals(ACMEEngine.CheckOrderResult.ORDER_ACCESS_OK, engine.checkOrder(account, order));
        Provider.orderToExpire = order;
        Provider.fail = true;
        Provider.failureReason = DNSLookupException.Reason.TIMEOUT;

        ACMEException error = assertThrows(ACMEException.class, () -> issueCertificate());
        assertEquals("urn:ietf:params:acme:error:dns", error.getError().getType());
        assertEquals("invalid", order.getStatus());
        assertTrue(order.getError().contains("acme:error:dns"));
        assertEquals(List.of("dns", "expire-processing", "persist-invalid"), EVENTS);
    }

    /** Ownership remains enforced for terminal writes despite the expiration exemption. */
    @Test
    void terminalWritesStillRequireOrderOwnership() throws Exception {
        configure(true);
        order.setAccountID("other-account");
        Provider.fail = true;
        Provider.failureReason = DNSLookupException.Reason.TIMEOUT;

        Exception denied = assertThrows(Exception.class, () -> issueCertificate());
        assertEquals("Unable to access order order-1", denied.getMessage());
        assertEquals("processing", order.getStatus());
        assertEquals(List.of("dns"), EVENTS);
    }

    /**
     * Equivalent CSR spellings collapse while wildcard and base identities
     * retain their own authorization contexts.
     */
    @Test
    void equivalentCsrSpellingsPreserveWildcardAndBaseIdentities() throws Exception {
        ACMEAuthorization wildcardAuthorization = authorization();
        wildcardAuthorization.setID("authz-wildcard");
        wildcardAuthorization.setWildcard(true);
        for (ACMEChallenge challenge : wildcardAuthorization.getChallenges()) {
            challenge.setType("http-01");
        }
        engine.getDatabase().addAuthorization(wildcardAuthorization);
        order.setAuthzIDs(new String[] {"authz-1", "authz-wildcard"});

        CAARequest result = ACMECAAValidator.createRequest(engine, account, order,
                Set.of("www.example.com", "WWW.EXAMPLE.COM.",
                        "*.www.example.com", "*.WWW.EXAMPLE.COM."));
        CAARequest.CertificateName base = new CAARequest.CertificateName(NAME, false);
        CAARequest.CertificateName wildcard = new CAARequest.CertificateName(NAME, true);
        assertEquals(2, result.names().size());
        assertEquals(Set.of(base, wildcard), new HashSet<>(result.names()));
        assertEquals(Set.of(base, wildcard), result.contexts().keySet());
        assertEquals("dns-01", result.contexts().get(base).validationMethod().orElseThrow());
        assertEquals("http-01", result.contexts().get(wildcard).validationMethod().orElseThrow());
    }

    /**
     * A wildcard CSR receives the matching wildcard authorization and canonical account URI.
     */
    @Test
    void mapsAccountOwnedAuthorizationAndWildcardContext() throws Exception {
        ACMEAuthorization authz = authorization();
        authz.setWildcard(true);
        engine.getDatabase().updateAuthorization(authz);
        CAARequest result = ACMECAAValidator.createRequest(
                engine, account, order, Set.of("*.www.example.com"));
        CAARequest.CertificateName name = result.names().get(0);
        assertTrue(name.wildcard());
        assertEquals(NAME, name.baseName());
        assertEquals(
                "https://acme.example/acme/acct/account-1",
                result.contexts().get(name).accountUri().orElseThrow().toString());
        assertEquals("dns-01", result.contexts().get(name).validationMethod().orElseThrow());
    }

    /**
     * Change one otherwise valid authorization fact at a time; none may authorize the CSR name.
     */
    @Test
    void foreignExpiredAndWrongWildcardAuthorizationsCannotSupplyContext() throws Exception {
        // Every variant starts from the same valid authorization.
        // Only the changed fact should make it unusable for this name.
        for (String state : List.of("foreign", "expired", "wildcard")) {
            ACMEAuthorization authz = authorization();
            if (state.equals("foreign")) {
                authz.setAccountID("account-2");
            }
            if (state.equals("expired")) {
                authz.setExpirationTime(new Date(1));
            }
            if (state.equals("wildcard")) {
                authz.setWildcard(true);
            }
            engine.getDatabase().updateAuthorization(authz);
            assertThrows(IllegalArgumentException.class,
                    () -> ACMECAAValidator.createRequest(engine, account, order, Set.of("www.example.com")));
        }
    }

    /**
     * Two distinct successful challenge types leave method context absent for policy evaluation.
     */
    @Test
    void ambiguousSuccessfulMethodsDoNotSelectAnArbitraryBindingMethod() throws Exception {
        ACMEAuthorization authz = authorization();
        ACMEChallenge other = new ACMEChallenge();
        other.setType("http-01");
        other.setStatus("valid");
        other.setValidationTime(new Date(1));
        authz.setChallenges(List.of(authz.getChallenges().iterator().next(), other));
        engine.getDatabase().updateAuthorization(authz);
        CAARequest result =
                ACMECAAValidator.createRequest(engine, account, order, Set.of("www.example.com"));
        assertTrue(result.contexts().get(result.names().get(0)).validationMethod().isEmpty());
    }

    /**
     * Disabling CAA skips its provider and authorization-context construction.
     */
    @Test
    void explicitDisablementSkipsProviderAndContextChecks() throws Exception {
        configure(false);
        order.setAuthzIDs(new String[] {"not-in-database"});
        assertEquals("certificate-1", issueCertificate());
        assertEquals(List.of("issue"), EVENTS);
        assertEquals(0, Provider.opens);
    }

    /**
     * An enabled provider loading failure leaves finalization blocked by the engine lifecycle
     * check.
     */
    @Test
    void failedPluginInitializationCannotLeaveAnIssuanceBypass() throws Exception {
        Path file = directory.resolve("missing-provider.conf");
        Files.writeString(file, "enabled=true\nissuerIdentifiers=ca.example\ndns.class=not.installed.Provider\n");
        assertThrows(DNSLookupException.class, () -> engine.initCAA(file.toString()));
        assertThrows(IllegalStateException.class, () -> issueCertificate());
        assertFalse(EVENTS.contains("issue"));
    }

    /** Reinitialization cannot replace a live gate; repeated shutdown closes its client once. */
    @Test
    void initializationCannotReplaceAnActiveGateOrOpenAnotherClient() throws Exception {
        configure(true);
        assertThrows(IllegalStateException.class, () -> configure(true));
        assertEquals(1, Provider.opens);
        assertEquals("certificate-1", issueCertificate());
        engine.shutdownCAA();
        engine.shutdownCAA();
        assertEquals(1, Provider.closes);
    }

    /** A path I/O error must not be treated as a missing optional policy. */
    @Test
    void configurationPathErrorsCannotSilentlyDisableCaa() throws Exception {
        Path file = directory.resolve("regular-file");
        Files.writeString(file, "not a directory");
        assertThrows(IOException.class, () -> engine.initCAA(file.resolve("caa.conf").toString()));
        assertEquals(0, Provider.opens);
        assertThrows(IllegalStateException.class, () -> issueCertificate());
        assertFalse(EVENTS.contains("issue"));
    }

    /** A valid administrator link retains enabled enforcement and its normal lifecycle. */
    @Test
    void linkedConfigurationRetainsCaaEnforcement() throws Exception {
        Path target = directory.resolve("administrator-caa.conf");
        Files.writeString(target, "enabled=true\nissuerIdentifiers=ca.example\ndns.class="
                + Provider.class.getName() + "\n");
        Path link = directory.resolve("caa.conf");
        Files.createSymbolicLink(link, target);
        engine.initCAA(link.toString());
        assertEquals("certificate-1", issueCertificate());
        assertEquals(List.of("dns", "issue"), EVENTS);
        engine.shutdownCAA();
        assertEquals(1, Provider.closes);
    }

    /** An existing policy link with a missing target must not become default-off issuance. */
    @Test
    void danglingConfigurationLinkBlocksInitializationAndIssuance() throws Exception {
        Path link = directory.resolve("caa.conf");
        Files.createSymbolicLink(link, directory.resolve("missing-policy.conf"));
        assertThrows(IOException.class, () -> engine.initCAA(link.toString()));
        assertEquals(0, Provider.opens);
        assertThrows(IllegalStateException.class, () -> issueCertificate());
        assertFalse(EVENTS.contains("dns"));
        assertFalse(EVENTS.contains("issue"));
    }

    /**
     * Each representative operational failure must produce the same blocking ACME DNS problem.
     */
    @Test
    void allDnsFailureCategoriesPersistDnsErrorsWithoutCallingTheIssuer() throws Exception {
        // Reset the engine and event trace so each failure independently
        // proves that no issuer submission follows the persisted DNS error.
        for (DNSLookupException.Reason reason :
                List.of(
                        DNSLookupException.Reason.TIMEOUT,
                        DNSLookupException.Reason.UNREACHABLE,
                        DNSLookupException.Reason.RCODE_FAILURE,
                        DNSLookupException.Reason.VALIDATION_FAILURE,
                        DNSLookupException.Reason.MALFORMED_RESPONSE,
                        DNSLookupException.Reason.LIMIT_EXCEEDED)) {
            prepare();
            configure(true);
            Provider.fail = true;
            Provider.failureReason = reason;
            try {
                ACMEException error = assertThrows(ACMEException.class, () -> issueCertificate());
                assertEquals("urn:ietf:params:acme:error:dns", error.getError().getType(), reason.name());
                assertEquals("invalid", order.getStatus());
                assertTrue(order.getError().contains("acme:error:dns"));
                assertNotNull(order.getExpirationTime());
                assertEquals(List.of("dns", "persist-invalid"), EVENTS);
            } finally {
                engine.shutdownCAA();
            }
        }
    }

    /**
     * A backend failure after CAA allowance must propagate without retrying or rewriting it as
     * denial.
     */
    @Test
    void aCaSubmissionFailureIsNotRetriedOrMisreportedAsCaaDenial() throws Exception {
        configure(true);
        IOException failure = new IOException("CA backend unavailable");

        engine.setIssuer(
                new ACMEIssuer() {
                    @Override
                    public String issueCertificate(PKCS10 csr) throws Exception {
                        EVENTS.add("issue");
                        throw failure;
                    }
                });
        assertSame(failure, assertThrows(IOException.class, () -> issueCertificate()));
        assertEquals(List.of("dns", "issue"), EVENTS);
        assertEquals("processing", order.getStatus());
    }

    /**
     * Extract the CN and both SANs from a signed CSR fixture, and require context for all three
     * names.
     */
    @Test
    void readsCnAndAllDnsSansFromARealCsr() throws Exception {
        List<String> ids = new ArrayList<>();
        for (String dnsName :
                List.of("cn-only.example.com", "www.example.com", "api.example.com")) {
            ACMEAuthorization authz = authorization();
            authz.setID(dnsName);
            authz.setIdentifier(new ACMEIdentifier("dns", dnsName));
            engine.getDatabase().addAuthorization(authz);
            ids.add(dnsName);
        }
        order.setAuthzIDs(ids.toArray(new String[0]));
        CAARequest result = ACMECAAValidator.createRequest(
                engine, account, order, readCSR("caa-names.csr"));
        Set<String> actualNames = new HashSet<>();
        for (CAARequest.CertificateName name : result.names()) {
            actualNames.add(name.baseName().asciiAbsoluteName());
        }
        assertEquals(Set.of("cn-only.example.com.", "www.example.com.", "api.example.com."), actualNames);
        assertEquals(3, result.contexts().size());
    }

    /**
     * Different names use different successful methods; DNS case normalization must not mix them.
     */
    @Test
    void eachNameGetsOnlyItsOwnSuccessfulValidationMethod() throws Exception {
        ACMEAuthorization second = authorization();
        second.setID("authz-2");
        second.setIdentifier(new ACMEIdentifier("dns", "api.example.com"));
        second.getChallenges().iterator().next().setType("http-01");
        engine.getDatabase().addAuthorization(second);
        order.setAuthzIDs(new String[] {"authz-1", "authz-2"});
        CAARequest result = ACMECAAValidator.createRequest(
                engine, account, order, Set.of("WWW.EXAMPLE.COM", "api.example.com"));
        for (CAARequest.CertificateName name : result.names()) {
            assertEquals(
                    name.baseName().equals(NAME) ? "dns-01" : "http-01",
                    result.contexts().get(name).validationMethod().orElseThrow());
        }
    }

    /**
     * One authorized SAN cannot make a second SAN with missing authorization acceptable.
     */
    @Test
    void missingAuthorizationForOneSanPreventsBuildingTheRequest() throws Exception {
        order.setAuthzIDs(new String[] {"authz-1", "not-in-database"});
        assertThrows(IllegalArgumentException.class,
                () -> ACMECAAValidator.createRequest(
                        engine, account, order, Set.of("www.example.com", "api.example.com")));
    }

    /**
     * Noncurrent or mismatched authorizations cannot establish ownership of the requested DNS name.
     */
    @Test
    void pendingWrongNameAndNonDnsAuthorizationsCannotAuthorizeTheName() throws Exception {
        for (String state : List.of("pending", "wrong-name", "ip", "no-expiration")) {
            ACMEAuthorization authz = authorization();
            if (state.equals("pending")) {
                authz.setStatus("pending");
            }
            if (state.equals("wrong-name")) {
                authz.setIdentifier(new ACMEIdentifier("dns", "other.example.com"));
            }
            if (state.equals("ip")) {
                authz.setIdentifier(new ACMEIdentifier("ip", "www.example.com"));
            }
            if (state.equals("no-expiration")) {
                authz.setExpirationTime(null);
            }
            engine.getDatabase().updateAuthorization(authz);
            assertThrows(IllegalArgumentException.class,
                    () -> ACMECAAValidator.createRequest(engine, account, order, Set.of("www.example.com")),
                    state);
        }
    }

    /**
     * A valid authorization with unusable challenge history supplies no method-binding fact.
     */
    @Test
    void invalidMissingTimeAndFutureChallengesCannotSupplyBindingMethod() throws Exception {
        for (String state : List.of("invalid", "no-time", "future", "no-challenges")) {
            ACMEAuthorization authz = authorization();
            ACMEChallenge challenge = authz.getChallenges().iterator().next();
            if (state.equals("invalid")) {
                challenge.setStatus("invalid");
            }
            if (state.equals("no-time")) {
                challenge.setValidationTime(null);
            }
            if (state.equals("future")) {
                challenge.setValidationTime(new Date(System.currentTimeMillis() + 60000));
            }
            if (state.equals("no-challenges")) {
                authz.setChallenges(null);
            }
            engine.getDatabase().updateAuthorization(authz);
            CAARequest result =
                    ACMECAAValidator.createRequest(engine, account, order, Set.of("www.example.com"));
            assertTrue(result.contexts().get(result.names().get(0)).validationMethod().isEmpty(), state);
        }
    }

    /**
     * Repeated evidence for the same successful method still yields one unambiguous binding value.
     */
    @Test
    void duplicateSuccessfulAuthorizationsForTheSameMethodAreNotAmbiguous() throws Exception {
        ACMEAuthorization second = authorization();
        second.setID("authz-2");
        engine.getDatabase().addAuthorization(second);
        order.setAuthzIDs(new String[] {"authz-1", "authz-2"});
        CAARequest result =
                ACMECAAValidator.createRequest(engine, account, order, Set.of("www.example.com"));
        assertEquals("dns-01", result.contexts().get(result.names().get(0)).validationMethod().orElseThrow());
    }

    /**
     * Public URL paths and proxy request origins must not change the published account identifier.
     */
    @Test
    void canonicalAccountUrlUsesConfiguredOriginAndDeployedContext() throws Exception {
        // Cross origin-only and path-bearing configuration with all supported
        // context shapes: the root context, a regular webapp context and a
        // webapp mounted at a context named ROOT.
        for (String base :
                List.of(
                        "https://acme.example",
                        "https://acme.example/acme",
                        "https://acme.example/ignored/")) {
            Path config = directory.resolve("url-engine.conf");
            Files.writeString(config, "baseURL=" + base + "\n");
            engine.loadEngineConfig(config.toString());
            for (String context : List.of("", "/acme", "/custom-acme", "/ROOT")) {
                engine.setContextPath(context);
                String expected = "https://acme.example" + context + "/acct/account-1";
                assertEquals(
                        expected,
                        engine.getAccountURI(
                                        URI.create("http://untrusted.example/new-account"),
                                        "account-1")
                                .toString());
                assertEquals(expected, engine.getAccountURI(null, "account-1").toString());
            }
        }
    }

    /**
     * Enabled CAA needs configured account identity; disabled deployments retain registration
     * fallback.
     */
    @Test
    void enabledCaaRequiresCanonicalOriginButDisabledRegistrationRetainsRequestFallback()
            throws Exception {
        Path config = directory.resolve("no-base.conf");
        Files.writeString(config, "");
        engine.loadEngineConfig(config.toString());
        assertEquals(
                "https://acme.example/acme/acct/account-1",
                engine.getAccountURI(
                                URI.create("https://acme.example/acme/new-account"), "account-1")
                        .toString());
        assertThrows(IllegalArgumentException.class, () -> configure(true));
        assertEquals(1, Provider.closes, "Failed initialization must close its opened provider");
        assertThrows(IllegalStateException.class, () -> engine.getAccountURI(null, "account-1"));
        configure(false);
        assertEquals("certificate-1", issueCertificate());
    }

    /**
     * Reject invalid configured origins before the engine can accept finalization.
     * Each failure must close its opened provider exactly once and leave DNS and
     * issuer submission untouched.
     */
    @Test
    void invalidAccountOriginsFailCaaInitializationAndCloseTheProvider() throws Exception {
        for (String origin : List.of(
                "ftp://acme.example",
                "https://user@acme.example",
                "https:/missing-host",
                "https://acme.example:0",
                "https://acme.example:65536")) {
            // Reset the engine and counters so every variant independently
            // proves startup rejection, cleanup and blocked finalization.
            prepare();
            Path config = directory.resolve("invalid-origin-engine.conf");
            Files.writeString(config, "baseURL=" + origin + "\n");
            engine.loadEngineConfig(config.toString());

            IllegalArgumentException error = assertThrows(
                    IllegalArgumentException.class, () -> configure(true), origin);
            assertEquals("Invalid ACME account URL origin", error.getMessage());
            assertThrows(IllegalArgumentException.class, () -> engine.getAccountURI(
                    URI.create("https://request.example/new-account"), "account-1"), origin);
            assertEquals(1, Provider.opens, origin);
            assertEquals(1, Provider.closes, origin);
            assertThrows(IllegalStateException.class, () -> issueCertificate(), origin);
            assertFalse(EVENTS.contains("dns"), origin);
            assertFalse(EVENTS.contains("issue"), origin);

            engine.shutdownCAA();
            assertEquals(1, Provider.closes, "Shutdown must not close the failed client twice");
        }
    }

    /** Explicit valid port boundaries remain usable for startup and canonical account binding. */
    @Test
    void accountOriginPortBoundariesRemainUsable() throws Exception {
        for (int port : List.of(1, 65535)) {
            prepare();
            String origin = "https://acme.example:" + port;
            Path config = directory.resolve("port-engine.conf");
            Files.writeString(config, "baseURL=" + origin + "\n");
            engine.loadEngineConfig(config.toString());
            configure(true);
            try {
                assertEquals(origin + "/acme/acct/account-1",
                        engine.getAccountURI(null, "account-1").toString());
                assertEquals(1, Provider.opens);
            } finally {
                engine.shutdownCAA();
            }
            assertEquals(1, Provider.closes);
        }
    }

    /**
     * URL parsing accepts an unescaped space that URI conversion must reject.
     * A checked syntax exception must release the provider just like an invalid
     * origin, and corrected configuration must permit initialization afterward.
     */
    @Test
    void invalidAccountUriSyntaxClosesTheProviderAndAllowsCorrectedConfiguration() throws Exception {
        Path config = directory.resolve("invalid-uri-engine.conf");
        Files.writeString(config, "baseURL=https://acme.example/bad path\n");
        engine.loadEngineConfig(config.toString());

        assertThrows(URISyntaxException.class, () -> configure(true));
        assertEquals(1, Provider.opens);
        assertEquals(1, Provider.closes);
        assertThrows(IllegalStateException.class, () -> issueCertificate());
        assertFalse(EVENTS.contains("dns"));
        assertFalse(EVENTS.contains("issue"));

        Files.writeString(config, "baseURL=https://acme.example/acme\n");
        engine.loadEngineConfig(config.toString());
        EVENTS.clear();
        configure(true);
        assertEquals(2, Provider.opens);
        assertEquals("certificate-1", issueCertificate());
        assertEquals(List.of("dns", "issue"), EVENTS);
        engine.shutdownCAA();
        assertEquals(2, Provider.closes);
    }

    /** Enabled admission counts canonical names; disabled admission retains legacy limits. */
    @Test
    void admissionRejectsOversizedOrdersBeforeAuthorizationWork() throws Exception {
        configure(true);
        ACMEIdentifier[] names = new ACMEIdentifier[129];
        for (int i = 0; i < names.length; i++) {
            names[i] = new ACMEIdentifier("dns", "name" + i + ".example.com");
        }
        engine.validateCAAIdentifiers(java.util.Arrays.copyOf(names, 128));
        ACMEException error = assertThrows(ACMEException.class, () -> engine.validateCAAIdentifiers(names));
        assertEquals(400, error.getCode());
        assertTrue(error.getError().getDetail().contains("128"));
        assertEquals(List.of(), EVENTS);

        // A case/trailing-dot variant is not an additional identity.
        names[128] = new ACMEIdentifier("dns", "NAME0.EXAMPLE.COM.");
        engine.validateCAAIdentifiers(names);
        // A wildcard and its base remain different certificate identities.
        names[128] = new ACMEIdentifier("dns", "*.name0.example.com");
        assertThrows(ACMEException.class, () -> engine.validateCAAIdentifiers(names));
    }

    @Test
    void disabledAdmissionDoesNotApplyTheCaaNameLimit() throws Exception {
        configure(false);
        ACMEIdentifier[] names = new ACMEIdentifier[129];
        for (int i = 0; i < names.length; i++) {
            names[i] = new ACMEIdentifier("dns", "name" + i + ".example.com");
        }
        engine.validateCAAIdentifiers(names);
        assertEquals(List.of(), EVENTS);
    }

    /** Reject legacy-only PKI overrides before orders are accepted, only when CAA is enabled. */
    @Test
    void unsupportedIssuerFailsEnabledStartupAndClosesTheProvider() throws Exception {
        engine.setIssuer(new PKIIssuer() {
            @Override
            public String issueCertificate(PKCS10 request) {
                return "legacy certificate";
            }
        });
        assertThrows(UnsupportedOperationException.class, () -> configure(true));
        assertEquals(1, Provider.closes);
        configure(false);
        assertEquals("legacy certificate", issueCertificate());
    }

    /** Local NSS signing is outside beta CAA scope; disabled issuance remains available. */
    @Test
    void nssIssuerIsRejectedOnlyWhenCaaIsEnabled() throws Exception {
        engine.setIssuer(new NSSIssuer() {
            @Override
            public String issueCertificate(PKCS10 request) {
                return "NSS certificate";
            }
        });
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () -> configure(true));
        assertTrue(error.getMessage().contains("NSSIssuer"));
        assertEquals(1, Provider.closes);
        configure(false);
        assertEquals("NSS certificate", issueCertificate());
        assertEquals(List.of(), EVENTS);
    }

    /**
     * Calls the engine's issuance boundary; servlet tests cover prior CSR validation.
     */
    private String issueCertificate() throws Exception {
        return engine.issueCertificateWithCAA(account, order, csr);
    }

    /**
     * Loads the test provider through the same policy-file path as an installed ACME service.
     */
    private void configure(boolean enabled) throws Exception {
        Path path = directory.resolve("caa.conf");
        Files.writeString(
                path,
                "enabled="
                        + enabled
                        + "\nissuerIdentifiers=ca.example\ndns.class="
                        + Provider.class.getName()
                        + "\n");
        engine.initCAA(path.toString());
    }

}
