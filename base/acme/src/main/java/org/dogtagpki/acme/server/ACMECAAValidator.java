// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.server;

import java.io.BufferedReader;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;

import javax.servlet.http.HttpServletResponse;

import org.dogtagpki.acme.ACMEAccount;
import org.dogtagpki.acme.ACMEAuthorization;
import org.dogtagpki.acme.ACMEChallenge;
import org.dogtagpki.acme.ACMEError;
import org.dogtagpki.acme.ACMEException;
import org.dogtagpki.acme.ACMEIdentifier;
import org.dogtagpki.acme.ACMEOrder;
import org.dogtagpki.acme.caa.CAAApprovalException;
import org.dogtagpki.acme.caa.CAADecision;
import org.dogtagpki.acme.caa.CAADNSClient.ExtendedError;
import org.dogtagpki.acme.caa.CAADNSClient.LookupResult;
import org.dogtagpki.acme.caa.CAADNSClient.ResponseObservation;
import org.dogtagpki.acme.caa.CAAGateClosedException;
import org.dogtagpki.acme.caa.CAAIssuanceGate;
import org.dogtagpki.acme.caa.CAAIssuanceGate.RejectionReason;
import org.dogtagpki.acme.caa.CAARequest;
import org.dogtagpki.acme.caa.DNSDomainName;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.dogtagpki.acme.issuer.ACMEIssuer;
import org.dogtagpki.acme.issuer.NSSIssuer;
import org.dogtagpki.util.cert.CertUtil;
import org.mozilla.jss.netscape.security.pkcs.PKCS10;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Connects validated ACME finalization to the shared CAA issuance gate.
 * The engine owns this adapter and its gate from startup through shutdown.
 *
 * Account identity comes from server configuration. Per-name method facts come
 * from current, account-owned authorizations. The shared validator owns DNS
 * discovery and CAA policy evaluation; this adapter logs its decision and
 * persists rejected orders before reporting an ACME problem.
 *
 * The PKI issuer retains the submission guard through preparation and checks it
 * immediately before operations capable of signing. CA profiles must preserve
 * the checked identities; this adapter cannot bound remote CA processing time.
 */
final class ACMECAAValidator implements AutoCloseable {

    private static final Logger logger = LoggerFactory.getLogger(ACMECAAValidator.class);

    private final ACMEEngine engine;
    private final CAAIssuanceGate gate;

    /**
     * Loads configuration once at startup, using the webapp class loader for the
     * optional DNS provider. An absent file preserves default-off behavior;
     * dangling links, other read errors and invalid settings fail initialization.
     *
     * Enabled CAA requires a usable configured account origin. If that check fails
     * after opening the gate, close the gate before propagating the error.
     */
    ACMECAAValidator(ACMEEngine engine, String filename) throws Exception {
        this.engine = engine;
        Properties properties = new Properties();

        try (BufferedReader reader = Files.newBufferedReader(Path.of(filename))) {
            properties.load(reader);
        } catch (NoSuchFileException e) {
            // A broken administrator link is a configuration error, not absence.
            if (Files.isSymbolicLink(Path.of(filename))) {
                throw e;
            }
            // Older installations have no CAA policy. Other I/O errors fail startup.
        }

        gate = CAAIssuanceGate.open(properties, getClass().getClassLoader());
        try {
            if (gate.isEnabled()) {
                if (engine.getBaseURL() == null) {
                    throw new IllegalArgumentException(
                            "CAA requires baseURL in engine.conf for trusted account binding");
                }

                // Reject unusable account origins during startup, using the
                // same rules as registration and issuance-time account binding.
                ACMEEngine.validateAccountOrigin(engine.getBaseURL().toURI());
                if (engine.getIssuer() instanceof NSSIssuer) {
                    throw new IllegalArgumentException(
                            "CAA enforcement with NSSIssuer is not supported; configure a PKI issuer");
                }
                engine.getIssuer().validateSubmissionSupport();
            }
        } catch (Exception e) {
            gate.close();
            throw e;
        }

        logger.info("ACME CAA checking enabled: {}", gate.isEnabled());
        if (gate.isEnabled()) {
            // Log only known operational settings. Other provider properties may
            // contain credentials and must not be dumped into the server log.
            logger.info("ACME CAA configuration provider={} issuers={} resolver={} port={}",
                    logValue(properties.getProperty("dns.class")),
                    logValue(properties.getProperty("issuerIdentifiers")),
                    logValue(properties.getProperty("dns.settings.server")),
                    logValue(properties.getProperty("dns.settings.port")));
        }
    }

    /**
     * Reject oversized enabled orders before authorization work. Use the same
     * canonical identities as finalization, keeping wildcard and base distinct.
     * The final request check remains necessary for previously stored orders.
     */
    void validateIdentifiers(ACMEIdentifier[] identifiers) throws ACMEException {
        if (!gate.isEnabled() || identifiers == null) {
            return;
        }
        Set<CAARequest.CertificateName> names = new HashSet<>();
        for (ACMEIdentifier identifier : identifiers) {
            if (identifier == null || !"dns".equals(identifier.getType())) {
                continue;
            }
            String value = identifier.getValue();
            try {
                boolean wildcard = value.startsWith("*.");
                String base = wildcard ? value.substring(2) : value;
                names.add(new CAARequest.CertificateName(
                        new DNSDomainName(base.endsWith(".") ? base : base + "."), wildcard));
            } catch (IllegalArgumentException | NullPointerException e) {
                ACMEError error = new ACMEError();
                error.setType("urn:ietf:params:acme:error:rejectedIdentifier");
                error.setDetail("Invalid DNS identifier for CAA checking");
                throw new ACMEException(HttpServletResponse.SC_BAD_REQUEST, error);
            }
            if (names.size() > CAARequest.MAX_NAMES) {
                ACMEError error = new ACMEError();
                error.setType("urn:ietf:params:acme:error:rejectedIdentifier");
                error.setDetail("CAA checking supports at most " + CAARequest.MAX_NAMES
                        + " distinct DNS identifiers per order");
                throw new ACMEException(HttpServletResponse.SC_BAD_REQUEST, error);
            }
        }
    }

    /**
     * Closes the gate idempotently. The engine retains this adapter so late
     * finalization encounters the closed gate rather than bypassing enforcement.
     */
    @Override
    public void close() {
        gate.close();
    }

    /**
     * Checks CAA after CSR validation and carries approval through issuer preparation.
     * Disabled policy uses the legacy issuer entry point after a lifecycle check.
     *
     * When enabled, gate closure is checked before context construction, so the
     * same shutdown state returns the same response whatever the stored
     * authorizations contain; later guard checks cover closure during
     * evaluation or issuer preparation.
     *
     * Context failures map to unauthorized; policy denial maps to caa; other
     * evaluation failures map to dns. Expired or cancelled submission approval and
     * gate closure map to serverInternal with HTTP 503. Persist the invalid order
     * before throwing; persistence failures propagate.
     */
    String issueCertificate(ACMEAccount account, ACMEOrder order, PKCS10 pkcs10) throws Exception {
        try {
            CAARequest request = null;
            if (gate.isEnabled()) {
                // Report a closed gate before reading authorizations; their own
                // failures must not mask the lifecycle condition.
                gate.checkOpen();
                try {
                    request = createRequest(engine, account, order, pkcs10);
                } catch (Exception e) {
                    String reason = e instanceof MissingAuthorizationException
                            ? "MISSING_AUTHORIZATION" : "INVALID_CONTEXT";
                    logger.warn("ACME CAA order={} submission=blocked reason=CONTEXT contextFailure={} errorType={}",
                            order.getID(), reason, e.getClass().getSimpleName());
                    throw rejectCAA(account, order, "unauthorized", "Cannot establish current CAA issuance context");
                }
            }

            CAAIssuanceGate.SubmissionCheck submission =
                    evaluateCAAAndGetSubmissionCheck(order.getID(), request);
            ACMEIssuer issuer = engine.getIssuer();
            if (!gate.isEnabled()) {
                submission.checkStillValidBeforeSubmission();
                return issuer.issueCertificate(pkcs10);
            }
            logger.info("ACME CAA order={} evaluation=accepted", order.getID());
            return issuer.issueCertificate(pkcs10, submission::checkStillValidBeforeSubmission);
        } catch (CAAGateClosedException e) {
            logger.info("ACME CAA order={} submission=blocked reason=CLOSED", order.getID());
            throw rejectCAA(account, order, HttpServletResponse.SC_SERVICE_UNAVAILABLE,
                    "serverInternal", "Certificate issuance is unavailable because the CAA gate is closed");
        } catch (CAAApprovalException e) {
            logger.info("ACME CAA order={} submission=blocked reason={} evaluation={}",
                    order.getID(), e.reason(), e.decision().outcome());
            if (e.reason() == RejectionReason.EXPIRED || e.reason() == RejectionReason.CANCELLED) {
                throw rejectCAA(account, order, HttpServletResponse.SC_SERVICE_UNAVAILABLE,
                        "serverInternal", "Certificate issuance is unavailable because CAA submission approval "
                                + (e.reason() == RejectionReason.EXPIRED ? "expired" : "was cancelled"));
            }
            boolean denied = e.decision().outcome() == CAADecision.Outcome.DENY;
            throw rejectCAA(account, order, denied ? "caa" : "dns",
                    denied ? "CAA policy does not authorize issuance"
                            : "CAA lookup could not establish authorization");
        }
    }

    /**
     * Evaluates CAA, logs the decision and returns a current submission guard.
     * Refusals carry their decision in the exception. Later issuer-guard failures
     * use the already logged decision and record only the submission rejection.
     */
    private CAAIssuanceGate.SubmissionCheck evaluateCAAAndGetSubmissionCheck(String orderID, CAARequest request)
            throws CAAApprovalException {
        CAAIssuanceGate.SubmissionCheck submission;
        try {
            submission = gate.check(request);
        } catch (CAAApprovalException e) {
            logDecision(orderID, request, e.decision());
            throw e;
        }
        Optional<CAADecision> decision = submission.decision();
        if (decision.isPresent()) {
            logDecision(orderID, request, decision.get());
        }
        // Reporting can consume the deadline or overlap shutdown.
        submission.checkStillValidBeforeSubmission();
        return submission;
    }

    /**
     * Logs per-name outcomes, selected owners, method facts and evaluation times,
     * followed by discovery observations and partial evidence from failed lookups.
     * Raw CAA values, account URIs and resolver diagnostic text are omitted.
     * These are evaluation records; the PKI issuer still rechecks the submission guard.
     */
    private static void logDecision(String orderID, CAARequest request, CAADecision decision) {
        for (CAADecision.NameDecision name : decision.names()) {
            CAARequest.IssuanceContext context = request.contexts().get(name.name());
            String method = context == null ? "none" : context.validationMethod().orElse("none");
            Optional<DNSLookupException.Failure> failure = name.failure();
            String failureReason = "none";
            if (failure.isPresent()) {
                failureReason = failure.get().reason().name();
            }
            Optional<DNSDomainName> relevantOwner = name.relevantOwner();
            String owner = "none";
            if (relevantOwner.isPresent()) {
                owner = relevantOwner.get().asciiAbsoluteName();
            }
            logger.info("ACME CAA order={} name={} wildcard={} method={} evaluation={} reason={} "
                            + "dnsFailure={} owner={} startedAt={} checkedAt={}",
                    orderID, name.name().baseName().asciiAbsoluteName(), name.name().wildcard(),
                    method, name.outcome(), name.reason(), failureReason, owner,
                    decision.startedAt(), decision.checkedAt());

            for (LookupResult lookup : name.discovery()) {
                logger.info("ACME CAA order={} candidate={} kind={} assurance={}",
                        orderID, lookup.candidate(), lookup.kind(), lookup.assurance());
                for (ResponseObservation response : lookup.observations()) {
                    logObservation(orderID, response);
                }
            }

            if (failure.isPresent()) {
                for (ResponseObservation response : failure.get().partialObservations()) {
                    logObservation(orderID, response);
                }
            }
        }
    }

    /**
     * Records one DNS response's resolver, question, transport and received time.
     * The response code, AD bit and optional Extended DNS Error code help explain
     * failures. Aggregate trust is logged once per lookup.
     *
     * Codes retain their numeric values and include RFC labels for common errors.
     * Extended error diagnostic text is omitted because it is resolver-supplied.
     */
    private static void logObservation(String orderID, ResponseObservation response) {
        String ede = "none";
        String edeName = "none";
        Optional<ExtendedError> diagnostic = response.diagnostic();
        if (diagnostic.isPresent()) {
            int code = diagnostic.get().code();
            ede = Integer.toString(code);
            edeName = extendedErrorName(code);
        }

        logger.info("ACME CAA order={} question={} resolver={} transport={} rcode={} rcodeName={} "
                        + "ad={} receivedAt={} ede={} edeName={}",
                orderID, response.question().asciiAbsoluteName(), response.resolverId(), response.transport(),
                response.rcode(), responseCodeName(response.rcode()), response.authenticatedData(),
                response.receivedAt(), ede, edeName);
    }

    /**
     * Keeps configuration fields on one bounded log line. Missing optional
     * settings are resolved by the provider rather than by this adapter.
     */
    private static String logValue(String value) {
        if (value == null) {
            return "provider-default";
        }

        StringBuilder result = new StringBuilder();
        int limit = Math.min(value.length(), 1024);
        if (limit < value.length() && Character.isHighSurrogate(value.charAt(limit - 1))
                && Character.isLowSurrogate(value.charAt(limit))) {
            limit--;
        }
        for (int i = 0; i < limit; i++) {
            char character = value.charAt(i);
            result.append(Character.isISOControl(character) || character == '\u2028' || character == '\u2029'
                    ? ' ' : character);
        }
        if (value.length() > limit) {
            result.append("...");
        }
        return result.toString();
    }

    /**
     * Names standard response codes from RFC 1035 Section 4.1.1.
     * Unknown codes remain identifiable by the numeric rcode field.
     */
    private static String responseCodeName(int code) {
        switch (code) {
            case 0:
                return "NOERROR";
            case 1:
                return "FORMERR";
            case 2:
                return "SERVFAIL";
            case 3:
                return "NXDOMAIN";
            case 4:
                return "NOTIMP";
            case 5:
                return "REFUSED";
            default:
                return "UNKNOWN";
        }
    }

    /**
     * Names DNSSEC-related errors from the IANA Extended DNS Error registry.
     * Labels explain observations and do not change validation or trust policy.
     */
    private static String extendedErrorName(int code) {
        switch (code) {
            case 1:
                return "UNSUPPORTED_DNSKEY_ALGORITHM";
            case 2:
                return "UNSUPPORTED_DS_DIGEST_TYPE";
            case 5:
                return "DNSSEC_INDETERMINATE";
            case 6:
                return "DNSSEC_BOGUS";
            case 7:
                return "SIGNATURE_EXPIRED";
            case 8:
                return "SIGNATURE_NOT_YET_VALID";
            case 9:
                return "DNSKEY_MISSING";
            case 10:
                return "RRSIGS_MISSING";
            case 11:
                return "NO_ZONE_KEY_BIT_SET";
            case 12:
                return "NSEC_MISSING";
            case 25:
                return "SIGNATURE_EXPIRED_BEFORE_VALID";
            case 27:
                return "UNSUPPORTED_NSEC3_ITERATIONS_VALUE";
            default:
                return "UNKNOWN";
        }
    }

    /**
     * Marks missing current ownership separately from other context failures.
     * The log uses this category without exposing authorization or account data.
     */
    private static final class MissingAuthorizationException extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;

        MissingAuthorizationException() {
            super("Missing current account-owned authorization for CAA name");
        }
    }

    /**
     * Builds an ACME problem, invalidates the order and persists its configured
     * expiration before returning the exception to throw. Persistence failures
     * propagate; the request still cannot reach the issuer.
     */
    private ACMEException rejectCAA(ACMEAccount account, ACMEOrder order, String type, String detail)
            throws Exception {
        return rejectCAA(account, order, HttpServletResponse.SC_FORBIDDEN, type, detail);
    }

    /**
     * Builds an ACME problem, invalidates the order and persists its configured
     * expiration before returning the exception to throw. Ownership is
     * validated, then the terminal transition is written to the database
     * directly: updateOrder() would re-check the expiration, which either
     * zero-length invalid-order retention or evaluation outlasting processing
     * retention would fail, losing this problem. Persistence failures
     * propagate; the request still cannot reach the issuer.
     */
    private ACMEException rejectCAA(ACMEAccount account, ACMEOrder order, int status, String type, String detail)
            throws Exception {
        engine.validateOrderOwnership(account, order);

        ACMEError error = new ACMEError();
        error.setType("urn:ietf:params:acme:error:" + type);
        error.setDetail(detail);

        order.setStatus("invalid");
        order.setError(error.toJSON());
        order.setExpirationTime(engine.getPolicy().getInvalidOrderExpirationTime(new Date()));
        engine.getDatabase().updateOrder(order);

        return new ACMEException(status, error);
    }

    /**
     * Extracts intended certificate DNS names from the validated CSR and builds
     * their CAA context through the name-set overload below.
     *
     * - CertUtil supplies the DNS SANs and any DNS name represented by the CN.
     * - Every extracted name must have current account-owned authorization.
     * - The caller remains responsible for the earlier CSR validation stage.
     *
     * These are the names intended for issuance. A configured CA profile must
     * preserve them; this method does not inspect a signed certificate.
     */
    static CAARequest createRequest(ACMEEngine engine, ACMEAccount account, ACMEOrder order, PKCS10 pkcs10)
            throws Exception {
        return createRequest(engine, account, order, CertUtil.getDNSNames(pkcs10));
    }

    /**
     * Requires current account-owned authorization for every intended DNS identity.
     * Equivalent spellings collapse to one identity; wildcard and base identities
     * remain distinct. Bind the configured account URI and supply a method only
     * when usable challenge history identifies one method. Attach context only to
     * requested names; the policy engine handles missing method facts when
     * evaluating restricted grants.
     */
    static CAARequest createRequest(ACMEEngine engine, ACMEAccount account, ACMEOrder order, Set<String> dnsNames)
            throws Exception {
        List<CAARequest.CertificateName> names = new ArrayList<>();
        Map<CAARequest.CertificateName, CAARequest.IssuanceContext> contexts = new HashMap<>();
        Optional<URI> accountUri = Optional.of(engine.getAccountURI(null, account.getID()));
        Map<CAARequest.CertificateName, Set<String>> authorizedMethods =
                collectAuthorizedMethods(engine, account, order);

        // Construct context only for names in this CSR. Several authorizations
        // for the same method are harmless; different successful methods are
        // ambiguous, so do not choose whichever happens to be encountered first.
        for (String value : dnsNames) {
            boolean wildcard = value.startsWith("*.");
            String base = wildcard ? value.substring(2) : value;
            CAARequest.CertificateName name = new CAARequest.CertificateName(
                    new DNSDomainName(base.endsWith(".") ? base : base + "."), wildcard);

            // Equivalent spellings collapse to one identity; request it once.
            // Wildcard and base identities remain distinct certificate names.
            if (contexts.containsKey(name)) {
                continue;
            }
            names.add(name);

            Set<String> methods = authorizedMethods.get(name);
            if (methods == null) {
                throw new MissingAuthorizationException();
            }

            Optional<String> method = methods.size() == 1 ? Optional.of(methods.iterator().next()) : Optional.empty();
            contexts.put(name, new CAARequest.IssuanceContext(accountUri, method));
        }

        return new CAARequest(names, contexts);
    }

    /** Ignore unusable authorizations; merge method evidence only for the same DNS identity. */
    private static Map<CAARequest.CertificateName, Set<String>> collectAuthorizedMethods(
            ACMEEngine engine, ACMEAccount account, ACMEOrder order) throws Exception {
        Map<CAARequest.CertificateName, Set<String>> authorizedMethods = new HashMap<>();
        List<ACMEAuthorization> authorizations = new ArrayList<>();
        for (String id : order.getAuthzIDs()) {
            authorizations.add(engine.getDatabase().getAuthorization(id));
        }
        // Database reads can outlast authorization expiry. Check freshness
        // after all reads, using the same time for every name's evidence.
        Date now = new Date();

        // Ignore authorizations that cannot establish current ownership of a
        // DNS identity. Never borrow context from another account or name.
        for (ACMEAuthorization authz : authorizations) {
            if (authz == null || !account.getID().equals(authz.getAccountID())) {
                continue;
            }
            if (!"valid".equals(authz.getStatus()) || authz.getExpirationTime() == null
                    || !authz.getExpirationTime().after(now)) {
                continue;
            }
            if (authz.getIdentifier() == null || !"dns".equals(authz.getIdentifier().getType())) {
                continue;
            }

            String identifier = authz.getIdentifier().getValue();
            CAARequest.CertificateName authorizedName = new CAARequest.CertificateName(
                    new DNSDomainName(identifier.endsWith(".") ? identifier : identifier + "."),
                    Boolean.TRUE.equals(authz.getWildcard()));
            Set<String> methods = authorizedMethods.get(authorizedName);
            if (methods == null) {
                methods = new HashSet<>();
                authorizedMethods.put(authorizedName, methods);
            }

            // An authorization can be valid while older stored challenge
            // history is absent. Such history cannot establish method binding.
            if (authz.getChallenges() != null) {
                for (ACMEChallenge challenge : authz.getChallenges()) {
                    if ("valid".equals(challenge.getStatus()) && challenge.getValidationTime() != null
                            && !challenge.getValidationTime().after(now)) {
                        methods.add(challenge.getType());
                    }
                }
            }
        }
        return authorizedMethods;
    }
}
