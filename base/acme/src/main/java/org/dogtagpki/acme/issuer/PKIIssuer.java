//
// Copyright Red Hat, Inc.
//
// SPDX-License-Identifier: GPL-2.0-or-later
//
package org.dogtagpki.acme.issuer;

import java.io.File;
import java.io.FileReader;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Properties;

import org.apache.commons.codec.binary.Base64;
import org.dogtagpki.acme.ACMERevocation;
import org.mozilla.jss.netscape.security.pkcs.PKCS10;
import org.mozilla.jss.netscape.security.pkcs.PKCS7;
import org.mozilla.jss.netscape.security.util.Cert;
import org.mozilla.jss.netscape.security.util.Utils;
import org.mozilla.jss.netscape.security.x509.RevocationReason;
import org.mozilla.jss.netscape.security.x509.X500Name;
import org.mozilla.jss.netscape.security.x509.X509CertImpl;

import com.netscape.certsrv.account.AccountClient;
import com.netscape.certsrv.ca.AuthorityID;
import com.netscape.certsrv.ca.CACertClient;
import com.netscape.certsrv.ca.CAClient;
import com.netscape.certsrv.cert.CertData;
import com.netscape.certsrv.cert.CertEnrollmentRequest;
import com.netscape.certsrv.cert.CertRequestInfo;
import com.netscape.certsrv.cert.CertRequestInfos;
import com.netscape.certsrv.cert.CertReviewResponse;
import com.netscape.certsrv.cert.CertRevokeRequest;
import com.netscape.certsrv.client.ClientConfig;
import com.netscape.certsrv.client.PKIClient;
import com.netscape.certsrv.dbs.certdb.CertId;
import com.netscape.certsrv.profile.ProfileAttribute;
import com.netscape.certsrv.profile.ProfileInput;
import com.netscape.certsrv.request.RequestId;
import com.netscape.certsrv.request.RequestStatus;

/**
 * @author Endi S. Dewata
 */
public class PKIIssuer extends ACMEIssuer {

    public static org.slf4j.Logger logger = org.slf4j.LoggerFactory.getLogger(PKIIssuer.class);

    private ClientConfig clientConfig = new ClientConfig();
    private String profile;
    private AuthorityID authorityID;
    private X500Name authorityDN;

    public String getProfile() {
        return profile;
    }

    public void setProfile(String profile) {
        this.profile = profile;
    }

    @Override
    public void init() throws Exception {

        logger.info("Initializing PKI issuer");

        String url = config.getParameter("url");
        logger.info("- URL: " + url);
        clientConfig.setServerURL(url);

        String nickname = config.getParameter("nickname");
        if (nickname != null) {
            logger.info("- nickname: " + nickname);
            clientConfig.setCertNickname(nickname);
        }

        String username = config.getParameter("username");
        if (username != null) {
            logger.info("- username: " + username);
            clientConfig.setUsername(username);
        }

        String password = null;
        String passwordFilename = config.getParameter("passwordFile");
        if (passwordFilename != null) {
            // read password from file
            File passwordFile = new File(passwordFilename);

            logger.info("Loading password file " + passwordFilename);
            Properties props = new Properties();
            try (FileReader reader = new FileReader(passwordFile)) {
                props.load(reader);
            }
            password = props.getProperty("acmeUserPassword");
            if (password == null) {
                throw new RuntimeException(
                    "PKIIssuer: 'acmeUserPassword' property not present in file "
                    + passwordFilename
                );
            }
        } else {
            password = config.getParameter("password");
        }

        // password might be null if we are using certificate authn;
        // we only need to set it in the client config if != null
        if (password != null) {
            clientConfig.setPassword(password);
        }

        profile = config.getParameter("profile");
        logger.info("- profile: " + profile);

        String aid = config.getParameter("authority-id");
        if (aid != null) {
            authorityID = new AuthorityID(aid);
            logger.info("- authority-id: " + aid);
        }

        String adn = config.getParameter("authority-dn");
        if (adn != null) {
            authorityDN = new X500Name(adn);
            logger.info("- authority-dn: " + adn);
        }
    }

    @Override
    public String issueCertificate(PKCS10 pkcs10) throws Exception {

        // Legacy callers do not supply an additional submission check.
        return issuePKICertificate(pkcs10, () -> {});
    }

    /**
     * Retains the caller's check through preparation to enrollment and approval.
     * Subclasses replacing legacy issuance must implement this entry point too,
     * so inherited guarded issuance cannot bypass their custom issuance policy.
     */
    @Override
    public String issueCertificate(PKCS10 pkcs10, SubmissionCheck submission) throws Exception {
        checkSubmissionSupport();
        return issuePKICertificate(pkcs10, submission);
    }

    /** Accept explicit guarded overrides, but reject legacy-only subclasses at startup. */
    @Override
    public void validateSubmissionSupport() throws Exception {
        checkSubmissionSupport();
    }

    /** Use the same compatibility rule at startup and when guarded issuance is invoked. */
    private void checkSubmissionSupport() throws Exception {
        Method guarded = getClass().getMethod("issueCertificate", PKCS10.class, SubmissionCheck.class);
        Method legacy = getClass().getMethod("issueCertificate", PKCS10.class);
        Class<?> guardedOwner = guarded.getDeclaringClass();
        Class<?> legacyOwner = legacy.getDeclaringClass();
        // A later legacy override needs its own guarded entry point too.
        if (legacyOwner != guardedOwner && guardedOwner.isAssignableFrom(legacyOwner)) {
            throw new UnsupportedOperationException("Custom PKI issuer must implement guarded issuance");
        }
    }

    /** Enrolls through Dogtag with a caller-supplied pre-submission check. */
    protected String issuePKICertificate(PKCS10 pkcs10, SubmissionCheck submission) throws Exception {
        logger.info("Issuing certificate");

        try (PKIClient pkiClient = new PKIClient(clientConfig)) {

            CACertClient certClient = createCertClient(pkiClient);
            CertEnrollmentRequest certEnrollmentRequest = certClient.getEnrollmentTemplate(profile);

            for (ProfileInput input : certEnrollmentRequest.getInputs()) {

                ProfileAttribute typeAttr = input.getAttribute("cert_request_type");
                if (typeAttr != null) {
                    typeAttr.setValue("pkcs10");
                }

                ProfileAttribute csrAttr = input.getAttribute("cert_request");
                if (csrAttr != null) {
                    csrAttr.setValue(Utils.base64encodeSingleLine(pkcs10.toByteArray()));
                }
            }

            logger.info("Request:\n" + certEnrollmentRequest);

            return submitRequest(certClient, certEnrollmentRequest, submission);
        }
    }

    /**
     * Authenticates the configured CA connection and creates its enrollment client.
     * Network preparation completes before the caller's submission check.
     * Subclasses can specialize connection setup while retaining guarded issuance.
     */
    protected CACertClient createCertClient(PKIClient pkiClient) throws Exception {
        CAClient caClient = new CAClient(pkiClient);
        AccountClient accountClient = new AccountClient(caClient);

        // Here the agent credentials are stored in the ClientConfig and will
        // be sent to the CA automatically if any of the methods being called
        // requires REST authentication. However, the methods being called
        // depend on the cert profile being used.
        //
        // If the profile has an authenticator, the request can be completed
        // with the following methods:
        // - CACertClient.getEnrollmentTemplate()
        // - CACertClient.enrollRequest()
        //
        // The above methods do not require REST authentication, but the
        // profile still requires authentication, so the credentials must be
        // provided either through the request itself (i.e. using profile
        // authentication) or by calling CAClient.login() (i.e. using REST
        // authentication).
        //
        // If the profile does not have an authenticator, the request must
        // be reviewed and approved with the following additional methods:
        // - CACertClient.reviewRequest()
        // - CACertClient.approveRequest()
        //
        // The above methods do require REST authentication so in this case
        // it's not actually necessary to call CAClient.login(). However, to
        // support both types of profiles the CAClient.login() needs to be
        // called explicitly.
        accountClient.login();

        return new CACertClient(caClient);
    }

    /** Enrollment and approval can each trigger signing. Recheck after blocking preparation or review. */
    private String submitRequest(CACertClient certClient, CertEnrollmentRequest certEnrollmentRequest,
            SubmissionCheck submission) throws Exception {
        submission.check();
        CertRequestInfos infos = certClient.enrollRequest(
                certEnrollmentRequest, authorityID, authorityDN);

        logger.info("Responses:");
        CertRequestInfo info = infos.getEntries().iterator().next();

        RequestId requestId = info.getRequestID();

        logger.info("- Request ID: " + requestId.toHexString());
        logger.info("  Type: " + info.getRequestType());
        logger.info("  Request Status: " + info.getRequestStatus());
        logger.info("  Operation Result: " + info.getOperationResult());

        String error = info.getErrorMessage();
        if (error != null) {
            throw new Exception("Unable to generate certificate: " + error);
        }

        CertId id = null;
        if (info.getRequestStatus() == RequestStatus.COMPLETE) {
            id = info.getCertId();
        } else {
            CertReviewResponse reviewInfo = certClient.reviewRequest(requestId);
            try {
                submission.check();
            } catch (Exception e) {
                // Enrollment already created a request. Withdraw it when the
                // caller can no longer authorize approval, preserving its failure.
                try {
                    certClient.cancelRequest(requestId, reviewInfo);
                } catch (Exception cancelFailure) {
                    logger.warn("Unable to cancel pending CA request {}: {}",
                            requestId.toHexString(), cancelFailure.getClass().getName());
                    if (cancelFailure != e) {
                        e.addSuppressed(cancelFailure);
                    }
                }
                throw e;
            }
            certClient.approveRequest(requestId, reviewInfo);

            info = certClient.getRequest(requestId);
            id = info.getCertId();
        }

        logger.info("Serial number: " + id.toHexString());
        BigInteger serialNumber = id.toBigInteger();
        return Base64.encodeBase64URLSafeString(serialNumber.toByteArray());
    }

    @Override
    public String getCertificateChain(String certID) throws Exception {

        CertId id = new CertId(new BigInteger(1, Base64.decodeBase64(certID)));
        logger.info("Serial number: " + id.toHexString());

        try (PKIClient pkiClient = new PKIClient(clientConfig)) {

            CAClient caClient = new CAClient(pkiClient);
            CACertClient certClient = new CACertClient(caClient);
            CertData certData = certClient.getCert(id);

            String pkcs7Chain = certData.getPkcs7CertChain();
            logger.info("Cert chain:\n" + pkcs7Chain);

            PKCS7 pkcs7 = new PKCS7(Utils.base64decode(pkcs7Chain));
            X509Certificate[] certs = pkcs7.getCertificates();

            if (certs == null || certs.length == 0) {
                throw new Error("PKCS #7 data contains no certificates");
            }

            // sort certs from leaf to root
            certs = Cert.sortCertificateChain(certs, true);

            StringWriter sw = new StringWriter();

            try (PrintWriter out = new PrintWriter(sw, true)) {
                for (X509Certificate cert : certs) {
                    out.println(Cert.HEADER);
                    out.print(Utils.base64encode(cert.getEncoded(), true));
                    out.println(Cert.FOOTER);
                }
            }

            return sw.toString();
        }
    }

    @Override
    public void revokeCertificate(ACMERevocation revocation) throws Exception {

        String certBase64 = revocation.getCertificate();
        byte[] certBytes = Utils.base64decode(certBase64);
        Integer reason = revocation.getReason();

        StringWriter sw = new StringWriter();

        try (PrintWriter out = new PrintWriter(sw, true)) {
            out.println(Cert.HEADER);
            out.print(Utils.base64encode(certBytes, true));
            out.println(Cert.FOOTER);
        }

        String certPEM = sw.toString();

        logger.info("Certificate:\n" + certPEM);
        logger.info("Reason: " + reason);

        X509CertImpl certImpl = new X509CertImpl(certBytes);
        CertId certID = new CertId(certImpl.getSerialNumber());
        logger.info("Serial number: " + certID.toHexString());

        logger.info("Reviewing certificate");

        try (PKIClient pkiClient = new PKIClient(clientConfig)) {

            CAClient caClient = new CAClient(pkiClient);
            CACertClient certClient = new CACertClient(caClient);
            CertData certData = certClient.reviewCert(certID);

            // Compare cert in request to cert retrieved from PKI.
            // This prevents DOS attacks against certificates from this issuer,
            // where the presented certificate was from a different issuer or
            // has been modified (we don't validate it cryptographically).
            //
            String certFromIssuerPEM = certData.getEncoded();
            if (null == certFromIssuerPEM) {
                throw new Exception(
                    "Unable to revoke certificate: failed to retrieve cert from PKI");
            }
            byte[] certFromIssuerDER = Cert.parseCertificate(certFromIssuerPEM);
            if (!Arrays.equals(certBytes, certFromIssuerDER)) {
                throw new Exception(
                    "Unable to revoke certificate: cert in request was not issued by this PKI");
                // TODO better exception (400?)
            }

            CertRevokeRequest request = new CertRevokeRequest();
            request.setReason(RevocationReason.valueOf(reason).getLabel());
            request.setNonce(certData.getNonce());

            logger.info("Revoking certificate");
            CertRequestInfo certRequestInfo = certClient.revokeCert(certID, request);

            RequestStatus status = certRequestInfo.getRequestStatus();
            if (status != RequestStatus.COMPLETE) {
                throw new Exception("Unable to revoke certificate: " + status);
            }

            if (certRequestInfo.getOperationResult().equals(CertRequestInfo.RES_ERROR)) {
                String error = certRequestInfo.getErrorMessage();
                throw new Exception("Unable to revoke certificate: " + error);
            }
        }
    }
}
