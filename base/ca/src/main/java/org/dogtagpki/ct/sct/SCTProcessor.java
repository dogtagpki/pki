//
// Copyright Red Hat, Inc.
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

package org.dogtagpki.ct.sct;

import java.net.MalformedURLException;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;

import org.dogtagpki.ct.LogServer;
import org.dogtagpki.server.ca.CAEngine;
import org.dogtagpki.server.ca.CAEngineConfig;

import com.netscape.certsrv.base.EBaseException;
import com.netscape.certsrv.base.EPropertyNotFound;
import com.netscape.cmscore.base.ConfigStore;

/**
 * @author Dinesh Prasanth M K
 *
 */
public class SCTProcessor {
    public static org.slf4j.Logger logger = org.slf4j.LoggerFactory.getLogger(SCTProcessor.class);

    protected ConfigStore mConfig;

    public void init() throws Exception {
        CAEngine engine = CAEngine.getInstance();
        CAEngineConfig cs = engine.getConfig();

        mConfig = cs.getCAConfig().getSubStore("certTransparency", ConfigStore.class);
    }

    /*
     *  CT mode is controlled by ca.certTransparency.mode
     *  There are three CT modes:
     *      disabled: issued certs will not carry SCT extension
     *      enabled: issued certs will carry SCT extension
     *      perProfile: certs enrolled through those profiles
     *          that contain the following policyset
     *          will carry SCT extension
     *             SignedCertificateTimestampListExtDefaultImpl
     *  cfu
     */

    public enum CTmode { disabled, enabled, perProfile };
    public CTmode getCTmode()
            throws EPropertyNotFound, EBaseException {
        String method = "SCTProcessor.CTmode: ";
        String mode = mConfig.getString("mode", "disabled");
        logger.debug(method + "CT mode =" + mode);
        switch (mode) {
            case "disabled":
                return CTmode.disabled;
            case "enabled":
                return CTmode.enabled;
            case "perProfile":
                return CTmode.perProfile;
            default:
                throw new EPropertyNotFound(method + "unknown CT mode: " + mode);
        }
    }

    /**
     * Whether an SCT that fails signature verification may still be
     * embedded in the issued certificate.
     *
     * Controlled by ca.certTransparency.allowFailedSCTVerification.
     * Default is false (strict): an SCT that fails verification is logged
     * at ERROR and skipped, and issuance fails only if fewer than minSCTs
     * SCTs remain. Setting it to true restores the previous permissive
     * behavior; each failed SCT is then logged at WARN and embedded anyway.
     *
     * @return true if failed SCT verification is tolerated
     * @throws EBaseException if the property cannot be read
     */
    public boolean getAllowFailedSCTVerification() throws EBaseException {
        return mConfig.getBoolean("allowFailedSCTVerification", false);
    }

    /**
     * Minimum number of SCTs required to issue a certificate.
     *
     * Controlled by ca.certTransparency.minSCTs.
     * Default is 1. Issuance fails if fewer SCTs are obtained from the
     * enabled CT logs, so the value should not exceed the number of
     * enabled logs. A log that does not respond, returns a non-2xx status
     * or returns an unparseable reply yields no SCT. An SCT that
     * fails verification is embedded, and therefore counted, only when
     * allowFailedSCTVerification is true.
     *
     * @return the minimum number of SCTs
     * @throws EBaseException if the property cannot be read
     */
    public int getMinSCTs() throws EBaseException {
        return mConfig.getInteger("minSCTs", 1);
    }

    /**
     * Read log server configuration from CA's CS.cfg
     *
     * Example:
     *
     * <pre>
     * {@code
     * ca.certTransparency.enable=true
     * ca.certTransparency.log.1.enable=true
     * ca.certTransparency.log.1.pubKey=MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEw8i8S7qiGEs9NXv0ZJFh6uuOmR2Q7dPprzk9XNNGkUXjzqx2SDvRfiwKYwBljfWujozHESVPQyydGaHhkaSz/g==
     * ca.certTransparency.log.1.url=http://ct.googleapis.com:80/testtube/
     * ca.certTransparency.log.1.version=1
     * ca.certTransparency.log.2.enable=false
     * ca.certTransparency.log.2.pubKey=MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKATl2B3SAbxyzGOfNRB+AytNTGvdF/FFY6HzWb+/HPE4lJ37vx2nEm99KYUy9SoNzF5VyTwCQG5nL/c5Q77yQQ==
     * ca.certTransparency.log.2.url=http://ct.googleapis.com:80/logs/crucible/
     * ca.certTransparency.log.2.version=1
     * ca.certTransparency.log.num=2
     * }
     * </pre>
     *
     * @return List of {@link org.dogtagpki.ct.LogServer} objects
     * @throws EPropertyNotFound
     * @throws EBaseException
     * @throws MalformedURLException
     */
    public List<LogServer> getLogServerConfig() throws EPropertyNotFound, EBaseException, MalformedURLException {

        ConfigStore logSubstore = mConfig.getSubStore("log", ConfigStore.class);
        int numberOfLogServers = logSubstore.getInteger("num");
        List<LogServer> logServers = new ArrayList<>();

        for (int id = 1; id <= numberOfLogServers; id++) {
            logger.debug("Loading configuration for logserver ID: " + id);
            LogServer logServerConfig = new LogServer();
            ConfigStore logServerSubstore = logSubstore.getSubStore(String.valueOf(id), ConfigStore.class);

            logServerConfig.setId(id);
            logServerConfig.setEnabled(logServerSubstore.getBoolean("enable"));

            logger.debug("logserver enabled: " + logServerConfig.isEnabled());

            // Skip getting more info if the log server is disabled and don't add it to the
            // logserver list
            if (!logServerConfig.isEnabled()) {
                logger.info("Logserver ID: " + id + " has been disabled. Skipping this specific logserver");
                continue;
            }

            logServerConfig.setPublicKey(logServerSubstore.getString("pubKey"));
            logServerConfig.setVersion(logServerSubstore.getInteger("version"));

            URL url = new URL(logServerSubstore.getString("url"));
            logServerConfig.setUrl(url);

            logServers.add(logServerConfig);
        }

        return logServers;

    }

}
