//
// Copyright Red Hat, Inc.
//
// SPDX-License-Identifier: GPL-2.0-or-later
//
package com.netscape.cmstools.ca;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;

import org.junit.jupiter.api.Test;

import com.netscape.certsrv.cert.CertData;
import com.netscape.certsrv.dbs.certdb.CertId;

public class CACertCLITest {

    // self-signed cert with SAN www.example.com
    private static final String CERT =
            "-----BEGIN CERTIFICATE-----\n" +
            "MIIBrjCCAVSgAwIBAgIUTI7HYKSx0frr6oaaIdHRcAEl1EUwCgYIKoZIzj0EAwIw\n" +
            "LzEQMA4GA1UECgwHRVhBTVBMRTEbMBkGA1UEAwwSc2VydmVyLmV4YW1wbGUuY29t\n" +
            "MB4XDTI2MTIyODA3MjUyMVoXDTM2MTIyNTA3MjUyMVowLzEQMA4GA1UECgwHRVhB\n" +
            "TVBMRTEbMBkGA1UEAwwSc2VydmVyLmV4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYI\n" +
            "KoZIzj0DAQcDQgAEvjWrFlw11jRCzlXvIC7pWhzS+piwxoiAeqkKs9JK8R+QdwYf\n" +
            "gsVKLkfUowyvOSX9ZtxB6KaWWMtbqEaOZ6JngqNOMEwwHQYDVR0OBBYEFM8ncw2i\n" +
            "LnKAd0Ypm/tDuJzNK2ZrMA8GA1UdEwEB/wQFMAMBAf8wGgYDVR0RBBMwEYIPd3d3\n" +
            "LmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIFwe8c0Ee0grmuoP4CBsD1io\n" +
            "zvNMtOXN4agB7nK2uCXNAiEAw0ynhM0Z2jZgvojq9Cq49QVsNZ2K4low68cJvjyo\n" +
            "9js=\n" +
            "-----END CERTIFICATE-----\n";

    @Test
    public void testPrettyPrintFromEncodedCert() throws Exception {
        // REST API v2 does not return PrettyPrint
        String output = print(createCertData(CERT, null), true);
        assertTrue(output.contains("Subject Alternative Name"), output);
        assertTrue(output.contains("www.example.com"), output);
    }

    @Test
    public void testPrettyPrintFromServer() throws Exception {
        String output = print(createCertData(CERT, "from server"), true);
        assertTrue(output.contains("from server"), output);
        assertFalse(output.contains("Subject Alternative Name"), output);
    }

    @Test
    public void testNoPrettyPrint() throws Exception {
        String output = print(createCertData(CERT, null), false);
        assertFalse(output.contains("Subject Alternative Name"), output);
    }

    @Test
    public void testPrettyPrintInvalidCert() {
        assertThrows(Exception.class, () -> print(createCertData("invalid", null), true));
    }

    private static CertData createCertData(String encoded, String prettyPrint) {
        CertData certData = new CertData();
        certData.setSerialNumber(new CertId("0x1"));
        certData.setEncoded(encoded);
        certData.setPrettyPrint(prettyPrint);
        return certData;
    }

    private static String print(CertData certData, boolean showPrettyPrint) throws Exception {
        PrintStream stdout = System.out;
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        System.setOut(new PrintStream(output, true));
        try {
            CACertCLI.printCertData(certData, showPrettyPrint, false);
        } finally {
            System.setOut(stdout);
        }
        return output.toString();
    }
}
