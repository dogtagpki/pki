package com.netscape.cms.servlet.cert;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.util.Base64;

import javax.ws.rs.core.UriBuilder;
import javax.ws.rs.core.UriInfo;

import org.junit.jupiter.api.Test;
import org.mozilla.jss.netscape.security.x509.X509CertImpl;

import com.netscape.certsrv.cert.CertRequestInfo;
import com.netscape.certsrv.request.RequestId;
import com.netscape.certsrv.request.RequestStatus;
import com.netscape.cmscore.request.Request;

import static org.junit.jupiter.api.Assertions.assertEquals;

public class CertRequestInfoFactoryTest {

    static UriInfo createUriInfo(URI baseUri) {

        InvocationHandler handler = new InvocationHandler() {
            @Override
            public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
                if ("getBaseUriBuilder".equals(method.getName())) {
                    return UriBuilder.fromUri(baseUri);
                }
                if ("getBaseUri".equals(method.getName())) {
                    return baseUri;
                }
                throw new UnsupportedOperationException("Unsupported UriInfo method: " + method.getName());
            }
        };

        return (UriInfo) Proxy.newProxyInstance(
                CertRequestInfoFactoryTest.class.getClassLoader(),
                new Class[] { UriInfo.class },
                handler);
    }

    static X509CertImpl loadDummyCert() throws Exception {

        // DER for tests/dogtag/shared/dummycert1.pem.
        String pemBase64 =
                "MIIDSTCCAjGgAwIBAgICBCIwDQYJKoZIhvcNAQELBQAwUjEfMB0GA1UEChMWSWRt"
                + "TGFiQm9zUmVkaGF0IERvbWFpbjEPMA0GA1UECxMGcGtpLWNhMR4wHAYDVQQDExVD"
                + "ZXJ0aWZpY2F0ZSBBdXRob3JpdHkwHhcNMTQwMTE2MDQxNjM5WhcNMTkwNzA5MDQx"
                + "NjM5WjBcMRUwEwYDVQQDFAxDQV9hZG1pblVUQ0ExJTAjBgkqhkiG9w0BCQEWFkNB"
                + "X2FkbWluVVRDQUB0ZXN0cy5jb20xHDAaBgoJkiaJk/IsZAEBFAxDQV9hZG1pblVU"
                + "Q0EwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAL9kzpksN33wX02FK7Ljb1lY"
                + "1kjPE9sgO5U2QSs2z4MOvAyU8BYnQDxU0gk4Voz5fHc8TXizffzroyhQBvQbqRwD"
                + "DGcvLIemViJ5OKi6UiM0bNfrKrPWKY8L8hLVpyjOCLjrsTvqFS71ezZu1FPJOyFp"
                + "Rb2ZlSbddDviVFgZIhz9AgMBAAGjgaIwgZ8wHwYDVR0jBBgwFoAUr4qW0bYAOsAl"
                + "sSSI62/JCMNqu9gwTQYIKwYBBQUHAQEEQTA/MD0GCCsGAQUFBzABhjFodHRwOi8v"
                + "Y3lwaGVyLmlkbS5sYWIuYm9zLnJlZGhhdC5jb206OTE4MC9jYS9vY3NwMA4GA1Ud"
                + "DwEB/wQEAwIF4DAdBgNVHSUEFjAUBggrBgEFBQcDAgYIKwYBBQUHAwQwDQYJKoZI"
                + "hvcNAQELBQADggEBAHATLvVFEgNdyValCVNWNI5EN0aT8oYFfkq7+uIsNwqG6v2q"
                + "f7UixwewWkKN9H+OXGbHeyAb//q32gbEy5o6WvCdZk2Atgla5RU54Rewv92Svagh"
                + "fE1cVH7aeSkIgnj0JfWB6J5nftYYfFdNhpQQjOyRCJHcsvIwJRywyo9hMaZ2orpE"
                + "Mj9BND/TfSHhY0z3v/baJXENlIqii0NpUZ0OEpgr66Ms4bxp8yFIysqJ2JIeQR52"
                + "rZINbaVXXfoZjAO4SieqT2v39jQKuYE1bmqjcU+qa7CCLOntsGPBIflteHvOwW4f"
                + "A0t98Y9B+6cUCLObvm1usIhpp/kmh7bvkTt3ujY=";

        byte[] der = Base64.getDecoder().decode(pemBase64);
        return new X509CertImpl(der);
    }

    @Test
    public void testV1EnrollmentResponseURLsContainResourcePaths() throws Exception {

        URI baseUri = URI.create("https://example.test/ca/v1");
        UriInfo uriInfo = createUriInfo(baseUri);

        RequestId requestId = new RequestId("0x10");
        Request request = new Request(requestId);
        request.setRequestType(Request.ENROLLMENT_REQUEST);
        request.setRequestStatus(RequestStatus.COMPLETE);
        request.setExtData(Request.RESULT, Request.RES_SUCCESS);
        request.setExtData(Request.REQUEST_ISSUED_CERT, loadDummyCert());

        CertRequestInfo info = CertRequestInfoFactory.create(request, uriInfo);

        assertEquals("https://example.test/ca/v1/certrequests/16", info.getRequestURL());
        assertEquals("https://example.test/ca/v1/certs/" + info.getCertId().toString(), info.getCertURL());
    }
}

