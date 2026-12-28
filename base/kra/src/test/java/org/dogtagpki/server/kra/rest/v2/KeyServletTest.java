//
// Copyright Red Hat, Inc.
//
// SPDX-License-Identifier: GPL-2.0-or-later
//
package org.dogtagpki.server.kra.rest.v2;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.security.Principal;
import java.util.Map;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.dogtagpki.server.kra.KRAEngine;
import org.dogtagpki.server.kra.rest.base.KeyProcessor;
import org.junit.jupiter.api.Test;

import com.netscape.certsrv.key.KeyInfoCollection;

public class KeyServletTest {

    @Test
    public void testListKeysPaging() throws Exception {
        // KeyClient.listKeys() sends "start" and "size"
        RecordingProcessor processor = listKeys(Map.of("start", "2", "size", "3"));
        assertEquals(2, processor.start);
        assertEquals(3, processor.size);
    }

    @Test
    public void testListKeysDefaultPaging() throws Exception {
        RecordingProcessor processor = listKeys(Map.of());
        assertEquals(0, processor.start);
        assertEquals(KRAServlet.DEFAULT_SIZE, processor.size);
    }

    private static RecordingProcessor listKeys(Map<String, String> params) throws Exception {
        RecordingProcessor processor = new RecordingProcessor();
        KeyServlet servlet = new KeyServlet();
        Field field = KeyServlet.class.getDeclaredField("keyProcessor");
        field.setAccessible(true);
        field.set(servlet, processor);

        HttpSession session = proxy(HttpSession.class, Map.of("getId", "test"));
        HttpServletRequest request = (HttpServletRequest) Proxy.newProxyInstance(
                KeyServletTest.class.getClassLoader(),
                new Class<?>[] { HttpServletRequest.class },
                (proxy, method, args) -> switch (method.getName()) {
                case "getParameter" -> params.get(args[0]);
                case "getSession" -> session;
                case "getRequestURL" -> new StringBuffer("https://localhost/kra/v2/agent/keys");
                default -> null;
                });
        HttpServletResponse response = proxy(
                HttpServletResponse.class, Map.of("getWriter", new PrintWriter(new StringWriter())));

        servlet.listKeys(request, response);
        return processor;
    }

    private static <T> T proxy(Class<T> type, Map<String, Object> results) {
        return type.cast(Proxy.newProxyInstance(
                KeyServletTest.class.getClassLoader(),
                new Class<?>[] { type },
                (proxy, method, args) -> results.get(method.getName())));
    }

    private static class RecordingProcessor extends KeyProcessor {

        int start;
        int size;

        RecordingProcessor() {
            super(new KRAEngine());
        }

        @Override
        public KeyInfoCollection listKeys(Principal principal, String baseUrl, String clientKeyID, String status,
                int maxResults, int maxTime, int start, int size, String realm, String owner) {
            this.start = start;
            this.size = size;
            return new KeyInfoCollection();
        }
    }
}
