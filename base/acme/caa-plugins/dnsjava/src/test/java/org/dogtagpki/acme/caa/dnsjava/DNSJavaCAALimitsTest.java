// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa.dnsjava;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.dogtagpki.acme.caa.CAADNSClient;
import org.dogtagpki.acme.caa.CAADNSClientProvider;
import org.dogtagpki.acme.caa.CAAPolicy;
import org.dogtagpki.acme.caa.DNSDomainName;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.dogtagpki.acme.caa.TestCAALookupBudget;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CAARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.DNAMERecord;
import org.xbill.DNS.ExtendedErrorCodeOption;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.SOARecord;
import org.xbill.DNS.Section;

/**
 * Deterministic adapter limit boundaries, not performance qualification.
 * Accepted responses must preserve the whole RRset. Rejected responses must
 * report a failure rather than truncating policy data or claiming absence.
 */
@Timeout(120)
public class DNSJavaCAALimitsTest {
    private static final DNSDomainName NAME = new DNSDomainName("www.h0.test.");

    @Test
    void responseRecordBoundariesPreserveCompleteRrsets() throws Exception {
        for (int size : new int[] { 1023, 1024, 1025 }) {
            for (int valueSize : new int[] { 8, 32 }) {
                Set<String> expected = new HashSet<>();
                for (int i = 0; i < size; i++) {
                    expected.add("v" + i + "x".repeat(valueSize));
                }
                try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                    Message response = reply(query, Rcode.NOERROR);
                    for (String value : expected) {
                        response.addRecord(new CAARecord(query.getQuestion().getName(), DClass.IN,
                                60, 0, "issue", value), Section.ANSWER);
                    }
                    return response;
                }); CAADNSClient client = new DNSJavaCAAProvider().open(dns.config())) {
                    if (size > 1024) {
                        assertFailure(client, DNSLookupException.Reason.LIMIT_EXCEEDED);
                    } else {
                        CAADNSClient.LookupResult result = client.resolveCaa(NAME, budget());
                        Set<String> actual = new HashSet<>();
                        for (CAADNSClient.CAARecord record : result.records()) {
                            assertEquals(NAME, record.owner());
                            actual.add(new String(record.value(), StandardCharsets.US_ASCII));
                        }
                        assertEquals(CAADNSClient.LookupKind.RRSET, result.kind());
                        assertEquals(size, result.records().size());
                        assertEquals(expected, actual);
                    }
                }
            }
        }
    }

    @Test
    void responseRecordBudgetIncludesAuthorityAndAdditionalSections() throws Exception {
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        for (int total : new int[] { 1023, 1024, 1025 }) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.NOERROR);
                // Valid NS/glue pairs exercise all sections without introducing
                // irrelevant records that strict normalization would reject.
                for (int i = 0; i < 510; i++) {
                    Name server = name("ns" + i + ".test.");
                    response.addRecord(new NSRecord(name("test."), DClass.IN, 60, server), Section.AUTHORITY);
                    response.addRecord(new ARecord(server, DClass.IN, 60, loopback), Section.ADDITIONAL);
                }
                for (int i = 0; i < total - 1020; i++) {
                    response.addRecord(new CAARecord(query.getQuestion().getName(), DClass.IN,
                            60, 0, "issue", "issuer" + i + ".test"), Section.ANSWER);
                }
                return response;
            }); CAADNSClient client = new DNSJavaCAAProvider().open(dns.config())) {
                if (total > 1024) {
                    assertFailure(client, DNSLookupException.Reason.LIMIT_EXCEEDED);
                } else {
                    assertEquals(total - 1020, client.resolveCaa(NAME, budget()).records().size());
                }
            }
        }
    }

    @Test
    void redirectBoundariesCoverBothAliasTypesAndNegativeCompletion() throws Exception {
        for (String kind : List.of("CNAME", "DNAME", "mixed")) {
            for (boolean separateResponses : new boolean[] { false, true }) {
                for (boolean absent : new boolean[] { false, true }) {
                    for (int hops : new int[] { 15, 16, 17 }) {
                        String context = kind + ", split=" + separateResponses
                                + ", absent=" + absent + ", hops=" + hops;
                        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                            int start = Integer.parseInt(query.getQuestion().getName().getLabelString(1).substring(1));
                            boolean terminal = !separateResponses || start == hops
                                    || (absent && start == hops - 1);
                            Message response = reply(query, absent && terminal ? Rcode.NXDOMAIN : Rcode.NOERROR);
                            int end = separateResponses ? Math.min(start + 1, hops) : hops;
                            for (int i = start; i < end; i++) {
                                response.addRecord(alias(kind, i, i + 1), Section.ANSWER);
                            }
                            if (terminal) {
                                if (absent) {
                                    response.addRecord(soa("h" + hops + ".test."), Section.AUTHORITY);
                                } else {
                                    response.addRecord(new CAARecord(name("www.h" + hops + ".test."),
                                            DClass.IN, 60, 0, "issue", "issuer.test"), Section.ANSWER);
                                }
                            }
                            return response;
                        }); CAADNSClient client = new DNSJavaCAAProvider().open(dns.config())) {
                            if (hops > 16) {
                                assertFailure(client, DNSLookupException.Reason.LIMIT_EXCEEDED);
                            } else {
                                CAADNSClient.LookupResult result = client.resolveCaa(NAME, budget());
                                assertEquals(absent ? CAADNSClient.LookupKind.ABSENT
                                        : CAADNSClient.LookupKind.RRSET, result.kind(), context);
                                int queries = separateResponses ? hops + (absent ? 0 : 1) : 1;
                                assertEquals(queries, dns.names().size(), context);
                            }
                        }
                    }
                }
            }
        }
    }

    /** Expired negative data must not let the terminal follow-up bypass the hop limit. */
    @Test
    void uncacheableNegativeAliasesRespectTheRedirectBoundary() throws Exception {
        for (String kind : List.of("CNAME", "DNAME", "mixed")) {
            for (int hops : new int[] { 16, 17 }) {
                String context = kind + ", hops=" + hops;
                try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                    Message response = reply(query, Rcode.NXDOMAIN);
                    if (query.getQuestion().getName().equals(name(NAME.asciiAbsoluteName()))) {
                        for (int i = 0; i < hops; i++) {
                            response.addRecord(alias(kind, i, i + 1), Section.ANSWER);
                        }
                    }
                    response.addRecord(new SOARecord(name("h" + hops + ".test."), DClass.IN, 0,
                            name("ns.test."), name("hostmaster.test."), 1, 60, 60, 60, 60), Section.AUTHORITY);
                    return response;
                }); CAADNSClient client = new DNSJavaCAAProvider().open(dns.config())) {
                    if (hops == 17) {
                        assertFailure(client, DNSLookupException.Reason.LIMIT_EXCEEDED);
                        assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names(), context);
                    } else {
                        assertEquals(CAADNSClient.LookupKind.ABSENT,
                                client.resolveCaa(NAME, budget()).kind(), context);
                        assertEquals(List.of(NAME.asciiAbsoluteName(), "www.h16.test."), dns.names(), context);
                    }
                }
            }
        }
    }

    @Test
    void mixedAliasCyclesAcrossResponsesCannotBecomeAbsence() throws Exception {
        for (boolean dnameFirst : new boolean[] { false, true }) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                boolean first = query.getQuestion().getName().equals(name(NAME.asciiAbsoluteName()));
                Message response = reply(query, first ? Rcode.NOERROR : Rcode.NXDOMAIN);
                String kind = first == dnameFirst ? "DNAME" : "CNAME";
                response.addRecord(alias(kind, first ? 0 : 1, first ? 1 : 0), Section.ANSWER);
                if (!first) {
                    response.addRecord(soa("h0.test."), Section.AUTHORITY);
                }
                return response;
            }); CAADNSClient client = new DNSJavaCAAProvider().open(dns.config())) {
                assertFailure(client, DNSLookupException.Reason.ALIAS_LOOP);
            }
        }
    }

    @Test
    void diagnosticBoundariesPreserveCodesAndUnicode() throws Exception {
        String emoji = "\uD83D\uDE00";
        String[] inputs = { null, "", "x".repeat(1023), "x".repeat(1024), "x".repeat(1025),
                "x".repeat(1023) + emoji, "x".repeat(1022) + emoji + "tail",
                "a\n\r\t\u0001\u0080\u0085\u009f\u2028\u2029b" };
        String[] expected = { "", "", "x".repeat(1023), "x".repeat(1024), "x".repeat(1024),
                "x".repeat(1023), "x".repeat(1022) + emoji, "a         b" };
        for (int i = 0; i < inputs.length; i++) {
            String input = inputs[i];
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.SERVFAIL);
                response.addRecord(new OPTRecord(1232, 0, 0, 0,
                        List.of(new ExtendedErrorCodeOption(6, input))), Section.ADDITIONAL);
                return response;
            }); CAADNSClient client = new DNSJavaCAAProvider().open(dns.config())) {
                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> client.resolveCaa(NAME, budget()));
                CAADNSClient.ExtendedError diagnostic = error.failure().partialObservations().get(0)
                        .diagnostic().orElseThrow();
                assertEquals(6, diagnostic.code());
                assertEquals(expected[i], diagnostic.text().orElse(""));
                assertTrue(diagnostic.text().orElse("").length() <= 1024);
            }
        }
    }

    @Test
    void transportConfigurationAcceptsEndpointsWithoutStartingQueries() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> reply(query, Rcode.NOERROR))) {
            for (String capacity : List.of("1", "1024")) {
                Map<String, String> settings = new HashMap<>(dns.config().settings());
                settings.put("maxPendingQueries", capacity);
                try (CAADNSClient client = new DNSJavaCAAProvider().open(new CAADNSClientProvider.Config(settings))) {
                    assertTrue(dns.names().isEmpty());
                }
            }
            for (String capacity : List.of("0", "1025", "-1", "not-a-number")) {
                Map<String, String> settings = new HashMap<>(dns.config().settings());
                settings.put("maxPendingQueries", capacity);
                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> new DNSJavaCAAProvider().open(new CAADNSClientProvider.Config(settings)));
                assertEquals(DNSLookupException.Reason.CONFIGURATION, error.failure().reason());
            }
            assertTrue(dns.names().isEmpty());
        }
    }

    @Test
    void responseRecordLimitCountsBeforeDnameFiltering() throws Exception {
        for (int size : new int[] { 1023, 1024 }) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.NOERROR);
                for (int i = 0; i < size; i++) {
                    response.addRecord(new CAARecord(query.getQuestion().getName(), DClass.IN,
                            60, 0, "issue", "issuer" + i + ".test"), Section.ANSWER);
                }
                response.addRecord(new DNAMERecord(query.getQuestion().getName(), DClass.IN, 60,
                        name("target.test.")), Section.ANSWER);
                return response;
            }); CAADNSClient client = new DNSJavaCAAProvider().open(dns.config())) {
                if (size > 1023) {
                    assertFailure(client, DNSLookupException.Reason.LIMIT_EXCEEDED);
                } else {
                    assertEquals(1023, client.resolveCaa(NAME, budget()).records().size());
                }
            }
        }
    }

    private static Record alias(String kind, int from, int to) {
        if (kind.equals("DNAME") || (kind.equals("mixed") && from % 2 == 0)) {
            return new DNAMERecord(name("h" + from + ".test."), DClass.IN, 60, name("h" + to + ".test."));
        }
        return new CNAMERecord(name("www.h" + from + ".test."), DClass.IN, 60, name("www.h" + to + ".test."));
    }

    private static void assertFailure(CAADNSClient client, DNSLookupException.Reason expected) {
        DNSLookupException error = assertThrows(DNSLookupException.class, () -> client.resolveCaa(NAME, budget()));
        assertEquals(expected, error.failure().reason());
    }

    private static TestCAALookupBudget budget() {
        // Measure counts, not worker speed. Large valid RRsets still exercise
        // real parsing/normalization and must tolerate a loaded CI machine.
        return new TestCAALookupBudget(new CAAPolicy.Limits(Duration.ofSeconds(60), Duration.ofSeconds(30), 64, 2));
    }

    private static Name name(String value) {
        return Name.fromConstantString(value);
    }

    private static SOARecord soa(String owner) {
        return new SOARecord(name(owner), DClass.IN, 60, name("ns.test."), name("hostmaster.test."),
                1, 60, 60, 60, 60);
    }

    private static Message reply(Message query, int rcode) {
        Message response = new Message(query.getHeader().getID());
        response.getHeader().setFlag(Flags.QR);
        response.getHeader().setFlag(Flags.RA);
        response.getHeader().setRcode(rcode);
        response.addRecord(query.getQuestion(), Section.QUESTION);
        return response;
    }
}
