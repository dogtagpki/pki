// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa.dnsjava;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import org.dogtagpki.acme.caa.CAADNSClient;
import org.dogtagpki.acme.caa.CAADNSClientProvider;
import org.dogtagpki.acme.caa.CAAPolicy;
import org.dogtagpki.acme.caa.DNSDomainName;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.dogtagpki.acme.caa.TestCAALookupBudget;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.xbill.DNS.CAARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.EDNSOption;
import org.xbill.DNS.ExtendedErrorCodeOption;
import org.xbill.DNS.ExtendedFlags;
import org.xbill.DNS.Flags;
import org.xbill.DNS.GenericEDNSOption;
import org.xbill.DNS.Message;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.Opcode;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.RRSIGRecord;
import org.xbill.DNS.SOARecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

/**
 * Tests the dnsjava CAA adapter against a loopback TCP DNS fixture. The fixture
 * returns controlled packets; dnsjava performs alias following, message
 * normalization and response correlation. The adapter adds the shared query
 * budget, trusted-resolver trust capture, incomplete-answer rejection and
 * status mapping.
 *
 * The fixture models a trusted resolver; it does not validate DNSSEC signatures.
 * CAADNSSECIntegrationTest exercises actual validation through BIND and Unbound.
 */
@Timeout(10)
public class DNSJavaCAAProviderTest {

    private static final DNSDomainName NAME = new DNSDomainName("www.customer.test.");

    @Test
    void preservesConfigurationCauseWithoutExposingSettingsInFailureMessage() {
        CAADNSClientProvider.Config config = new CAADNSClientProvider.Config(
                Map.of("server", "127.0.0.1", "port", "private value"));
        DNSLookupException error = assertThrows(DNSLookupException.class,
                () -> new DNSJavaCAAProvider().open(config));

        assertEquals(DNSLookupException.Reason.CONFIGURATION, error.failure().reason());
        assertTrue(error.getCause() instanceof NumberFormatException);
        assertFalse(error.getMessage().contains("private value"));
    }

    @Test
    void rejectsUnsupportedSettingsAndInvalidEndpoints() {
        DNSJavaCAAProvider provider = new DNSJavaCAAProvider();
        for (Map<String, String> settings : List.of(
                Map.of("server", "127.0.0.1", "validationMode", "DELEGATED_ENFORCING"),
                Map.of("server", "resolver.example", "port", "53"),
                Map.of("server", "127.0.0.1.", "port", "53"),
                Map.of("server", "1.2.3.4.5", "port", "53"),
                Map.of("server", "192.0.2.1", "port", "53"),
                Map.of("server", "127.0.0.1", "port", "0"),
                Map.of("server", "127.0.0.1", "port", "65536"),
                Map.of("server", "127.0.0.1", "maxPendingQueries", "0"),
                Map.of("server", "127.0.0.1", "maxPendingQueries", "1025"))) {
            DNSLookupException error = assertThrows(DNSLookupException.class,
                    () -> provider.open(new CAADNSClientProvider.Config(settings)));
            assertEquals(DNSLookupException.Reason.CONFIGURATION, error.failure().reason(), settings.toString());
        }

        assertThrows(DNSLookupException.class,
                () -> provider.open(new CAADNSClientProvider.Config(Map.of("port", "53"))));
    }

    @Test
    void preservesBinaryCaaAndTrustedResolverEvidence() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NOERROR, caa(NAME.asciiAbsoluteName(), new byte[] { 0, (byte) 255 }));
            response.getHeader().setFlag(Flags.AD);
            return response;
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(NAME, answer.records().get(0).owner());
            assertEquals(60, answer.records().get(0).ttlSeconds());
            assertArrayEquals(new byte[] { 0, (byte) 255 }, answer.records().get(0).value());
            assertTrue(answer.observations().get(0).authenticatedData());
            assertEquals(CAADNSClient.ValidationStatus.SECURE, answer.assurance());
        }
    }

    /** dnsjava normalizes received high-bit TTLs before the policy record is constructed. */
    @Test
    void normalizesReceivedHighBitTtlToZero() throws Exception {
        for (long ttl : List.of(0L, 1L, 0x7fffffffL, 0x80000000L, 0xffffffffL)) {
            CAARecord record = caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes(StandardCharsets.US_ASCII));
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(
                    query -> reply(query, Rcode.NOERROR, record), wire -> {
                        // The final RR's TTL and RDLENGTH precede its RDATA.
                        int offset = wire.length - record.rdataToWireCanonical().length - 6;
                        ByteBuffer.wrap(wire).putInt(offset, (int) ttl);
                        return wire;
                    }); CAADNSClient client = open(dns)) {
                CAADNSClient.LookupResult result = client.resolveCaa(NAME, capacityBudget());
                assertEquals(CAADNSClient.LookupKind.RRSET, result.kind());
                assertEquals(ttl <= 0x7fffffffL ? ttl : 0, result.records().get(0).ttlSeconds());
                assertArrayEquals(record.getValueAsByteArray(), result.records().get(0).value());
            }
        }
    }

    /** Advance the clock after conversion but before publishing either result shape. */
    @Test
    void rejectsResultsAfterExpiryOrClosureBeforePublication() throws Exception {
        Logger log = Logger.getLogger(DNSJavaCAAProvider.class.getName());
        Level previousLevel = log.getLevel();
        boolean previousParents = log.getUseParentHandlers();
        try {
            log.setLevel(Level.FINE);
            log.setUseParentHandlers(false);
            for (boolean absent : List.of(false, true)) {
                for (boolean closing : List.of(false, true)) {
                    AtomicBoolean expired = new AtomicBoolean();
                    try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query ->
                            absent ? reply(query, Rcode.NOERROR)
                                    : reply(query, Rcode.NOERROR, caa(NAME.asciiAbsoluteName(),
                                            "issuer.test".getBytes(StandardCharsets.US_ASCII))));
                            CAADNSClient client = open(dns)) {
                        Handler handler = new Handler() {
                            @Override
                            public void publish(LogRecord event) {
                                if (event.getMessage().startsWith("CAA DNS lookup complete:")) {
                                    if (closing) {
                                        client.close();
                                    } else {
                                        expired.set(true);
                                    }
                                }
                            }

                            @Override
                            public void flush() {
                            }

                            @Override
                            public void close() {
                            }
                        };
                        CAADNSClient.LookupBudget controlled = new CAADNSClient.LookupBudget() {
                            @Override
                            public Duration remaining() {
                                return expired.get() ? Duration.ZERO : Duration.ofSeconds(10);
                            }

                            @Override
                            public Duration queryTimeout() {
                                return Duration.ofSeconds(10);
                            }

                            @Override
                            public void reserveQuery() {
                            }
                        };
                        log.addHandler(handler);
                        try {
                            DNSLookupException error = assertThrows(DNSLookupException.class,
                                    () -> client.resolveCaa(NAME, controlled));
                            DNSLookupException.Reason expected = closing
                                    ? DNSLookupException.Reason.CANCELLED : DNSLookupException.Reason.TIMEOUT;
                            assertEquals(expected, error.failure().reason());
                            assertEquals(1, error.failure().partialObservations().size());
                        } finally {
                            log.removeHandler(handler);
                        }
                    }
                }
            }
        } finally {
            log.setLevel(previousLevel);
            log.setUseParentHandlers(previousParents);
        }
    }

    /** Interrupt the caller after conversion and verify the result is never published. */
    @Test
    void interruptAfterConversionCancelsBeforePublication() throws Exception {
        Logger log = Logger.getLogger(DNSJavaCAAProvider.class.getName());
        Level previousLevel = log.getLevel();
        boolean previousParents = log.getUseParentHandlers();
        try {
            log.setLevel(Level.FINE);
            log.setUseParentHandlers(false);
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query ->
                    reply(query, Rcode.NOERROR, caa(NAME.asciiAbsoluteName(),
                            "issuer.test".getBytes(StandardCharsets.US_ASCII))));
                    CAADNSClient client = open(dns)) {
                // The completion log runs on the caller thread after conversion.
                Handler handler = new Handler() {
                    @Override
                    public void publish(LogRecord event) {
                        if (event.getMessage().startsWith("CAA DNS lookup complete:")) {
                            Thread.currentThread().interrupt();
                        }
                    }

                    @Override
                    public void flush() {
                    }

                    @Override
                    public void close() {
                    }
                };
                ExecutorService worker = Executors.newSingleThreadExecutor();
                AtomicReference<Throwable> failure = new AtomicReference<>();
                try {
                    log.addHandler(handler);
                    Future<?> caller = worker.submit(() -> {
                        try {
                            DNSLookupException error = assertThrows(DNSLookupException.class,
                                    () -> client.resolveCaa(NAME, capacityBudget()));
                            assertEquals(DNSLookupException.Reason.CANCELLED, error.failure().reason());
                            assertEquals("DNS query interrupted", error.failure().message());
                            assertEquals(1, error.failure().partialObservations().size());
                            assertTrue(Thread.currentThread().isInterrupted(),
                                    "The interrupt flag must remain set for the caller");
                        } catch (Throwable e) {
                            failure.set(e);
                        }
                    });
                    caller.get(5, TimeUnit.SECONDS);
                    assertNull(failure.get());
                } finally {
                    log.removeHandler(handler);
                    worker.shutdownNow();
                    assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS));
                }
            }
        } finally {
            log.setLevel(previousLevel);
            log.setUseParentHandlers(previousParents);
        }
    }

    /** The adapter must request DNSSEC-capable CAA data over its configured transport. */
    @Test
    void sendsDnssecCapableCaaQuery() throws Exception {
        AtomicReference<Message> outgoing = new AtomicReference<>();
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            outgoing.set(query);
            Message response = reply(query, Rcode.NOERROR,
                    caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes(StandardCharsets.US_ASCII)));
            response.getHeader().setFlag(Flags.AD);
            return response;
        }); CAADNSClient client = open(dns)) {
            client.resolveCaa(NAME, budget());

            Message query = outgoing.get();
            assertTrue(query.getHeader().getFlag(Flags.AD));
            assertTrue(query.getOPT() != null);
            assertTrue((query.getOPT().getFlags() & ExtendedFlags.DO) != 0);
            assertEquals(Type.CAA, query.getQuestion().getType());
            assertEquals(DClass.IN, query.getQuestion().getDClass());
        }
    }

    /** Conversion must preserve the whole RRset, including later critical and wildcard properties. */
    @Test
    void preservesEveryRecordInACompleteRrsetInEitherOrder() throws Exception {
        List<CAADNSClient.CAARecord> expected = List.of(
                new CAADNSClient.CAARecord(NAME, 60, 0, "issue", "issuer.test".getBytes(StandardCharsets.US_ASCII)),
                new CAADNSClient.CAARecord(NAME, 60, 0, "issue", "other.test".getBytes(StandardCharsets.US_ASCII)),
                new CAADNSClient.CAARecord(NAME, 60, 0, "issuewild", new byte[] { ';' }),
                new CAADNSClient.CAARecord(NAME, 60, 128, "unknown", new byte[] { 0, (byte) 255 }));
        for (boolean reversed : List.of(false, true)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.NOERROR);
                for (int index = 0; index < expected.size(); index++) {
                    CAADNSClient.CAARecord record = expected.get(reversed ? expected.size() - 1 - index : index);
                    response.addRecord(caa(record.owner().asciiAbsoluteName(), record.flags(),
                            record.tag(), record.value()), Section.ANSWER);
                }
                return response;
            }); CAADNSClient client = open(dns)) {
                CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

                assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
                assertEquals(NAME, answer.candidate());
                assertEquals(expected.size(), answer.records().size());
                for (CAADNSClient.CAARecord record : expected) {
                    assertTrue(answer.records().contains(record), "Missing CAA property: " + record.tag());
                }
                assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
            }
        }
    }

    /** Unrelated CAA records must never be merged into the candidate's RRset. */
    @Test
    void rejectsMixedOwnerCaaAnswersInEitherOrder() throws Exception {
        for (boolean unrelatedFirst : List.of(false, true)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                CAARecord relevant = caa(NAME.asciiAbsoluteName(), new byte[] { ';' });
                CAARecord unrelated = caa("unrelated.test.", "issuer.test".getBytes());
                return unrelatedFirst
                        ? reply(query, Rcode.NOERROR, unrelated, relevant)
                        : reply(query, Rcode.NOERROR, relevant, unrelated);
            }); CAADNSClient client = open(dns)) {
                assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                        () -> client.resolveCaa(NAME, budget()));
            }
        }
    }

    /** A CAA answer for another owner is not the candidate's Relevant RRset. */
    @Test
    void rejectsUnrelatedCaaOwnerEvenWhenAlone() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> reply(query, Rcode.NOERROR,
                caa("unrelated.test.", "issuer.test".getBytes())));
                CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    /** An inapplicable DNAME before or after CAA must leave the CAA data usable. */
    @Test
    void ignoresDnameAtQueriedOwner() throws Exception {
        for (boolean dnameFirst : List.of(false, true)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                CAARecord grant = caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes(StandardCharsets.US_ASCII));
                DNAMERecord dname = new DNAMERecord(name(NAME.asciiAbsoluteName()), DClass.IN, 45,
                        name("target.test."));
                return dnameFirst ? reply(query, Rcode.NOERROR, dname, grant)
                        : reply(query, Rcode.NOERROR, grant, dname);
            }); CAADNSClient client = open(dns)) {
                CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

                assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
                assertEquals(1, answer.records().size());
                assertEquals(NAME, answer.records().get(0).owner());
                assertArrayEquals("issuer.test".getBytes(StandardCharsets.US_ASCII), answer.records().get(0).value());
                assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
            }
        }
    }

    /** Removing an inapplicable DNAME must leave a NODATA response usable, without chasing its target. */
    @Test
    void dnameAtQueriedOwnerWithoutCaaReturnsAbsence() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NOERROR,
                    new DNAMERecord(name(NAME.asciiAbsoluteName()), DClass.IN, 45, name("target.test.")));
            response.addRecord(new NSRecord(name("customer.test."), DClass.IN, 60,
                    name("ns.customer.test.")), Section.AUTHORITY);
            response.addRecord(new NSRecord(name("customer.test."), DClass.IN, 60,
                    name("ns2.customer.test.")), Section.AUTHORITY);
            response.addRecord(soa("customer.test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.ABSENT, answer.kind());
            assertEquals(NAME, answer.candidate());
            assertTrue(answer.records().isEmpty());
            assertEquals(CAADNSClient.ValidationStatus.UNCLASSIFIED, answer.assurance());
            assertEquals(1, answer.observations().size());
            assertEquals(NAME, answer.observations().get(0).question());
            assertEquals(Rcode.NOERROR, answer.observations().get(0).rcode());
            assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
        }
    }

    @Test
    void followsCnameToTerminalRrset() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR, cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()));
            }
            if (name.equals(target.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR, caa(target.asciiAbsoluteName(), "issuer.test".getBytes()));
            }
            return reply(query, Rcode.NXDOMAIN);
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(NAME, answer.candidate());
            assertEquals(target, answer.records().get(0).owner());
            assertEquals(List.of(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()), dns.names());
        }
    }

    @Test
    void followsDnameToTerminalRrset() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                Message response = reply(query, Rcode.NOERROR);
                response.addRecord(new org.xbill.DNS.DNAMERecord(name("customer.test."), DClass.IN, 45,
                        name("provider.test.")), Section.ANSWER);
                return response;
            }
            if (name.equals("www.provider.test.")) {
                return reply(query, Rcode.NOERROR, caa("www.provider.test.", "issuer.test".getBytes()));
            }
            return reply(query, Rcode.NXDOMAIN);
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(new DNSDomainName("www.provider.test."), answer.records().get(0).owner());
            assertEquals(List.of(NAME.asciiAbsoluteName(), "www.provider.test."), dns.names());
        }
    }

    @Test
    void doesNotRequeryWhenAliasAndTerminalCaaShareResponse() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> reply(query, Rcode.NOERROR,
                cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()),
                caa(target.asciiAbsoluteName(), "issuer.test".getBytes())));
                CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(target, answer.records().get(0).owner());
            assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
        }
    }

    @Test
    void followsTwoCnameHopsAcrossResponses() throws Exception {
        DNSDomainName middle = new DNSDomainName("middle.provider.test.");
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR,
                        cname(NAME.asciiAbsoluteName(), middle.asciiAbsoluteName()));
            }
            if (name.equals(middle.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR,
                        cname(middle.asciiAbsoluteName(), target.asciiAbsoluteName()));
            }
            return reply(query, Rcode.NOERROR, caa(target.asciiAbsoluteName(), "issuer.test".getBytes()));
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(target, answer.records().get(0).owner());
            assertEquals(List.of(NAME.asciiAbsoluteName(), middle.asciiAbsoluteName(),
                    target.asciiAbsoluteName()), dns.names());
        }
    }

    @Test
    void rejectsAliasLoopAsBoundedFailure() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            String name = query.getQuestion().getName().toString();
            return reply(query, Rcode.NOERROR,
                    name.equals(NAME.asciiAbsoluteName())
                            ? cname(NAME.asciiAbsoluteName(), "loop.test.")
                            : cname("loop.test.", NAME.asciiAbsoluteName()));
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.ALIAS_LOOP,
                    () -> client.resolveCaa(NAME, aliasBudget()));
        }
    }

    @Test
    void rejectsRedirectOverflow() throws Exception {
        AtomicInteger hop = new AtomicInteger();
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> reply(query, Rcode.NOERROR,
                cname(query.getQuestion().getName().toString(),
                        "hop" + hop.incrementAndGet() + ".test.")));
                CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED,
                    () -> client.resolveCaa(NAME, aliasBudget()));
        }
    }

    @Test
    void mapsNodataAndNxdomainToAbsent() throws Exception {
        for (boolean authenticated : List.of(false, true)) {
            for (int rcode : List.of(Rcode.NOERROR, Rcode.NXDOMAIN)) {
                String scenario = "rcode=" + rcode + " authenticated=" + authenticated;
                try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                    Message response = reply(query, rcode);
                    if (authenticated) {
                        response.getHeader().setFlag(Flags.AD);
                    }
                    response.addRecord(soa("test."), Section.AUTHORITY);
                    return response;
                }); CAADNSClient client = open(dns)) {
                    CAADNSClient.LookupResult result = client.resolveCaa(NAME, budget());

                    assertEquals(CAADNSClient.LookupKind.ABSENT, result.kind(), scenario);
                    assertTrue(result.records().isEmpty(), scenario);
                    assertEquals(1, result.observations().size(), scenario);
                    assertEquals(rcode, result.observations().get(0).rcode(), scenario);
                    assertEquals(authenticated ? CAADNSClient.ValidationStatus.SECURE
                            : CAADNSClient.ValidationStatus.UNCLASSIFIED, result.assurance(), scenario);
                }
            }
        }
    }

    @Test
    void acceptsCompleteNodataWithAuthorityNsAtOwner() throws Exception {
        DNSDomainName candidate = new DNSDomainName("customer.test.");
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NOERROR);
            response.addRecord(new NSRecord(name("customer.test."), DClass.IN, 60,
                    name("ns.customer.test.")), Section.AUTHORITY);
            response.addRecord(new NSRecord(name("customer.test."), DClass.IN, 60,
                    name("ns2.customer.test.")), Section.AUTHORITY);
            response.addRecord(soa("customer.test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult result = client.resolveCaa(candidate, budget());

            assertEquals(CAADNSClient.LookupKind.ABSENT, result.kind());
            assertTrue(result.records().isEmpty());
            assertEquals(List.of(candidate.asciiAbsoluteName()), dns.names());
        }
    }

    /** A signed authority section must not turn a complete negative into a failure. */
    @Test
    void acceptsSignedCompleteNegativeWithNsSignatures() throws Exception {
        for (int rcode : List.of(Rcode.NOERROR, Rcode.NXDOMAIN)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, rcode);
                response.addRecord(new NSRecord(name("customer.test."), DClass.IN, 60,
                        name("ns.customer.test.")), Section.AUTHORITY);
                response.addRecord(new NSRecord(name("customer.test."), DClass.IN, 60,
                        name("ns2.customer.test.")), Section.AUTHORITY);
                response.addRecord(new RRSIGRecord(name("customer.test."), DClass.IN, 60,
                        Type.NS, 8, 300, Instant.now().plus(Duration.ofDays(1)), Instant.now(),
                        12345, name("test."), new byte[] { 1 }), Section.AUTHORITY);
                response.addRecord(soa("customer.test."), Section.AUTHORITY);
                response.addRecord(new RRSIGRecord(name("customer.test."), DClass.IN, 60,
                        Type.SOA, 8, 300, Instant.now().plus(Duration.ofDays(1)), Instant.now(),
                        12346, name("test."), new byte[] { 2 }), Section.AUTHORITY);
                return response;
            }); CAADNSClient client = open(dns)) {
                assertEquals(CAADNSClient.LookupKind.ABSENT,
                        client.resolveCaa(NAME, budget()).kind());
                assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
            }
        }
    }

    @Test
    void acceptsNxdomainWithCrossDomainCnameAndTerminalSoaAsAbsence() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NXDOMAIN,
                    cname(NAME.asciiAbsoluteName(), "missing.provider.test."));
            response.addRecord(new NSRecord(name("provider.test."), DClass.IN, 60,
                    name("ns.provider.test.")), Section.AUTHORITY);
            response.addRecord(new NSRecord(name("provider.test."), DClass.IN, 60,
                    name("ns2.provider.test.")), Section.AUTHORITY);
            response.addRecord(soa("provider.test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult result = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.ABSENT, result.kind());
            assertTrue(result.records().isEmpty());
            assertEquals(Rcode.NXDOMAIN, result.observations().get(0).rcode());
            assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
        }
    }

    @Test
    void rejectsNxdomainWithUnrelatedCnameOwner() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NXDOMAIN,
                    cname("unrelated.test.", "missing.test."));
            response.addRecord(soa("test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsNxdomainWithConflictingCnameTargets() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NXDOMAIN,
                    cname(NAME.asciiAbsoluteName(), "first.test."),
                    cname(NAME.asciiAbsoluteName(), "second.test."));
            response.addRecord(soa("test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsNxdomainCnameWithUnrelatedTerminalSoa() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NXDOMAIN,
                    cname(NAME.asciiAbsoluteName(), "missing.other.test."));
            response.addRecord(soa("unrelated.test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsNxdomainWithCnameAndUnrelatedTxtAnswer() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NXDOMAIN,
                    cname(NAME.asciiAbsoluteName(), "missing.test."),
                    new TXTRecord(name("unrelated.test."), DClass.IN, 30, "text"));
            response.addRecord(soa("test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    /** DNAME filtering must not turn an out-of-order chain into successful absence. */
    @Test
    void rejectsReversedCnameChain() throws Exception {
        for (int rcode : List.of(Rcode.NOERROR, Rcode.NXDOMAIN)) {
            for (boolean withDname : List.of(false, true)) {
                try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                    Message response = reply(query, rcode,
                            cname("middle.test.", "missing.test."),
                            cname(NAME.asciiAbsoluteName(), "middle.test."));
                    if (withDname) {
                        response.addRecord(new DNAMERecord(name("middle.test."), DClass.IN, 60,
                                name("elsewhere.test.")), Section.ANSWER);
                    }
                    response.addRecord(soa("test."), Section.AUTHORITY);
                    return response;
                }); CAADNSClient client = open(dns)) {
                    assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            () -> client.resolveCaa(NAME, budget()));
                    assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
                }
            }
        }
    }

    @Test
    void rejectsNxdomainCnameChainOverRedirectLimit() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NXDOMAIN);
            Name owner = name(NAME.asciiAbsoluteName());
            for (int i = 1; i <= 17; i++) {
                Name target = name("hop" + i + ".test.");
                response.addRecord(cname(owner.toString(), target.toString()), Section.ANSWER);
                owner = target;
            }
            response.addRecord(soa("test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsLookupWideAliasLoopBeforeNxdomainAbsence() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR,
                        cname(NAME.asciiAbsoluteName(), "loop.test."));
            }
            Message response = reply(query, Rcode.NXDOMAIN,
                    cname("loop.test.", NAME.asciiAbsoluteName()));
            response.addRecord(soa("test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.ALIAS_LOOP,
                    () -> client.resolveCaa(NAME, aliasBudget()));
        }
    }

    @Test
    void rejectsLookupWideRedirectOverflowBeforeNxdomainAbsence() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            String name = query.getQuestion().getName().toString();
            int hop = name.equals(NAME.asciiAbsoluteName())
                    ? 0 : Integer.parseInt(name.substring(3, name.indexOf('.')));
            if (hop < 15) {
                return reply(query, Rcode.NOERROR,
                        cname(name, "hop" + (hop + 1) + ".test."));
            }
            Message response = reply(query, Rcode.NXDOMAIN,
                    cname("hop15.test.", "hop16.test."),
                    cname("hop16.test.", "hop17.test."));
            response.addRecord(soa("test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED,
                    () -> client.resolveCaa(NAME, aliasBudget()));
        }
    }

    @Test
    void rejectsNxdomainWithCnameCycle() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NXDOMAIN,
                    cname(NAME.asciiAbsoluteName(), "loop.test."),
                    cname("loop.test.", NAME.asciiAbsoluteName()));
            response.addRecord(soa("test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.ALIAS_LOOP,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void acceptsNoerrorCnameTerminalSoaAsAbsence() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NOERROR,
                    cname(NAME.asciiAbsoluteName(), "missing.provider.test."));
            response.addRecord(new NSRecord(name("provider.test."), DClass.IN, 60,
                    name("ns.provider.test.")), Section.AUTHORITY);
            response.addRecord(new NSRecord(name("provider.test."), DClass.IN, 60,
                    name("ns2.provider.test.")), Section.AUTHORITY);
            response.addRecord(soa("provider.test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult result = client.resolveCaa(NAME, oneQueryBudget());

            assertEquals(CAADNSClient.LookupKind.ABSENT, result.kind());
            assertTrue(result.records().isEmpty());
            assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
        }
    }

    @Test
    void rejectsNxdomainWithExactOwnerDname() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NXDOMAIN,
                    new DNAMERecord(name(NAME.asciiAbsoluteName()), DClass.IN, 45,
                            name("target.test.")));
            response.addRecord(soa("test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsUnrelatedSoaWithoutNs() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NOERROR);
            response.addRecord(soa("other.test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void acceptsType3NodataWithoutSoaOrNs() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query ->
                reply(query, Rcode.NOERROR)); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult result = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.ABSENT, result.kind());
            assertTrue(result.records().isEmpty());
            assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
        }
    }

    @Test
    void rejectsReferralInsteadOfAbsence() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NOERROR);
            response.addRecord(new NSRecord(name("test."), DClass.IN, 30, name("ns.test.")), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.INCOMPLETE_ANSWER, () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsUnrelatedSoaAsNegativeEvidence() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NOERROR);
            response.addRecord(new NSRecord(name("test."), DClass.IN, 30, name("ns.test.")), Section.AUTHORITY);
            response.addRecord(soa("other.test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsNonrecursiveTruncatedAndCdResponses() throws Exception {
        for (String scenario : List.of("no-ra", "tc", "cd")) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.NOERROR, caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes()));
                switch (scenario) {
                    case "no-ra":
                        response.getHeader().unsetFlag(Flags.RA);
                        break;
                    case "tc":
                        response.getHeader().setFlag(Flags.TC);
                        break;
                    case "cd":
                        response.getHeader().setFlag(Flags.CD);
                        break;
                    default:
                        throw new IllegalStateException();
                }
                return response;
            }); CAADNSClient client = open(dns)) {
                assertReason(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                        () -> client.resolveCaa(NAME, budget()));
            }
        }
    }

    @Test
    void mapsServfailAndDnssecEdeToFailure() throws Exception {
        for (int code : List.of(1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 22, 25, 26, 27)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.SERVFAIL);
                response.addRecord(new OPTRecord(1232, 0, 0, 0,
                        new ExtendedErrorCodeOption(code, "fixture diagnostic")), Section.ADDITIONAL);
                return response;
            }); CAADNSClient client = open(dns)) {
                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> client.resolveCaa(NAME, budget()));
                DNSLookupException.Reason expected = List.of(4, 13, 22, 26).contains(code)
                        ? DNSLookupException.Reason.RCODE_FAILURE : DNSLookupException.Reason.VALIDATION_FAILURE;
                assertEquals(expected, error.failure().reason());
                assertEquals(code, error.failure().partialObservations().get(0).diagnostic().orElseThrow().code());
            }
        }

        try (DNSJavaCAAProviderTestFixture dns =
                new DNSJavaCAAProviderTestFixture(query -> reply(query, Rcode.SERVFAIL));
                CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.RCODE_FAILURE, () -> client.resolveCaa(NAME, budget()));
        }
        // An OPT record does not imply that it contains any EDE information.
        for (boolean withUnrelatedOption : List.of(false, true)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.SERVFAIL);
                List<EDNSOption> options = new ArrayList<>();
                if (withUnrelatedOption) {
                    options.add(new GenericEDNSOption(65001, new byte[] { 1, 2 }));
                }
                response.addRecord(new OPTRecord(1232, 0, 0, 0, options), Section.ADDITIONAL);
                return response;
            }); CAADNSClient client = open(dns)) {
                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> client.resolveCaa(NAME, budget()));
                assertEquals(DNSLookupException.Reason.RCODE_FAILURE, error.failure().reason());
                assertEquals(1, error.failure().partialObservations().size());
                assertTrue(error.failure().partialObservations().get(0).diagnostic().isEmpty());
            }
        }
    }

    /** Classification scans every EDE while reporting retains the first diagnostic. */
    @Test
    void classifiesAllExtendedErrorsRegardlessOfTheirOrder() throws Exception {
        for (List<Integer> codes : List.of(List.of(22, 6), List.of(6, 22),
                List.of(22, 23), List.of(23, 22))) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.SERVFAIL);
                response.addRecord(new OPTRecord(1232, 0, 0, 0, List.of(
                        new ExtendedErrorCodeOption(codes.get(0), "first diagnostic"),
                        new ExtendedErrorCodeOption(codes.get(1), "second diagnostic"))), Section.ADDITIONAL);
                return response;
            }); CAADNSClient client = open(dns)) {
                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> client.resolveCaa(NAME, budget()));

                DNSLookupException.Reason expected = codes.contains(6)
                        ? DNSLookupException.Reason.VALIDATION_FAILURE : DNSLookupException.Reason.RCODE_FAILURE;
                assertEquals(expected, error.failure().reason(), codes.toString());
                assertEquals(1, error.failure().partialObservations().size(), codes.toString());
                assertEquals(codes.get(0).intValue(),
                        error.failure().partialObservations().get(0).diagnostic().orElseThrow().code(),
                        codes.toString());
            }
        }
    }

    /** Aggregate assurance must account for both responses in every AD-flag combination. */
    @Test
    void recordsAdAndNonAdEvidenceAcrossAliasQueries() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        for (boolean firstAd : List.of(false, true)) {
            for (boolean lastAd : List.of(false, true)) {
                String scenario = "firstAd=" + firstAd + " lastAd=" + lastAd;
                try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                    boolean first = query.getQuestion().getName().toString().equals(NAME.asciiAbsoluteName());
                    Message response = first
                            ? reply(query, Rcode.NOERROR, cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()))
                            : reply(query, Rcode.NOERROR, caa(target.asciiAbsoluteName(),
                                    "issuer.test".getBytes(StandardCharsets.US_ASCII)));
                    if (first ? firstAd : lastAd) {
                        response.getHeader().setFlag(Flags.AD);
                    }
                    return response;
                }); CAADNSClient client = open(dns)) {
                    CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

                    assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind(), scenario);
                    assertEquals(2, answer.observations().size(), scenario);
                    assertEquals(firstAd, answer.observations().get(0).authenticatedData(), scenario);
                    assertEquals(lastAd, answer.observations().get(1).authenticatedData(), scenario);
                    CAADNSClient.ValidationStatus expected = firstAd && lastAd
                            ? CAADNSClient.ValidationStatus.SECURE : CAADNSClient.ValidationStatus.UNCLASSIFIED;
                    assertEquals(expected, answer.assurance(), scenario);
                    assertEquals(List.of(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()), dns.names(), scenario);
                }
            }
        }
    }

    /** Unrelated EDNS options must not hide EDE information on either side of them. */
    @Test
    void unrelatedEdnsOptionsDoNotMaskDnssecFailure() throws Exception {
        for (boolean edeFirst : List.of(false, true)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.SERVFAIL);
                EDNSOption unrelated = new GenericEDNSOption(65001, new byte[] { 1, 2 });
                EDNSOption validation = new ExtendedErrorCodeOption(6, "validation failed");
                List<EDNSOption> options = edeFirst
                        ? List.of(validation, unrelated) : List.of(unrelated, validation);
                response.addRecord(new OPTRecord(1232, 0, 0, 0, options), Section.ADDITIONAL);
                return response;
            }); CAADNSClient client = open(dns)) {
                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> client.resolveCaa(NAME, budget()));
                assertEquals(DNSLookupException.Reason.VALIDATION_FAILURE, error.failure().reason());
                assertEquals(6, error.failure().partialObservations().get(0).diagnostic().orElseThrow().code());
            }
        }
    }

    /** Diagnostic text is flattened and bounded before retention. */
    @Test
    void boundsAndSanitizesExtendedErrorText() throws Exception {
        String text = "line\nbreak" + "x".repeat(1100);
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.SERVFAIL);
            response.addRecord(new OPTRecord(1232, 0, 0, 0,
                    new ExtendedErrorCodeOption(6, text)), Section.ADDITIONAL);
            return response;
        }); CAADNSClient client = open(dns)) {
            DNSLookupException error = assertThrows(DNSLookupException.class,
                    () -> client.resolveCaa(NAME, budget()));

            String reported = error.failure().partialObservations().get(0).diagnostic()
                    .orElseThrow().text().orElseThrow();
            assertEquals(1024, reported.length());
            assertFalse(reported.contains("\n"));
            assertTrue(reported.startsWith("line break"));
        }
    }

    @Test
    void rejectsOversizedRecordSections() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NOERROR);
            addCaaRecords(response, Section.ANSWER, 1025);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED, () -> client.resolveCaa(NAME, budget()));
        }
    }

    /** Wrong-class authority data cannot establish absence at any alias position. */
    @Test
    void rejectsWrongClassAuthorityRecords() throws Exception {
        for (int rcode : List.of(Rcode.NOERROR, Rcode.NXDOMAIN)) {
            for (int type : List.of(Type.NS, Type.SOA)) {
                for (String alias : List.of("direct", "cname", "dname")) {
                    for (boolean withInSoa : List.of(false, true)) {
                        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                            Message response = reply(query, rcode);
                            String zone = "customer.test.";
                            if (alias.equals("cname")) {
                                response.addRecord(cname(NAME.asciiAbsoluteName(), "edge.provider.test."),
                                        Section.ANSWER);
                                zone = "provider.test.";
                            } else if (alias.equals("dname")) {
                                response.addRecord(new DNAMERecord(name(zone), DClass.IN, 60,
                                        name("provider.test.")), Section.ANSWER);
                                zone = "provider.test.";
                            }
                            Record wrongClass = type == Type.NS
                                    ? new NSRecord(name(zone), DClass.CH, 60, name("ns.test."))
                                    : new SOARecord(name(zone), DClass.CH, 60, name("ns.test."),
                                            name("admin.test."), 1, 60, 60, 60, 15);
                            response.addRecord(wrongClass, Section.AUTHORITY);
                            if (withInSoa) {
                                response.addRecord(soa(zone), Section.AUTHORITY);
                            }
                            return response;
                        }); CAADNSClient client = open(dns)) {
                            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                    () -> client.resolveCaa(NAME, capacityBudget()));
                        }
                    }
                }
            }
        }
    }

    @Test
    void rejectsMismatchedQuestions() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = new Message(query.getHeader().getID());
            response.getHeader().setFlag(Flags.QR);
            response.getHeader().setFlag(Flags.RA);
            response.addRecord(Record.newRecord(name("other.test."), Type.CAA, DClass.IN), Section.QUESTION);
            response.addRecord(caa("other.test.", "issuer.test".getBytes()), Section.ANSWER);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE, () -> client.resolveCaa(NAME, budget()));
        }
    }

    /** Corrupt headers and wire data must fail closed even when dnsjava rejects them first. */
    @Test
    void malformedResponsesFailClosed() throws Exception {
        for (String corruption : List.of("qr", "opcode", "questions")) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.NOERROR,
                        caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes(StandardCharsets.US_ASCII)));
                switch (corruption) {
                    case "qr":
                        response.getHeader().unsetFlag(Flags.QR);
                        break;
                    case "opcode":
                        response.getHeader().setOpcode(Opcode.STATUS);
                        break;
                    case "questions":
                        response.addRecord(Record.newRecord(name("other.test."), Type.CAA, DClass.IN),
                                Section.QUESTION);
                        break;
                    default:
                        throw new IllegalStateException();
                }
                return response;
            }); CAADNSClient client = open(dns)) {
                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> client.resolveCaa(NAME, capacityBudget()), corruption);
                dns.awaitResponseWritten();
                assertEquals(DNSLookupException.Reason.MALFORMED_RESPONSE, error.failure().reason(), corruption);
            }
        }

        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(
                query -> reply(query, Rcode.NOERROR,
                        caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes(StandardCharsets.US_ASCII))),
                wire -> Arrays.copyOf(wire, wire.length - 2));
                CAADNSClient client = open(dns)) {
            DNSLookupException error = assertThrows(DNSLookupException.class,
                    () -> client.resolveCaa(NAME, capacityBudget()));
            dns.awaitResponseWritten();
            assertEquals(DNSLookupException.Reason.MALFORMED_RESPONSE, error.failure().reason());
        }
    }

    @Test
    void sharesQueryBudgetAcrossAliasQueries() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR, cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()));
            }
            return reply(query, Rcode.NOERROR, caa(target.asciiAbsoluteName(), "issuer.test".getBytes()));
        }); CAADNSClient client = open(dns)) {
            TestCAALookupBudget limited = new TestCAALookupBudget(
                    new CAAPolicy.Limits(Duration.ofSeconds(2), Duration.ofSeconds(1), 1, 1));
            DNSLookupException error = assertThrows(DNSLookupException.class,
                    () -> client.resolveCaa(NAME, limited));

            assertEquals(DNSLookupException.Reason.LIMIT_EXCEEDED, error.failure().reason());
            assertEquals(1, error.failure().partialObservations().size());
            assertEquals(NAME, error.failure().partialObservations().get(0).question());
        }
    }

    @Test
    @Timeout(15)
    void capacityOneAllowsCnameAlias() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR,
                        cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()));
            }
            return reply(query, Rcode.NOERROR, caa(target.asciiAbsoluteName(), "issuer.test".getBytes()));
        }); CAADNSClient client = openCapacityOne(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, capacityBudget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(target, answer.records().get(0).owner());
        }
    }

    @Test
    @Timeout(15)
    void capacityOneAllowsDnameAlias() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                Message response = reply(query, Rcode.NOERROR);
                response.addRecord(new DNAMERecord(name("customer.test."), DClass.IN, 45,
                        name("provider.test.")), Section.ANSWER);
                return response;
            }
            return reply(query, Rcode.NOERROR, caa(name, "issuer.test".getBytes()));
        }); CAADNSClient client = openCapacityOne(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, capacityBudget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(new DNSDomainName("www.provider.test."), answer.records().get(0).owner());
        }
    }

    @Test
    @Timeout(15)
    void configuredTransportCapacityRejectsThenRecovers() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            entered.countDown();
            try {
                assertTrue(release.await(5, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new RuntimeException(e);
            }
            return reply(query, Rcode.NOERROR,
                    caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes()));
        })) {
            Map<String, String> settings = new HashMap<>(dns.config().settings());
            settings.put("maxPendingQueries", "1");
            try (CAADNSClient client = new DNSJavaCAAProvider().open(
                    new CAADNSClientProvider.Config(settings))) {
                ExecutorService worker = Executors.newSingleThreadExecutor();
                try {
                    Future<CAADNSClient.LookupResult> first =
                            worker.submit(() -> client.resolveCaa(NAME, capacityBudget()));
                    assertTrue(entered.await(3, TimeUnit.SECONDS));
                    assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED,
                            () -> client.resolveCaa(NAME, capacityBudget()));

                    release.countDown();
                    assertEquals(CAADNSClient.LookupKind.RRSET, first.get(3, TimeUnit.SECONDS).kind());
                    assertEquals(CAADNSClient.LookupKind.RRSET, client.resolveCaa(NAME, capacityBudget()).kind());
                } finally {
                    release.countDown();
                    worker.shutdownNow();
                    assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS));
                }
            }
        }
    }

    @Test
    @Timeout(5)
    void timesOutOnSilentResolver() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns =
                new DNSJavaCAAProviderTestFixture(query -> null);
                CAADNSClient client = open(dns)) {
            TestCAALookupBudget limited = new TestCAALookupBudget(
                    new CAAPolicy.Limits(Duration.ofMillis(300), Duration.ofMillis(150), 2, 1));
            assertReason(DNSLookupException.Reason.TIMEOUT, () -> client.resolveCaa(NAME, limited));
        }
    }

    /** The caller must return within the attempt deadline. */
    @Test
    @Timeout(5)
    void attemptDeadlineBoundsCallerWait() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns =
                new DNSJavaCAAProviderTestFixture(query -> null);
                CAADNSClient client = open(dns)) {
            TestCAALookupBudget limited = new TestCAALookupBudget(
                    new CAAPolicy.Limits(Duration.ofMillis(150), Duration.ofSeconds(1), 2, 1));
            long started = System.nanoTime();

            assertReason(DNSLookupException.Reason.TIMEOUT, () -> client.resolveCaa(NAME, limited));
            assertTrue(System.nanoTime() - started < TimeUnit.MILLISECONDS.toNanos(900),
                    "Caller exceeded the attempt deadline");
        }
    }

    /** A timeout after an alias response must retain the earlier observation. */
    @Test
    @Timeout(5)
    void aliasTimeoutPreservesEarlierObservations() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query ->
                query.getQuestion().getName().toString().equals(NAME.asciiAbsoluteName())
                        ? reply(query, Rcode.NOERROR, cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()))
                        : null); CAADNSClient client = open(dns)) {
            TestCAALookupBudget limited = new TestCAALookupBudget(
                    new CAAPolicy.Limits(Duration.ofMillis(500), Duration.ofMillis(150), 4, 1));

            DNSLookupException error = assertThrows(DNSLookupException.class,
                    () -> client.resolveCaa(NAME, limited));
            assertEquals(DNSLookupException.Reason.TIMEOUT, error.failure().reason());
            assertFalse(error.failure().partialObservations().isEmpty());
            assertEquals(NAME, error.failure().partialObservations().get(0).question());
            assertTrue(dns.names().contains(NAME.asciiAbsoluteName()));
            assertTrue(dns.names().contains(target.asciiAbsoluteName()));
        }
    }

    @Test
    void closeCancelsActiveQuery() throws Exception {
        CountDownLatch received = new CountDownLatch(1);
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            received.countDown();
            return null;
        }); CAADNSClient client = open(dns)) {
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                Future<DNSLookupException> result = worker.submit(() -> {
                    CAADNSClient.LookupResult ignored = client.resolveCaa(NAME, capacityBudget());
                    return null;
                });
                assertTrue(received.await(3, TimeUnit.SECONDS));
                client.close();

                Exception error = assertThrows(Exception.class, () -> result.get(3, TimeUnit.SECONDS));
                assertTrue(error.getCause() instanceof DNSLookupException);
                assertEquals(DNSLookupException.Reason.CANCELLED,
                        ((DNSLookupException) error.getCause()).failure().reason());
            } finally {
                worker.shutdownNow();
            }
        }
    }

    /**
     * Shutdown during setup must cancel the caller even when its waiting future
     * is registered after close() returns. The timeout hook runs after the last
     * pre-transport lifecycle check, so TCP may still start in that case. The
     * test requires prompt caller cancellation, not an abort of underlying TCP.
     */
    @Test
    @Timeout(30)
    void shutdownDuringLookupSetupCancelsLateRegistrations() throws Exception {
        for (String closeDuring : List.of("reservation", "timeout")) {
            try (DNSJavaCAAProviderTestFixture dns =
                    new DNSJavaCAAProviderTestFixture(query -> null);
                    CAADNSClient client = open(dns)) {
                TestCAALookupBudget delegate = capacityBudget();
                CAADNSClient.LookupBudget closingBudget = new CAADNSClient.LookupBudget() {
                    private boolean reserved;

                    @Override
                    public Duration remaining() {
                        return delegate.remaining();
                    }

                    @Override
                    public Duration queryTimeout() {
                        if (reserved && closeDuring.equals("timeout")) {
                            // TCP may start after this hook; registration checks
                            // must still cancel the waiting caller.
                            client.close();
                        }
                        return delegate.queryTimeout();
                    }

                    @Override
                    public void reserveQuery() throws DNSLookupException {
                        delegate.reserveQuery();
                        reserved = true;
                        if (closeDuring.equals("reservation")) {
                            client.close();
                        }
                    }
                };
                ExecutorService worker = Executors.newSingleThreadExecutor();
                try {
                    Future<DNSLookupException> pending = worker.submit(() -> assertThrows(DNSLookupException.class,
                            () -> client.resolveCaa(NAME, closingBudget)));
                    // This must finish through cancellation, before the ten-second query timeout.
                    DNSLookupException error = pending.get(5, TimeUnit.SECONDS);
                    assertEquals(DNSLookupException.Reason.CANCELLED, error.failure().reason(), closeDuring);
                    assertReason(DNSLookupException.Reason.CANCELLED, () -> client.resolveCaa(NAME, capacityBudget()));
                    // Reservation-time shutdown is followed by another check
                    // before transport admission. Only that case requires no DNS traffic.
                    if (closeDuring.equals("reservation")) {
                        assertTrue(dns.names().isEmpty(), "Reservation-time shutdown must prevent DNS queries");
                    }
                } finally {
                    worker.shutdownNow();
                    assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS));
                }
            }
        }
    }

    /** A decoded query may reach reply submission after the executor has shut down. */
    @Test
    void fixtureIgnoresReplySubmissionAfterShutdown() throws Exception {
        CountDownLatch decoded = new CountDownLatch(1);
        CountDownLatch hold = new CountDownLatch(1);
        AtomicInteger handlers = new AtomicInteger();
        DNSJavaCAAProviderTestFixture dns = DNSJavaCAAProviderTestFixture.concurrentReplies(query -> {
            handlers.incrementAndGet();
            return null;
        }, () -> {
            decoded.countDown();
            try {
                hold.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        ExecutorService worker = Executors.newSingleThreadExecutor();
        try (CAADNSClient client = open(dns)) {
            Future<?> caller = worker.submit(() ->
                    assertReason(DNSLookupException.Reason.CANCELLED, () -> client.resolveCaa(NAME, capacityBudget())));
            assertTrue(decoded.await(3, TimeUnit.SECONDS));
            client.close();
            caller.get(3, TimeUnit.SECONDS);
            dns.close(); // Interrupt the paused reader, which then attempts the late submission.
            assertEquals(0, handlers.get(), "A rejected task must not execute its handler");
        } finally {
            hold.countDown();
            worker.shutdownNow();
            try {
                assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS));
            } finally {
                dns.close();
            }
        }
    }

    /** Assertions thrown by a handler during close() must reach the test thread. */
    @Test
    void fixtureReportsHandlerAssertionDuringShutdown() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch hold = new CountDownLatch(1);
        AssertionError expected = new AssertionError("Handler failed during shutdown");
        DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            entered.countDown();
            try {
                hold.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            throw expected;
        });
        ExecutorService worker = Executors.newSingleThreadExecutor();
        try (CAADNSClient client = open(dns)) {
            Future<?> caller = worker.submit(() -> {
                assertReason(DNSLookupException.Reason.CANCELLED, () -> client.resolveCaa(NAME, capacityBudget()));
            });
            assertTrue(entered.await(3, TimeUnit.SECONDS));
            client.close();
            caller.get(3, TimeUnit.SECONDS);
            AssertionError error = assertThrows(AssertionError.class, dns::close);
            assertTrue(error.getCause() == expected, "The original handler assertion must be retained");
        } finally {
            hold.countDown();
            worker.shutdownNow();
            Throwable workerFailure = null;
            try {
                assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS));
            } catch (Throwable e) {
                workerFailure = e;
                throw e;
            } finally {
                // Close once even if joining failed, preserving the first failure.
                try {
                    closeFixtureAfterHandlerAssert(dns, expected);
                } catch (Throwable fixtureFailure) {
                    if (workerFailure == null) {
                        throw fixtureFailure;
                    }
                    workerFailure.addSuppressed(fixtureFailure);
                } finally {
                    if (workerFailure instanceof InterruptedException) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        }
    }

    /**
     * Closes a fixture whose handler already failed, tolerating only that
     * recorded assertion. Any other fixture failure reaches the caller.
     */
    private static void closeFixtureAfterHandlerAssert(DNSJavaCAAProviderTestFixture dns,
            AssertionError expected) throws Exception {
        try {
            dns.close();
        } catch (AssertionError error) {
            if (error.getCause() != expected) {
                throw error;
            }
        }
    }

    /** Cancelling one caller must leave another lookup on the same client waiting normally. */
    @Test
    @Timeout(20)
    void interruptedCallerDoesNotCancelAnotherLookupOnSameClient() throws Exception {
        DNSDomainName survivingName = new DNSDomainName("surviving.test.");
        CountDownLatch received = new CountDownLatch(2);
        CountDownLatch firstReceived = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            received.countDown();
            if (query.getQuestion().getName().equals(name(NAME.asciiAbsoluteName()))) {
                firstReceived.countDown();
                return null;
            }
            try {
                assertTrue(release.await(10, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError(e);
            }
            return reply(query, Rcode.NOERROR,
                    caa(survivingName.asciiAbsoluteName(), "issuer.test".getBytes(StandardCharsets.US_ASCII)));
        }); CAADNSClient client = open(dns)) {
            Thread caller = new Thread(() -> {
                try {
                    DNSLookupException error = assertThrows(DNSLookupException.class,
                            () -> client.resolveCaa(NAME, capacityBudget()));
                    assertEquals(DNSLookupException.Reason.CANCELLED, error.failure().reason());
                    assertTrue(Thread.currentThread().isInterrupted(), "Caller interrupt must be preserved");
                } catch (Throwable e) {
                    failure.set(e);
                }
            }, "caa-cancelled-caller");
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                caller.start();
                assertTrue(firstReceived.await(3, TimeUnit.SECONDS));
                Future<CAADNSClient.LookupResult> active = worker.submit(() ->
                        client.resolveCaa(survivingName, capacityBudget()));
                assertTrue(received.await(3, TimeUnit.SECONDS), "Both lookups must reach the resolver");

                caller.interrupt();
                caller.join(3000);
                assertFalse(caller.isAlive(), "Interrupted caller must return promptly");
                assertNull(failure.get());
                assertFalse(active.isDone(), "The other lookup must remain pending while its reply is held");

                release.countDown();
                CAADNSClient.LookupResult result = active.get(3, TimeUnit.SECONDS);
                assertEquals(CAADNSClient.LookupKind.RRSET, result.kind());
                assertEquals(survivingName, result.records().get(0).owner());
                assertEquals(CAADNSClient.LookupKind.RRSET,
                        client.resolveCaa(survivingName, capacityBudget()).kind());
            } finally {
                release.countDown();
                caller.interrupt();
                caller.join(3000);
                worker.shutdownNow();
                assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS));
            }
        }
    }

    @Test
    void concurrentCallsIsolateResults() throws Exception {
        ExecutorService workers = Executors.newFixedThreadPool(4);
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> reply(query, Rcode.NOERROR,
                caa(query.getQuestion().getName().toString(), "issuer.test".getBytes())));
                CAADNSClient client = open(dns)) {
            List<Future<CAADNSClient.LookupResult>> pending = new java.util.ArrayList<>();
            for (int i = 0; i < 4; i++) {
                DNSDomainName candidate = new DNSDomainName("n" + i + ".customer.test.");
                pending.add(workers.submit(() -> client.resolveCaa(candidate, budget())));
            }

            for (int i = 0; i < pending.size(); i++) {
                DNSDomainName expected = new DNSDomainName("n" + i + ".customer.test.");
                CAADNSClient.LookupResult result = pending.get(i).get(3, TimeUnit.SECONDS);
                assertEquals(expected, result.candidate());
                assertEquals(expected, result.records().get(0).owner());
                assertEquals(expected, result.observations().get(0).question());
            }
        } finally {
            workers.shutdownNow();
        }
    }

    @Test
    void rejectsUnexpectedRcodesEvenWithCaaRecords() throws Exception {
        for (int rcode : List.of(Rcode.SERVFAIL, Rcode.REFUSED, Rcode.NXDOMAIN)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> reply(query, rcode,
                    caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes())));
                    CAADNSClient client = open(dns)) {
                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> client.resolveCaa(NAME, budget()),
                        "RCODE " + rcode + " must not return usable CAA");
                DNSLookupException.Reason expected = rcode == Rcode.NXDOMAIN
                        ? DNSLookupException.Reason.MALFORMED_RESPONSE : DNSLookupException.Reason.RCODE_FAILURE;
                assertEquals(expected, error.failure().reason(), "RCODE " + rcode);
            }
        }
    }

    @Test
    void rejectsCaaRecordsFromWrongClass() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            CAARecord caa = caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes());
            Record wrongClass = Record.newRecord(caa.getName(), Type.CAA, DClass.CH, 60,
                    caa.rdataToWireCanonical());
            return reply(query, Rcode.NOERROR, wrongClass);
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsCaaAndCnameAtSameOwner() throws Exception {
        for (boolean cnameFirst : List.of(false, true)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                CAARecord grant = caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes(StandardCharsets.US_ASCII));
                CNAMERecord alias = cname(NAME.asciiAbsoluteName(), "edge.provider.test.");
                if (cnameFirst) {
                    return reply(query, Rcode.NOERROR, alias, grant);
                }
                return reply(query, Rcode.NOERROR, grant, alias);
            }); CAADNSClient client = open(dns)) {
                assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                        () -> client.resolveCaa(NAME, budget()));
            }
        }
    }

    @Test
    void rejectsCaaAtSynthesizedCnameOwner() throws Exception {
        for (boolean afterCname : List.of(false, true)) {
            for (boolean dnameFirst : List.of(false, true)) {
                String owner = afterCname ? "edge.alias.test." : NAME.asciiAbsoluteName();
                String ancestor = afterCname ? "alias.test." : "customer.test.";
                try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                    Message response = reply(query, Rcode.NOERROR);
                    if (afterCname) {
                        response.addRecord(cname(NAME.asciiAbsoluteName(), owner), Section.ANSWER);
                    }
                    Record alias = new DNAMERecord(name(ancestor), DClass.IN, 60, name("provider.test."));
                    Record grant = caa(owner, "issuer.test".getBytes(StandardCharsets.US_ASCII));
                    response.addRecord(dnameFirst ? alias : grant, Section.ANSWER);
                    response.addRecord(dnameFirst ? grant : alias, Section.ANSWER);
                    return response;
                }); CAADNSClient client = open(dns)) {
                    assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            () -> client.resolveCaa(NAME, capacityBudget()));
                }
            }
        }
    }

    @Test
    void rejectsNxrrsetRcode() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns =
                new DNSJavaCAAProviderTestFixture(query -> reply(query, Rcode.NXRRSET));
                CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.RCODE_FAILURE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsServfailAliasEvenWhenRequeryWouldSucceed() throws Exception {
        String target = "edge.provider.test.";
        try (DNSJavaCAAProviderTestFixture dns =
                new DNSJavaCAAProviderTestFixture(query -> query.getQuestion().getName().toString()
                        .equals(NAME.asciiAbsoluteName())
                        ? reply(query, Rcode.SERVFAIL, cname(NAME.asciiAbsoluteName(), target))
                        : reply(query, Rcode.NOERROR, caa(target, "issuer.test".getBytes())));
                CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.RCODE_FAILURE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    /** Cancellation must not free capacity for work still running on the transport. */
    @Test
    @Timeout(60)
    void cancelledCallersReturnAndClientRecovers() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            entered.countDown();
            try {
                assertTrue(release.await(8, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(e);
            }
            return reply(query, Rcode.NOERROR, caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes()));
        }); CAADNSClient client = openCapacityOne(dns)) {
            AtomicReference<Throwable> failure = new AtomicReference<>();
            Thread caller = new Thread(() -> {
                try {
                    // Keep transport expiry beyond the bounded cancellation checks below.
                    client.resolveCaa(NAME, capacityBudget());
                    failure.set(new AssertionError("Interrupted lookup succeeded"));
                } catch (DNSLookupException e) {
                    if (e.failure().reason() != DNSLookupException.Reason.CANCELLED) {
                        failure.set(e);
                    }
                } catch (Throwable e) {
                    failure.set(e);
                }
            });
            try {
                caller.start();
                assertTrue(entered.await(3, TimeUnit.SECONDS));
                caller.interrupt();
                caller.join(3000);
                assertFalse(caller.isAlive());
                assertNull(failure.get());

                // The interrupted caller's TCP work still holds the only permit.
                assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED,
                        () -> client.resolveCaa(NAME, budget()));
            } finally {
                release.countDown();
                caller.interrupt();
                caller.join(3000);
            }

            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (true) {
                try {
                    assertEquals(CAADNSClient.LookupKind.RRSET,
                            client.resolveCaa(NAME, budget()).kind());
                    break;
                } catch (DNSLookupException e) {
                    if (e.failure().reason() != DNSLookupException.Reason.LIMIT_EXCEEDED
                            || System.nanoTime() >= deadline) {
                        throw e;
                    }
                    Thread.sleep(10);
                }
            }
        }
    }


    /** Exact-owner DNAME filtering follows both wire and synthesized aliases. */
    @Test
    void ignoresDnameAtTerminalAliasOwner() throws Exception {
        for (boolean dnameHop : List.of(false, true)) {
            for (boolean absent : List.of(false, true)) {
                for (boolean dnameFirst : List.of(false, true)) {
                    String target = dnameHop ? "www.provider.test." : "edge.provider.test.";
                    try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                        Message response = reply(query, Rcode.NOERROR);
                        Record alias = dnameHop
                                ? new DNAMERecord(name("customer.test."), DClass.IN, 60, name("provider.test."))
                                : cname(NAME.asciiAbsoluteName(), target);
                        response.addRecord(alias, Section.ANSWER);
                        DNAMERecord ignored = new DNAMERecord(name(target), DClass.IN, 60, name("elsewhere.test."));
                        if (dnameFirst) {
                            response.addRecord(ignored, Section.ANSWER);
                        }
                        if (absent) {
                            response.addRecord(soa("provider.test."), Section.AUTHORITY);
                        } else {
                            response.addRecord(caa(target, "issuer.test".getBytes(StandardCharsets.US_ASCII)),
                                    Section.ANSWER);
                        }
                        if (!dnameFirst) {
                            response.addRecord(ignored, Section.ANSWER);
                        }
                        return response;
                    }); CAADNSClient client = open(dns)) {
                        CAADNSClient.LookupResult result = client.resolveCaa(NAME, oneQueryBudget());
                        assertEquals(absent ? CAADNSClient.LookupKind.ABSENT : CAADNSClient.LookupKind.RRSET,
                                result.kind());
                        if (!absent) {
                            assertEquals(new DNSDomainName(target), result.records().get(0).owner());
                        }
                        assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
                    }
                }
            }
        }
    }

    /** Wrong-class answers are rejected even when DNAME filtering would remove them. */
    @Test
    void rejectsWrongClassAnswerBeforeDnameFiltering() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Record wrongClass = new DNAMERecord(name("edge.provider.test."), DClass.CH, 60,
                    name("elsewhere.test."));
            return reply(query, Rcode.NOERROR,
                    cname(NAME.asciiAbsoluteName(), "edge.provider.test."),
                    wrongClass,
                    caa("edge.provider.test.", "issuer.test".getBytes(StandardCharsets.US_ASCII)));
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    /** The filtered exact-owner DNAME must take its signatures with it. */
    @Test
    void removesSignaturesOfFilteredExactOwnerDname() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            RRSIGRecord signature = new RRSIGRecord(name("edge.provider.test."), DClass.IN, 60,
                    Type.DNAME, 8, 300, Instant.now().plus(Duration.ofDays(1)), Instant.now(),
                    12345, name("test."), new byte[] { 1 });
            return reply(query, Rcode.NOERROR,
                    cname(NAME.asciiAbsoluteName(), "edge.provider.test."),
                    signature,
                    new DNAMERecord(name("edge.provider.test."), DClass.IN, 60, name("elsewhere.test.")),
                    caa("edge.provider.test.", "issuer.test".getBytes(StandardCharsets.US_ASCII)));
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult result = client.resolveCaa(NAME, budget());
            assertEquals(CAADNSClient.LookupKind.RRSET, result.kind());
            assertEquals(new DNSDomainName("edge.provider.test."), result.records().get(0).owner());
            assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
        }
    }

    /** RFC 6672 forbids CNAME and DNAME sharing an owner, in either record order. */
    @Test
    void rejectsCnameAndDnameAtTheSameOwner() throws Exception {
        for (boolean dnameFirst : List.of(false, true)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.NOERROR);
                Record conflict = new DNAMERecord(name(NAME.asciiAbsoluteName()), DClass.IN, 45,
                        name("provider.test."));
                Record alias = cname(NAME.asciiAbsoluteName(), "edge.provider.test.");
                if (dnameFirst) {
                    response.addRecord(conflict, Section.ANSWER);
                    response.addRecord(alias, Section.ANSWER);
                } else {
                    response.addRecord(alias, Section.ANSWER);
                    response.addRecord(conflict, Section.ANSWER);
                }
                response.addRecord(caa("edge.provider.test.",
                        "issuer.test".getBytes(StandardCharsets.US_ASCII)), Section.ANSWER);
                return response;
            }); CAADNSClient client = open(dns)) {
                assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                        () -> client.resolveCaa(NAME, capacityBudget()));
                assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
            }
        }
    }

    /** One owner allows only one DNAME target (RFC 6672 section 2.4), in either order. */
    @Test
    void rejectsConflictingDnameTargetsAtOneOwner() throws Exception {
        for (boolean reverseOrder : List.of(false, true)) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                Message response = reply(query, Rcode.NOERROR);
                Record first = new DNAMERecord(name(NAME.asciiAbsoluteName()), DClass.IN, 45,
                        name("provider.test."));
                Record second = new DNAMERecord(name(NAME.asciiAbsoluteName()), DClass.IN, 45,
                        name("other.test."));
                response.addRecord(reverseOrder ? second : first, Section.ANSWER);
                response.addRecord(reverseOrder ? first : second, Section.ANSWER);
                // Without rejection, filtering would remove both DNAMEs and leave
                // the CAA record as a usable answer.
                response.addRecord(caa(NAME.asciiAbsoluteName(),
                        "issuer.test".getBytes(StandardCharsets.US_ASCII)), Section.ANSWER);
                return response;
            }); CAADNSClient client = open(dns)) {
                assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                        () -> client.resolveCaa(NAME, capacityBudget()));
                assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
            }
        }
    }

    @Test
    void rejectsDirectNxdomainWithUnrelatedSoa() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            Message response = reply(query, Rcode.NXDOMAIN);
            response.addRecord(soa("other.test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    /** Capacity rejection must leave the caller's last reservation available for a later name. */
    @Test
    void capacityRejectionPreservesQueryBudget() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            entered.countDown();
            try {
                assertTrue(release.await(5, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(e);
            }
            return reply(query, Rcode.NOERROR, caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes()));
        }); CAADNSClient client = openCapacityOne(dns)) {
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                Future<CAADNSClient.LookupResult> first =
                        worker.submit(() -> client.resolveCaa(NAME, capacityBudget()));
                assertTrue(entered.await(3, TimeUnit.SECONDS));
                TestCAALookupBudget retry = oneQueryBudget();
                assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED, () -> client.resolveCaa(NAME, retry));
                release.countDown();
                assertEquals(CAADNSClient.LookupKind.RRSET, first.get(3, TimeUnit.SECONDS).kind());
                assertEquals(CAADNSClient.LookupKind.RRSET, client.resolveCaa(NAME, retry).kind());
                assertEquals(2, dns.names().size());
            } finally {
                release.countDown();
                worker.shutdownNow();
                assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS));
            }
        }
    }

    /** Reservation, clock and timeout failures must each return the admitted slot. */
    @Test
    void setupFailureReleasesTransportCapacity() throws Exception {
        for (String failAt : List.of("reservation", "remaining", "timeout", "runtime")) {
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query ->
                    reply(query, Rcode.NOERROR, caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes())));
                    CAADNSClient client = openCapacityOne(dns)) {
                CAADNSClient.LookupBudget broken = new CAADNSClient.LookupBudget() {
                    private boolean reserved;

                    @Override
                    public Duration remaining() {
                        return reserved && failAt.equals("remaining") ? Duration.ZERO : Duration.ofSeconds(3);
                    }

                    @Override
                    public Duration queryTimeout() {
                        if (reserved && failAt.equals("runtime")) {
                            throw new IllegalStateException("Fixture clock failed");
                        }
                        return reserved && failAt.equals("timeout") ? Duration.ZERO : Duration.ofSeconds(1);
                    }

                    @Override
                    public void reserveQuery() throws DNSLookupException {
                        reserved = true;
                        if (failAt.equals("reservation")) {
                            throw new DNSLookupException(new DNSLookupException.Failure(
                                    DNSLookupException.Reason.LIMIT_EXCEEDED, "Fixture budget exhausted", List.of()));
                        }
                    }
                };
                assertThrows(DNSLookupException.class, () -> client.resolveCaa(NAME, broken), failAt);
                assertEquals(CAADNSClient.LookupKind.RRSET, client.resolveCaa(NAME, budget()).kind(), failAt);
                assertEquals(1, dns.names().size(), failAt);
            }
        }
    }

    private static CAADNSClient open(DNSJavaCAAProviderTestFixture fixture) throws DNSLookupException {
        return new DNSJavaCAAProvider().open(fixture.config());
    }

    private static CAADNSClient openCapacityOne(DNSJavaCAAProviderTestFixture fixture) throws DNSLookupException {
        Map<String, String> settings = new HashMap<>(fixture.config().settings());
        settings.put("maxPendingQueries", "1");
        return new DNSJavaCAAProvider().open(new CAADNSClientProvider.Config(settings));
    }

    private static TestCAALookupBudget budget() {
        return new TestCAALookupBudget(
                new CAAPolicy.Limits(Duration.ofSeconds(3), Duration.ofSeconds(1), 10, 2));
    }

    private static TestCAALookupBudget oneQueryBudget() {
        return new TestCAALookupBudget(
                new CAAPolicy.Limits(Duration.ofSeconds(3), Duration.ofSeconds(1), 1, 2));
    }

    private static TestCAALookupBudget aliasBudget() {
        return new TestCAALookupBudget(
                new CAAPolicy.Limits(Duration.ofSeconds(5), Duration.ofSeconds(1), 64, 2));
    }

    private static TestCAALookupBudget capacityBudget() {
        return new TestCAALookupBudget(
                new CAAPolicy.Limits(Duration.ofSeconds(10), Duration.ofSeconds(10), 10, 2));
    }

    private static void assertReason(DNSLookupException.Reason expected, Action action) {
        DNSLookupException error = assertThrows(DNSLookupException.class, action::run);
        assertEquals(expected, error.failure().reason());
    }

    private interface Action {
        void run() throws Exception;
    }

    private static Name name(String value) {
        return Name.fromConstantString(value);
    }

    private static CAARecord caa(String owner, byte[] value) {
        return caa(owner, 0, "issue", value);
    }

    private static CAARecord caa(String owner, int flags, String tag, byte[] value) {
        byte[] tagBytes = tag.getBytes(StandardCharsets.US_ASCII);
        byte[] rdata = new byte[2 + tagBytes.length + value.length];
        rdata[0] = (byte) flags;
        rdata[1] = (byte) tagBytes.length;
        System.arraycopy(tagBytes, 0, rdata, 2, tagBytes.length);
        System.arraycopy(value, 0, rdata, 2 + tagBytes.length, value.length);
        return (CAARecord) Record.newRecord(name(owner), Type.CAA, DClass.IN, 60, rdata);
    }

    private static void addCaaRecords(Message response, int section, int count) {
        for (int index = 0; index < count; index++) {
            String owner = "r" + section + "-" + index + ".test.";
            response.addRecord(caa(owner, new byte[] { 'x' }), section);
        }
    }

    private static CNAMERecord cname(String source, String target) {
        return new CNAMERecord(name(source), DClass.IN, 30, name(target));
    }

    private static SOARecord soa(String owner) {
        return new SOARecord(name(owner), DClass.IN, 30, name("ns.test."), name("admin.test."),
                1, 60, 60, 60, 15);
    }

    private static Message reply(Message query, int rcode, Record... records) {
        Message response = new Message(query.getHeader().getID());
        response.getHeader().setFlag(Flags.QR);
        response.getHeader().setFlag(Flags.RA);
        response.getHeader().setRcode(rcode);
        response.addRecord(query.getQuestion(), Section.QUESTION);
        for (Record record : records) {
            response.addRecord(record, Section.ANSWER);
        }
        return response;
    }
}
