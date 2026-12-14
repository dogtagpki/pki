// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa.dnsjava;

import java.io.PrintWriter;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Stream;

import org.dogtagpki.acme.caa.CAADNSClient;
import org.dogtagpki.acme.caa.CAADNSClientProvider;
import org.dogtagpki.acme.caa.CAADecision;
import org.dogtagpki.acme.caa.CAAPolicy;
import org.dogtagpki.acme.caa.CAARequest;
import org.dogtagpki.acme.caa.DNSDomainName;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.dogtagpki.acme.caa.DefaultCAAValidator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.xbill.DNS.CAARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Section;

/**
 * Opt-in comparison of transport capacities under controlled loopback workloads.
 * Reports outcomes, admitted-success latency, recovery and whole-JVM resource
 * deltas. The DNS fixture shares this JVM; these are not isolated client costs,
 * resolver/DNSSEC benchmarks, or production throughput qualification.
 */
@Timeout(value = 10, unit = TimeUnit.MINUTES)
@EnabledIfSystemProperty(named = "caa.test.capacityProfile", matches = "true")
public class DNSJavaCAACapacityProfileTest {
    private static final String PREFIX = "caa.capacityProfile.";

    @Test
    void profilesTransportAndValidationCapacity() throws Exception {
        String capacities = System.getProperty(PREFIX + "capacities", "1,2,4,8,16,32");
        int callers = number("callers", 32, 128);
        int requests = number("requests", 256, 100000);
        int validations = number("validationConcurrency", 8, 1024);
        int queryMillis = number("queryTimeoutMillis", 200, 5000);
        int delayMillis = number("replyDelayMillis", 20, 5000);
        int gapMillis = number("pacedGapMillis", 10, 1000);
        int largeRrset = number("largeRrsetRecords", 64, 1024);
        List<Integer> limits = new ArrayList<>();
        for (String value : capacities.split(",", -1)) {
            limits.add(checkedNumber("capacities", value.trim(), 1024));
        }

        Path directory = Path.of("target");
        Files.createDirectories(directory);
        Properties parameters = new Properties();
        parameters.setProperty("capacities", capacities);
        parameters.setProperty("callers", Integer.toString(callers));
        parameters.setProperty("requests", Integer.toString(requests));
        parameters.setProperty("validationConcurrency", Integer.toString(validations));
        parameters.setProperty("queryTimeoutMillis", Integer.toString(queryMillis));
        parameters.setProperty("replyDelayMillis", Integer.toString(delayMillis));
        parameters.setProperty("pacedGapMillis", Integer.toString(gapMillis));
        parameters.setProperty("largeRrsetRecords", Integer.toString(largeRrset));
        try (Writer output = Files.newBufferedWriter(directory.resolve("caa-capacity-profile.properties"))) {
            parameters.store(output, "Controlled loopback profile; not deployment qualification");
        }

        // The project uses JUL-backed SLF4J. Avoid making thousands of capacity
        // rejection log writes part of this profile; restore the level afterwards.
        Logger logger = Logger.getLogger(DefaultCAAValidator.class.getName());
        Level previous = logger.getLevel();
        logger.setLevel(Level.OFF);
        try (PrintWriter output = new PrintWriter(Files.newBufferedWriter(directory.resolve("caa-capacity-profile.csv")))) {
            String header = "capacity,validationConcurrency,callers,workload,mode,requests,allow,deny,"
                    + "limitExceeded,timeouts,cancelled,otherErrors,dnsQueries,allowP50Ms,allowP95Ms,"
                    + "allowP99Ms,errorP95Ms,allowedPerSecond,recoveryMs,recovered,fdDelta,threadDelta,heapDeltaKiB";
            output.println(header);
            System.out.println(header);
            for (int capacity : limits) {
                for (String workload : List.of("fast", "delayed", "silent", "mixed")) {
                    for (boolean paced : new boolean[] { false, true }) {
                        String row = profile(capacity, validations, callers, requests, queryMillis,
                                delayMillis, paced ? gapMillis : 0, largeRrset, workload);
                        output.println(row);
                        output.flush();
                        System.out.println(row);
                    }
                }
            }
            if (output.checkError()) {
                throw new IllegalStateException("Cannot write capacity profile results");
            }
        } finally {
            logger.setLevel(previous);
        }
    }

    private static String profile(int capacity, int validations, int callers, int requests,
            int queryMillis, int delayMillis, int gapMillis, int largeRrset, String workload) throws Exception {
        AtomicBoolean measuring = new AtomicBoolean();
        CAAPolicy policy = new CAAPolicy(Set.of("issuer.test"),
                new CAAPolicy.Limits(Duration.ofSeconds(5), Duration.ofMillis(queryMillis), 1, validations));
        try (DNSJavaCAAProviderTestFixture dns = DNSJavaCAAProviderTestFixture.concurrentReplies(query ->
                response(query, measuring.get(), workload, delayMillis, queryMillis, largeRrset));
                DefaultCAAValidator validator = new DefaultCAAValidator(open(dns, capacity), policy)) {
            if (validator.validate(request("ready")).outcome() != CAADecision.Outcome.ALLOW) {
                throw new IllegalStateException("Profile fixture failed its warm-up query");
            }
            long descriptors = descriptors();
            int threads = Thread.getAllStackTraces().size();
            long heap = heapUsed();
            int beforeQueries = dns.names().size();
            AtomicInteger next = new AtomicInteger();
            CountDownLatch ready = new CountDownLatch(callers);
            CountDownLatch start = new CountDownLatch(1);
            ExecutorService workers = Executors.newFixedThreadPool(callers);
            List<Future<List<Sample>>> calls = new ArrayList<>();
            List<Sample> samples = new ArrayList<>();
            long started;
            long elapsed;
            try {
                for (int i = 0; i < callers; i++) {
                    calls.add(workers.submit(() -> {
                        List<Sample> results = new ArrayList<>();
                        ready.countDown();
                        start.await();
                        int id;
                        while ((id = next.getAndIncrement()) < requests) {
                            CAARequest request = request("q" + id);
                            long submitted = System.nanoTime();
                            CAADecision decision = validator.validate(request);
                            long duration = System.nanoTime() - submitted;
                            DNSLookupException.Failure failure = decision.names().get(0).failure().orElse(null);
                            results.add(new Sample(duration, decision.outcome(), failure == null ? null : failure.reason()));
                            if (gapMillis > 0) {
                                Thread.sleep(gapMillis);
                            }
                        }
                        return results;
                    }));
                }
                if (!ready.await(5, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("Profile callers did not become ready");
                }
                measuring.set(true);
                started = System.nanoTime();
                start.countDown();
                long deadline = started + TimeUnit.SECONDS.toNanos(60);
                for (Future<List<Sample>> call : calls) {
                    long remaining = deadline - System.nanoTime();
                    if (remaining <= 0) {
                        throw new IllegalStateException("Profile row exceeded 60 seconds");
                    }
                    samples.addAll(call.get(remaining, TimeUnit.NANOSECONDS));
                }
                elapsed = System.nanoTime() - started;
            } finally {
                start.countDown();
                measuring.set(false);
                workers.shutdownNow();
                if (!workers.awaitTermination(5, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("Profile callers did not stop");
                }
            }
            if (samples.size() != requests) {
                throw new IllegalStateException("Capacity profile did not complete every requested validation");
            }
            int queries = dns.names().size() - beforeQueries;

            // Timed-out callers can leave slots occupied. Restore healthy replies
            // and measure recovery rather than assuming caller completion freed TCP.
            long recoveryStarted = System.nanoTime();
            long recoveryDeadline = recoveryStarted + TimeUnit.SECONDS.toNanos(5);
            boolean recovered;
            do {
                recovered = validator.validate(request("recovery")).outcome() == CAADecision.Outcome.ALLOW;
                if (recovered || System.nanoTime() >= recoveryDeadline) {
                    break;
                }
                Thread.sleep(10);
            } while (true);
            double recoveryMillis = (System.nanoTime() - recoveryStarted) / 1_000_000.0;
            long afterDescriptors = descriptors();
            long descriptorDelta = descriptors < 0 || afterDescriptors < 0 ? -1 : afterDescriptors - descriptors;
            return summarize(capacity, validations, callers, workload, gapMillis, samples, queries, elapsed,
                    recoveryMillis, recovered, descriptorDelta, Thread.getAllStackTraces().size() - threads,
                    (heapUsed() - heap) / 1024);
        }
    }

    private static Message response(Message query, boolean measuring, String workload,
            int delayMillis, int queryMillis, int largeRrset) {
        int delay = 0;
        int records = 1;
        if (measuring) {
            int id = Integer.parseInt(query.getQuestion().getName().getLabelString(0).substring(1));
            if (workload.equals("silent") || (workload.equals("mixed") && id % 8 == 0)) {
                return null;
            }
            if (workload.equals("delayed")) {
                delay = delayMillis;
            } else if (workload.equals("mixed")) {
                delay = id % 8 == 1 ? 2 * queryMillis : 0;
                records = id % 8 == 2 ? largeRrset : 1;
            }
        }
        try {
            Thread.sleep(delay);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
        Message response = new Message(query.getHeader().getID());
        response.getHeader().setFlag(Flags.QR);
        response.getHeader().setFlag(Flags.RA);
        response.addRecord(query.getQuestion(), Section.QUESTION);
        response.addRecord(new CAARecord(query.getQuestion().getName(), DClass.IN,
                60, 0, "issue", "issuer.test"), Section.ANSWER);
        for (int i = 1; i < records; i++) {
            response.addRecord(new CAARecord(query.getQuestion().getName(), DClass.IN,
                    60, 0, "iodef", "mailto:contact" + i + "@example.test"), Section.ANSWER);
        }
        return response;
    }

    private static String summarize(int capacity, int validations, int callers, String workload, int gapMillis,
            List<Sample> samples, int queries, long elapsed, double recoveryMillis, boolean recovered,
            long descriptors, int threads, long heapKiB) {
        List<Long> allowed = new ArrayList<>();
        List<Long> errors = new ArrayList<>();
        int denied = 0;
        int limits = 0;
        int timeouts = 0;
        int cancelled = 0;
        int other = 0;
        for (Sample sample : samples) {
            if (sample.outcome == CAADecision.Outcome.ALLOW) {
                allowed.add(sample.nanos);
            } else {
                errors.add(sample.nanos);
                if (sample.outcome == CAADecision.Outcome.DENY) {
                    denied++;
                } else if (sample.reason == DNSLookupException.Reason.LIMIT_EXCEEDED) {
                    limits++;
                } else if (sample.reason == DNSLookupException.Reason.TIMEOUT) {
                    timeouts++;
                } else if (sample.reason == DNSLookupException.Reason.CANCELLED) {
                    cancelled++;
                } else {
                    other++;
                }
            }
        }
        allowed.sort(Long::compareTo);
        errors.sort(Long::compareTo);
        return String.format(Locale.ROOT,
                "%d,%d,%d,%s,%s,%d,%d,%d,%d,%d,%d,%d,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%s,%d,%d,%d",
                capacity, validations, callers, workload, gapMillis == 0 ? "burst" : "paced", samples.size(),
                allowed.size(), denied, limits, timeouts, cancelled, other, queries,
                percentile(allowed, 0.50), percentile(allowed, 0.95), percentile(allowed, 0.99),
                percentile(errors, 0.95), allowed.size() * 1_000_000_000.0 / elapsed,
                recoveryMillis, recovered, descriptors, threads, heapKiB);
    }

    private static double percentile(List<Long> sorted, double fraction) {
        if (sorted.isEmpty()) {
            return Double.NaN;
        }
        return sorted.get((int) Math.ceil(fraction * sorted.size()) - 1) / 1_000_000.0;
    }

    private static CAADNSClient open(DNSJavaCAAProviderTestFixture dns, int capacity) throws DNSLookupException {
        Map<String, String> settings = new HashMap<>(dns.config().settings());
        settings.put("maxPendingQueries", Integer.toString(capacity));
        return new DNSJavaCAAProvider().open(new CAADNSClientProvider.Config(settings));
    }

    private static CAARequest request(String label) {
        return new CAARequest(List.of(new CAARequest.CertificateName(
                new DNSDomainName(label + ".profile.test."), false)), Map.of());
    }

    private static long heapUsed() {
        return Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
    }

    private static long descriptors() throws Exception {
        Path directory = Path.of("/proc/self/fd");
        if (!Files.isDirectory(directory)) {
            return -1;
        }
        try (Stream<Path> files = Files.list(directory)) {
            return files.count();
        }
    }

    private static int number(String name, int fallback, int maximum) {
        return checkedNumber(name, System.getProperty(PREFIX + name, Integer.toString(fallback)), maximum);
    }

    private static int checkedNumber(String name, String value, int maximum) {
        int result = Integer.parseInt(value);
        if (result < 1 || result > maximum) {
            throw new IllegalArgumentException(PREFIX + name + " must be between 1 and " + maximum);
        }
        return result;
    }

    private static final class Sample {
        private final long nanos;
        private final CAADecision.Outcome outcome;
        private final DNSLookupException.Reason reason;

        private Sample(long nanos, CAADecision.Outcome outcome, DNSLookupException.Reason reason) {
            this.nanos = nanos;
            this.outcome = outcome;
            this.reason = reason;
        }
    }
}
