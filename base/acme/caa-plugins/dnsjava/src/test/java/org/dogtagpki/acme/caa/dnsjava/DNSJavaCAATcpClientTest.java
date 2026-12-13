// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa.dnsjava;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.channels.UnresolvedAddressException;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.xbill.DNS.CAARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

/** Tests raw TCP framing and resource ownership; provider tests cover DNS message semantics. */
@Timeout(20)
public class DNSJavaCAATcpClientTest {
    /** The old reply is attempted while the new reply is held, with identical IDs and questions. */
    @Test
    void lateReplyCannotReachTheNextQueryWithTheSameIdAndQuestion() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        CountDownLatch firstEntered = new CountDownLatch(1);
        CountDownLatch secondEntered = new CountDownLatch(1);
        CountDownLatch releaseFirst = new CountDownLatch(1);
        CountDownLatch releaseSecond = new CountDownLatch(1);
        try (DNSJavaCAAProviderTestFixture dns = DNSJavaCAAProviderTestFixture.concurrentReplies(query -> {
            int index = requests.incrementAndGet();
            assertEquals(1234, query.getHeader().getID());
            if (index == 1) {
                firstEntered.countDown();
                await(releaseFirst);
                return reply(query, "old.example");
            }
            assertEquals(2, index);
            secondEntered.countDown();
            await(releaseSecond);
            return reply(query, "new.example");
        }); DNSJavaCAATcpClient tcp = new DNSJavaCAATcpClient(1)) {
            try {
                Message query = query("same.example.");
                CompletableFuture<byte[]> first = tcp.send(null, endpoint(dns), query.toWire(),
                        System.nanoTime() + TimeUnit.SECONDS.toNanos(2));
                assertTrue(firstEntered.await(3, TimeUnit.SECONDS));
                ExecutionException error = assertThrows(ExecutionException.class,
                        () -> first.get(3, TimeUnit.SECONDS));
                assertTrue(error.getCause() instanceof SocketTimeoutException);

                CompletableFuture<byte[]> second = tcp.send(null, endpoint(dns), query.toWire(),
                        System.nanoTime() + TimeUnit.SECONDS.toNanos(10));
                assertTrue(secondEntered.await(3, TimeUnit.SECONDS));
                assertEquals(2, dns.acceptedConnections());
                releaseFirst.countDown();
                dns.awaitReplyWriteAttempted();
                assertFalse(second.isDone(),
                        "The old connection's late reply must leave the new query pending");

                releaseSecond.countDown();
                Message answer = new Message(second.get(3, TimeUnit.SECONDS));
                CAARecord caa = (CAARecord) answer.getSection(Section.ANSWER).get(0);
                assertEquals("new.example", caa.getValue());
            } finally {
                releaseFirst.countDown();
                releaseSecond.countDown();
            }
        }
    }

    /** Partial framing must not publish a reply; lengths above 32767 remain unsigned. */
    @Test
    void fragmentedFramePreservesAnUnsignedLengthAndClosesTheSocket() throws Exception {
        byte[] expected = new byte[32769];
        for (int i = 0; i < expected.length; i++) {
            expected[i] = (byte) i;
        }
        byte[] query = query("fragmented.example.").toWire();
        CountDownLatch prefixStarted = new CountDownLatch(1);
        CountDownLatch releasePrefix = new CountDownLatch(1);
        CountDownLatch payloadStarted = new CountDownLatch(1);
        CountDownLatch releasePayload = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
                DNSJavaCAATcpClient tcp = new DNSJavaCAATcpClient(1)) {
            Thread responder = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    socket.setSoTimeout(15000);
                    assertEquals(server.getInetAddress(), socket.getInetAddress());
                    DataInputStream input = new DataInputStream(socket.getInputStream());
                    assertArrayEquals(query, input.readNBytes(input.readUnsignedShort()));
                    DataOutputStream output = new DataOutputStream(socket.getOutputStream());
                    output.write(expected.length >>> 8);
                    output.flush();
                    prefixStarted.countDown();
                    await(releasePrefix);
                    output.write(expected.length & 0xff);
                    output.write(expected, 0, 7);
                    output.flush();
                    payloadStarted.countDown();
                    await(releasePayload);
                    output.write(expected, 7, expected.length - 7);
                    output.flush();
                    assertEquals(-1, input.read(), "Completion must close the exchange's connection");
                } catch (Throwable e) {
                    failure.set(e);
                }
            });
            responder.setDaemon(true);
            responder.start();
            try {
                InetSocketAddress local = new InetSocketAddress(server.getInetAddress(), 0);
                InetSocketAddress remote = new InetSocketAddress(server.getInetAddress(), server.getLocalPort());
                CompletableFuture<byte[]> result = tcp.send(local, remote, query,
                        System.nanoTime() + TimeUnit.SECONDS.toNanos(10));
                assertTrue(prefixStarted.await(3, TimeUnit.SECONDS));
                assertFalse(result.isDone(), "One length byte must not complete a frame");
                releasePrefix.countDown();
                assertTrue(payloadStarted.await(3, TimeUnit.SECONDS));
                assertFalse(result.isDone(), "A partial payload must not complete a frame");
                releasePayload.countDown();
                assertArrayEquals(expected, result.get(3, TimeUnit.SECONDS));
                responder.join(3000);
                assertFalse(responder.isAlive());
                assertNull(failure.get());
            } finally {
                releasePrefix.countDown();
                releasePayload.countDown();
                server.close();
                responder.join(3000);
            }
        }
    }

    /** A worker-side setup failure must complete its future and leave the worker usable. */
    @Test
    void bindFailureCompletesTheFutureAndWorkerRecovers() throws Exception {
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query ->
                reply(query, "issuer.example")); DNSJavaCAATcpClient tcp = new DNSJavaCAATcpClient(1)) {
            InetSocketAddress invalidLocal = InetSocketAddress.createUnresolved("unresolved.invalid", 0);
            CompletableFuture<byte[]> failed = tcp.send(invalidLocal, endpoint(dns),
                    query("refused.example.").toWire(), System.nanoTime() + TimeUnit.SECONDS.toNanos(5));
            ExecutionException error = assertThrows(ExecutionException.class,
                    () -> failed.get(3, TimeUnit.SECONDS));
            assertTrue(error.getCause() instanceof UnresolvedAddressException);
            assertTrue(dns.names().isEmpty(), "A bind failure must precede DNS dispatch");

            CompletableFuture<byte[]> healthy = tcp.send(null, endpoint(dns),
                    query("healthy.example.").toWire(), System.nanoTime() + TimeUnit.SECONDS.toNanos(5));
            assertEquals(Rcode.NOERROR, new Message(healthy.get(3, TimeUnit.SECONDS)).getRcode());
            assertEquals(List.of("healthy.example."), dns.names());
        }
    }

    @Test
    void expiredQueuedExchangeDoesNotOpenAConnection() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
            entered.countDown();
            await(release);
            return reply(query, "issuer.example");
        }); DNSJavaCAATcpClient tcp = new DNSJavaCAATcpClient(1)) {
            try {
                CompletableFuture<byte[]> first = tcp.send(null, endpoint(dns), query("first.example.").toWire(),
                        System.nanoTime() + TimeUnit.SECONDS.toNanos(10));
                assertTrue(entered.await(3, TimeUnit.SECONDS));
                long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(50);
                CompletableFuture<byte[]> queued = tcp.send(null, endpoint(dns),
                        query("expired.example.").toWire(), deadline);
                while (System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                release.countDown();
                assertEquals(Rcode.NOERROR, new Message(first.get(3, TimeUnit.SECONDS)).getRcode());
                ExecutionException error = assertThrows(ExecutionException.class,
                        () -> queued.get(3, TimeUnit.SECONDS));
                assertTrue(error.getCause() instanceof SocketTimeoutException);
                assertEquals(List.of("first.example."), dns.names());
                assertEquals(1, dns.acceptedConnections());
            } finally {
                release.countDown();
            }
        }
    }

    /** Full queues and shutdown reject new work without dropping admitted exchanges. */
    @Test
    void rejectionPreservesActiveAndQueuedExchanges() throws Exception {
        for (boolean closeExecutor : List.of(false, true)) {
            CountDownLatch entered = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            try (DNSJavaCAAProviderTestFixture dns = new DNSJavaCAAProviderTestFixture(query -> {
                entered.countDown();
                await(release);
                return reply(query, "issuer.example");
            }); DNSJavaCAATcpClient tcp = new DNSJavaCAATcpClient(1)) {
                try {
                    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                    CompletableFuture<byte[]> active = tcp.send(null, endpoint(dns),
                            query("active.example.").toWire(), deadline);
                    assertTrue(entered.await(3, TimeUnit.SECONDS));
                    CompletableFuture<byte[]> queued = tcp.send(null, endpoint(dns),
                            query("queued.example.").toWire(), deadline);

                    if (closeExecutor) {
                        tcp.close();
                    }
                    CompletableFuture<byte[]> rejected = tcp.send(null, endpoint(dns),
                            query("rejected.example.").toWire(), deadline);
                    ExecutionException error = assertThrows(ExecutionException.class,
                            () -> rejected.get(3, TimeUnit.SECONDS));
                    assertTrue(error.getCause() instanceof RejectedExecutionException);
                    assertFalse(active.isDone());
                    assertFalse(queued.isDone());
                    assertEquals(List.of("active.example."), dns.names());

                    release.countDown();
                    assertEquals(Rcode.NOERROR, new Message(active.get(3, TimeUnit.SECONDS)).getRcode());
                    assertEquals(Rcode.NOERROR, new Message(queued.get(3, TimeUnit.SECONDS)).getRcode());
                    assertEquals(List.of("active.example.", "queued.example."), dns.names());
                    assertEquals(2, dns.acceptedConnections());

                    // Check again with an empty queue: shutdown must still reject,
                    // while saturation alone must recover after admitted work drains.
                    CompletableFuture<byte[]> afterDrain = tcp.send(null, endpoint(dns),
                            query("after-drain.example.").toWire(),
                            System.nanoTime() + TimeUnit.SECONDS.toNanos(5));
                    if (closeExecutor) {
                        ExecutionException closed = assertThrows(ExecutionException.class,
                                () -> afterDrain.get(3, TimeUnit.SECONDS));
                        assertTrue(closed.getCause() instanceof RejectedExecutionException);
                        assertEquals(List.of("active.example.", "queued.example."), dns.names());
                        assertEquals(2, dns.acceptedConnections());
                    } else {
                        assertEquals(Rcode.NOERROR, new Message(afterDrain.get(3, TimeUnit.SECONDS)).getRcode());
                        assertEquals(List.of("active.example.", "queued.example.", "after-drain.example."),
                                dns.names());
                        assertEquals(3, dns.acceptedConnections());
                    }
                } finally {
                    release.countDown();
                }
            }
        }
    }

    /** A truncated length prefix or payload must fail instead of returning partial bytes. */
    @Test
    void eofInsideTheFrameFailsTheExchange() throws Exception {
        for (boolean partialPayload : List.of(false, true)) {
            AtomicReference<Throwable> failure = new AtomicReference<>();
            try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
                    DNSJavaCAATcpClient tcp = new DNSJavaCAATcpClient(1)) {
                Thread responder = new Thread(() -> {
                    try (Socket socket = server.accept()) {
                        socket.setSoTimeout(10000);
                        DataInputStream input = new DataInputStream(socket.getInputStream());
                        input.readNBytes(input.readUnsignedShort());
                        DataOutputStream output = new DataOutputStream(socket.getOutputStream());
                        if (partialPayload) {
                            output.writeShort(20);
                            output.write(new byte[5]);
                        } else {
                            output.write(0);
                        }
                        output.flush();
                    } catch (Throwable e) {
                        failure.set(e);
                    }
                });
                responder.setDaemon(true);
                responder.start();
                try {
                    CompletableFuture<byte[]> result = tcp.send(null,
                            new InetSocketAddress(server.getInetAddress(), server.getLocalPort()),
                            query("short.example.").toWire(), System.nanoTime() + TimeUnit.SECONDS.toNanos(5));
                    ExecutionException error = assertThrows(ExecutionException.class,
                            () -> result.get(3, TimeUnit.SECONDS));
                    assertTrue(error.getCause() instanceof EOFException);
                    responder.join(3000);
                    assertFalse(responder.isAlive());
                    assertNull(failure.get());
                } finally {
                    server.close();
                    responder.join(3000);
                }
            }
        }
    }

    /** Waiting for the rest of either framing stage must expire and close the socket. */
    @Test
    void timeoutInsideTheFrameClosesTheConnection() throws Exception {
        for (boolean partialPayload : List.of(false, true)) {
            AtomicReference<Throwable> failure = new AtomicReference<>();
            try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
                    DNSJavaCAATcpClient tcp = new DNSJavaCAATcpClient(1)) {
                Thread responder = new Thread(() -> {
                    try (Socket socket = server.accept()) {
                        socket.setSoTimeout(10000);
                        DataInputStream input = new DataInputStream(socket.getInputStream());
                        input.readNBytes(input.readUnsignedShort());
                        DataOutputStream output = new DataOutputStream(socket.getOutputStream());
                        if (partialPayload) {
                            output.writeShort(20);
                            output.write(new byte[5]);
                        } else {
                            output.write(0);
                        }
                        output.flush();
                        assertEquals(-1, input.read(), "Timeout must close the incomplete exchange's connection");
                    } catch (Throwable e) {
                        failure.set(e);
                    }
                });
                responder.setDaemon(true);
                responder.start();
                try {
                    CompletableFuture<byte[]> result = tcp.send(null,
                            new InetSocketAddress(server.getInetAddress(), server.getLocalPort()),
                            query("partial.example.").toWire(), System.nanoTime() + TimeUnit.SECONDS.toNanos(2));
                    ExecutionException error = assertThrows(ExecutionException.class,
                            () -> result.get(4, TimeUnit.SECONDS));
                    assertTrue(error.getCause() instanceof SocketTimeoutException);
                    responder.join(3000);
                    assertFalse(responder.isAlive());
                    assertNull(failure.get());
                } finally {
                    server.close();
                    responder.join(3000);
                }
            }
        }
    }

    private static Message query(String owner) throws Exception {
        Message query = Message.newQuery(Record.newRecord(Name.fromString(owner), Type.CAA, DClass.IN));
        query.getHeader().setID(1234);
        return query;
    }

    private static Message reply(Message query, String issuer) {
        Message reply = new Message(query.getHeader().getID());
        reply.getHeader().setFlag(Flags.QR);
        reply.getHeader().setFlag(Flags.RA);
        reply.addRecord(query.getQuestion(), Section.QUESTION);
        reply.addRecord(new CAARecord(query.getQuestion().getName(), DClass.IN, 60, 0, "issue", issuer),
                Section.ANSWER);
        return reply;
    }

    private static InetSocketAddress endpoint(DNSJavaCAAProviderTestFixture dns) {
        return new InetSocketAddress(dns.config().settings().get("server"),
                Integer.parseInt(dns.config().settings().get("port")));
    }

    private static void await(CountDownLatch latch) {
        try {
            assertTrue(latch.await(10, TimeUnit.SECONDS));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }
}
