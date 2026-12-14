// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa.dnsjava;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.UnaryOperator;

import org.dogtagpki.acme.caa.CAADNSClientProvider;
import org.xbill.DNS.Message;
import org.xbill.DNS.Type;

/**
 * Controlled loopback TCP replies for adapter tests. A null handler result
 * leaves the query unanswered; wire transforms inject malformed serialized data.
 * Worker failures are reported by close(), rather than lost on background threads.
 */
final class DNSJavaCAAProviderTestFixture implements AutoCloseable {
    private final ServerSocket listener;
    private final Future<?> acceptor;
    private final ExecutorService workers = Executors.newCachedThreadPool(response -> {
        Thread thread = new Thread(response, "caa-dnsjava-fixture");
        thread.setDaemon(true);
        return thread;
    });
    private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();
    private final AtomicReference<Throwable> failure = new AtomicReference<>();
    private final CountDownLatch responseWritten = new CountDownLatch(1);
    private final CountDownLatch replyWriteAttempted = new CountDownLatch(1);
    private final List<String> queries = new CopyOnWriteArrayList<>();
    private final boolean concurrentReplies;
    private final Runnable beforeReplySubmission;
    private final AtomicInteger acceptedConnections = new AtomicInteger();

    DNSJavaCAAProviderTestFixture(Function<Message, Message> handler) throws IOException {
        this(handler, UnaryOperator.identity());
    }

    DNSJavaCAAProviderTestFixture(Function<Message, Message> handler, UnaryOperator<byte[]> wireTransform)
            throws IOException {
        this(handler, wireTransform, false);
    }

    /** Capacity profiles must keep reading TCP queries while earlier replies are delayed. */
    static DNSJavaCAAProviderTestFixture concurrentReplies(Function<Message, Message> handler) throws IOException {
        return concurrentReplies(handler, () -> { });
    }

    static DNSJavaCAAProviderTestFixture concurrentReplies(Function<Message, Message> handler,
            Runnable beforeReplySubmission) throws IOException {
        return new DNSJavaCAAProviderTestFixture(handler, UnaryOperator.identity(), true, beforeReplySubmission);
    }

    private DNSJavaCAAProviderTestFixture(Function<Message, Message> handler, UnaryOperator<byte[]> wireTransform,
            boolean concurrentReplies) throws IOException {
        this(handler, wireTransform, concurrentReplies, () -> { });
    }

    private DNSJavaCAAProviderTestFixture(Function<Message, Message> handler, UnaryOperator<byte[]> wireTransform,
            boolean concurrentReplies, Runnable beforeReplySubmission) throws IOException {
        this.concurrentReplies = concurrentReplies;
        this.beforeReplySubmission = beforeReplySubmission;
        listener = new ServerSocket(0, 16, InetAddress.getLoopbackAddress());
        acceptor = workers.submit(() -> {
            while (!listener.isClosed()) {
                try {
                    Socket socket = listener.accept();
                    sockets.add(socket);
                    acceptedConnections.incrementAndGet();
                    try {
                        workers.submit(() -> serve(socket, handler, wireTransform));
                    } catch (RejectedExecutionException e) {
                        sockets.remove(socket);
                        socket.close();
                        if (!workers.isShutdown()) {
                            throw e;
                        }
                    }
                } catch (SocketException e) {
                    if (!listener.isClosed()) {
                        failure.compareAndSet(null, e);
                    }
                } catch (IOException e) {
                    failure.compareAndSet(null, e);
                }
            }
        });
    }

    /** Keep connections open for the multiple framed queries dnsjava can send over one socket. */
    private void serve(Socket socket, Function<Message, Message> handler, UnaryOperator<byte[]> wireTransform) {
        try (socket) {
            DataInputStream input = new DataInputStream(socket.getInputStream());
            DataOutputStream output = new DataOutputStream(socket.getOutputStream());
            while (!listener.isClosed()) {
                int length = input.readUnsignedShort();
                byte[] bytes = input.readNBytes(length);
                Message query = new Message(bytes);
                queries.add(query.getQuestion().getName().toString());
                assertEquals(Type.CAA, query.getQuestion().getType());
                if (concurrentReplies) {
                    beforeReplySubmission.run();
                    try {
                        workers.submit(() -> respond(query, output, handler, wireTransform));
                    } catch (RejectedExecutionException e) {
                        if (!workers.isShutdown()) {
                            throw e;
                        }
                    }
                } else {
                    respond(query, output, handler, wireTransform);
                }
            }
        } catch (EOFException | SocketException e) {
            // Closing the client or fixture terminates the connection.
        } catch (Throwable e) {
            failure.compareAndSet(null, e);
        } finally {
            sockets.remove(socket);
        }
    }

    private void respond(Message query, DataOutputStream output, Function<Message, Message> handler,
            UnaryOperator<byte[]> wireTransform) {
        byte[] wire;
        try {
            Message response = handler.apply(query);
            if (response == null) {
                return;
            }
            wire = wireTransform.apply(response.toWire());
        } catch (Throwable e) {
            // Handler assertions must also be reported if close() has started.
            failure.compareAndSet(null, e);
            return;
        }

        try {
            // Reply workers can share one socket. Keep each frame together.
            synchronized (output) {
                output.writeShort(wire.length);
                output.write(wire);
                output.flush();
                responseWritten.countDown();
            }
        } catch (SocketException e) {
            // The client can close before a delayed response is ready.
        } catch (Throwable e) {
            failure.compareAndSet(null, e);
        } finally {
            replyWriteAttempted.countDown();
        }
    }

    int acceptedConnections() {
        return acceptedConnections.get();
    }

    List<String> names() {
        return List.copyOf(queries);
    }

    void awaitResponseWritten() throws InterruptedException {
        assertTrue(responseWritten.await(3, TimeUnit.SECONDS), "Fixture did not write a DNS response");
    }

    /** Late-reply tests observe the attempt even when the write is rejected. */
    void awaitReplyWriteAttempted() throws InterruptedException {
        assertTrue(replyWriteAttempted.await(3, TimeUnit.SECONDS), "Fixture did not attempt a DNS reply write");
    }

    CAADNSClientProvider.Config config() {
        return new CAADNSClientProvider.Config(Map.of(
                "server", listener.getInetAddress().getHostAddress(),
                "port", Integer.toString(listener.getLocalPort())));
    }

    @Override
    public void close() throws Exception {
        listener.close();
        try {
            acceptor.get(2, TimeUnit.SECONDS);
        } finally {
            // Interrupting workers alone cannot unblock their socket reads.
            for (Socket socket : sockets) {
                socket.close();
            }
            workers.shutdownNow();
            assertTrue(workers.awaitTermination(2, TimeUnit.SECONDS));
        }
        if (failure.get() != null) {
            throw new AssertionError("DNS fixture failed", failure.get());
        }
    }
}
