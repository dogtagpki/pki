// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa.dnsjava;

import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * One DNS-over-TCP exchange per connection. Closing the connection before
 * completing the future prevents a late reply from reaching a later query.
 * dnsjava supplies and parses the DNS message bytes. This class owns framing,
 * sockets and worker cleanup; the provider owns lookup cancellation, transport
 * permits and the pending-query limit across active and queued exchanges.
 */
final class DNSJavaCAATcpClient implements AutoCloseable {
    private final ThreadPoolExecutor workers;

    /**
     * Creates bounded daemon workers and a queue of the same positive capacity.
     * The provider's admission limit bounds their combined outstanding work.
     */
    DNSJavaCAATcpClient(int capacity) {
        // The provider admits at most capacity exchanges, including queued work.
        // A bounded queue lets a follow-up run just after its predecessor closes
        // its socket and completes the future, while that worker is still returning.
        workers = new ThreadPoolExecutor(capacity, capacity, 0, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(capacity), task -> {
                    Thread thread = new Thread(task, "caa-dns-tcp");
                    thread.setDaemon(true);
                    return thread;
                });
    }

    /**
     * Queues an exchange with an absolute System.nanoTime() deadline, including
     * time spent waiting for a worker. A non-null local address selects the bind
     * endpoint. The query and returned reply bytes exclude the TCP length prefix.
     *
     * Worker failures and executor rejection complete the future exceptionally.
     * The worker closes its socket and selector before publishing completion.
     * Callers must cancel their lookup waits rather than this byte future: its
     * completion releases transport capacity even if response parsing is queued.
     */
    CompletableFuture<byte[]> send(InetSocketAddress local, InetSocketAddress remote,
            byte[] query, long deadline) {
        CompletableFuture<byte[]> result = new CompletableFuture<>();
        try {
            workers.execute(() -> {
                try {
                    // exchange() closes its socket and selector before publication.
                    result.complete(exchange(local, remote, query, deadline));
                } catch (Exception e) {
                    result.completeExceptionally(e);
                } catch (Error e) {
                    // Release dependent capacity before the worker propagates the error.
                    result.completeExceptionally(e);
                    throw e;
                }
            });
        } catch (RuntimeException e) {
            result.completeExceptionally(e);
        }
        return result;
    }

    /**
     * Opens a fresh nonblocking connection, writes one DNS frame and reads one
     * complete reply. Both length prefixes are unsigned, two-byte values.
     * Expired queued work opens no socket. All exits close the socket and selector;
     * dnsjava validates the returned message, including its response correlation.
     */
    private static byte[] exchange(InetSocketAddress local, InetSocketAddress remote,
            byte[] query, long deadline) throws IOException {
        checkDeadline(deadline);
        try (SocketChannel channel = SocketChannel.open(); Selector selector = Selector.open()) {
            channel.configureBlocking(false);
            if (local != null) {
                channel.bind(local);
            }
            SelectionKey key = channel.register(selector, SelectionKey.OP_CONNECT);
            checkDeadline(deadline);
            if (!channel.connect(remote)) {
                while (!channel.finishConnect()) {
                    awaitReady(selector, key, SelectionKey.OP_CONNECT, deadline);
                }
            }

            ByteBuffer request = ByteBuffer.allocate(query.length + 2);
            request.putShort((short) query.length).put(query).flip();
            transfer(channel, selector, key, request, SelectionKey.OP_WRITE, deadline);

            ByteBuffer length = ByteBuffer.allocate(2);
            transfer(channel, selector, key, length, SelectionKey.OP_READ, deadline);
            length.flip();
            ByteBuffer response = ByteBuffer.allocate(Short.toUnsignedInt(length.getShort()));
            transfer(channel, selector, key, response, SelectionKey.OP_READ, deadline);
            checkDeadline(deadline);
            return response.array();
        }
    }

    /**
     * Fills a read buffer or drains a write buffer, retaining partial progress.
     * Premature EOF fails the frame. Check the same deadline during progress and
     * readiness waits so a peer cannot extend its allowance by sending slowly.
     */
    private static void transfer(SocketChannel channel, Selector selector, SelectionKey key,
            ByteBuffer buffer, int operation, long deadline) throws IOException {
        while (buffer.hasRemaining()) {
            checkDeadline(deadline);
            int count = operation == SelectionKey.OP_READ ? channel.read(buffer) : channel.write(buffer);
            if (count < 0) {
                throw new EOFException("DNS TCP response ended before its frame completed");
            }
            if (count == 0) {
                awaitReady(selector, key, operation, deadline);
            }
        }
    }

    /**
     * Waits for the requested connect, read or write readiness. Empty wakeups
     * retry with the remaining allowance; readiness does not guarantee progress,
     * so the caller retries its operation and checks the deadline again.
     */
    private static void awaitReady(Selector selector, SelectionKey key, int operation, long deadline)
            throws IOException {
        key.interestOps(operation);
        while (true) {
            long remaining = checkDeadline(deadline);
            // select(0) waits indefinitely; keep sub-millisecond waits finite.
            if (selector.select(Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining))) > 0) {
                selector.selectedKeys().clear();
                return;
            }
        }
    }

    /** Returns positive nanoseconds remaining, or fails an expired monotonic deadline. */
    private static long checkDeadline(long deadline) throws SocketTimeoutException {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) {
            throw new SocketTimeoutException("DNS TCP exchange deadline exceeded");
        }
        return remaining;
    }

    /**
     * Rejects new exchanges without waiting for admitted work to finish.
     * Active and queued exchanges keep their deadlines and close their own
     * resources. Repeated calls are harmless; this does not cancel lookup waits.
     */
    @Override
    public void close() {
        workers.shutdown();
    }
}
