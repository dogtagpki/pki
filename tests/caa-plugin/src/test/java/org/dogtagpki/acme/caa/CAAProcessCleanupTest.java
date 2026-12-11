// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** Exercise forced cleanup with real subprocesses that ignore normal termination. */
@Timeout(15)
public class CAAProcessCleanupTest {
    @Test
    void stopsDescendantsThatIgnoreTermination() throws Exception {
        Process process = new ProcessBuilder("sh", "-c",
                "trap '' TERM; (trap '' TERM; sleep 30) & echo $!; wait")
                .redirectErrorStream(true)
                .start();

        long childPid;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            String line = reader.readLine();
            assertTrue(line != null && line.matches("[0-9]+"), "No child PID");
            childPid = Long.parseLong(line);
        }

        ProcessHandle child = ProcessHandle.of(childPid).orElseThrow();
        try {
            assertEquals(process.pid(), child.parent().orElseThrow().pid());
            ProcessTree.stop(process);
            assertFalse(process.isAlive());
            awaitProcessGone(process.pid());
            awaitProcessGone(childPid);
        } finally {
            child.destroyForcibly();
            process.destroyForcibly();
        }
    }

    /** A failed resolver stop must not leave the authority running. */
    @Test
    void cleanupContinuesAndRetainsFailures() throws Exception {
        Process authority = new ProcessBuilder("sleep", "30").start();
        try {
            AssertionError error = assertThrows(AssertionError.class, () -> ProcessTree.stopAll(
                    List.of(authority, new FailingProcess(false), new FailingProcess(false))));
            assertEquals("Fixture stop failed", error.getMessage());
            assertEquals(1, error.getSuppressed().length);
            assertFalse(authority.isAlive());
        } finally {
            authority.destroyForcibly();
            authority.waitFor(2, TimeUnit.SECONDS);
        }
    }

    /** Interrupted cleanup still reaches the other daemons and restores the interrupt flag. */
    @Test
    void interruptedCleanupStillStopsRemainingProcesses() throws Exception {
        Process authority = new ProcessBuilder("sleep", "30").start();
        try {
            assertThrows(InterruptedException.class,
                    () -> ProcessTree.stopAll(List.of(authority, new FailingProcess(true))));
            assertTrue(Thread.currentThread().isInterrupted());
            assertFalse(authority.isAlive());
        } finally {
            Thread.interrupted();
            authority.destroyForcibly();
            authority.waitFor(2, TimeUnit.SECONDS);
        }
    }

    /** Fail a bounded stop without relying on an OS process that resists SIGKILL. */
    private static final class FailingProcess extends Process {
        private final boolean interrupt;

        FailingProcess(boolean interrupt) {
            this.interrupt = interrupt;
        }

        @Override
        public Stream<ProcessHandle> descendants() {
            return Stream.empty();
        }

        @Override
        public OutputStream getOutputStream() {
            return OutputStream.nullOutputStream();
        }

        @Override
        public InputStream getInputStream() {
            return InputStream.nullInputStream();
        }

        @Override
        public InputStream getErrorStream() {
            return InputStream.nullInputStream();
        }

        @Override
        public int waitFor() throws InterruptedException {
            if (interrupt) {
                throw new InterruptedException("Fixture stop interrupted");
            }
            throw new AssertionError("Fixture stop failed");
        }

        @Override
        public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
            waitFor();
            return true;
        }

        @Override
        public int exitValue() {
            throw new IllegalThreadStateException("Fixture process is running");
        }

        @Override
        public void destroy() {
            // No real process belongs to this fault-injection fixture.
        }
    }

    /** On Linux, require the PID to disappear so an unreaped zombie cannot count as cleanup. */
    private static void awaitProcessGone(long pid) throws InterruptedException {
        if (!Files.isDirectory(Path.of("/proc"))) {
            return;
        }
        Path entry = Path.of("/proc", Long.toString(pid));
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (Files.exists(entry) && System.nanoTime() < deadline) {
            Thread.sleep(50);
        }
        assertFalse(Files.exists(entry), "Process remains unreaped: " + pid);
    }
}
