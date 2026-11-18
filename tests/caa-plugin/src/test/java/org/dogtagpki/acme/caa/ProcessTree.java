// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Bounded fixture cleanup that lets a generator reap its signing subprocesses. */
final class ProcessTree {
    private ProcessTree() {
    }

    /** Stop every process in reverse startup order, retaining all cleanup failures. */
    static void stopAll(List<Process> processes) throws InterruptedException {
        Throwable failure = null;
        boolean interrupted = false;
        for (int i = processes.size() - 1; i >= 0; i--) {
            try {
                stop(processes.get(i));
            } catch (InterruptedException | RuntimeException | AssertionError e) {
                if (failure == null) {
                    failure = e;
                } else {
                    failure.addSuppressed(e);
                }
                if (e instanceof InterruptedException) {
                    interrupted = true;
                    // Remaining processes still need their bounded cleanup waits.
                    Thread.interrupted();
                }
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
        if (failure instanceof InterruptedException) {
            throw (InterruptedException) failure;
        }
        if (failure instanceof RuntimeException) {
            throw (RuntimeException) failure;
        }
        if (failure instanceof AssertionError) {
            throw (AssertionError) failure;
        }
    }

    /** Stop descendants before their parent, including when forced termination is needed. */
    static void stop(Process process) throws InterruptedException {
        List<ProcessHandle> descendants = process.descendants().toList();
        try {
            descendants.forEach(ProcessHandle::destroy);
            if (!waitForAll(descendants, 2, TimeUnit.SECONDS)) {
                descendants.forEach(ProcessHandle::destroyForcibly);
                assertTrue(waitForAll(descendants, 2, TimeUnit.SECONDS),
                        "Cannot stop fixture descendants for process " + process.pid());
            }

            process.destroy();
            if (!process.waitFor(2, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                assertTrue(process.waitFor(2, TimeUnit.SECONDS),
                        "Cannot stop fixture process " + process.pid());
            }
        } catch (InterruptedException e) {
            descendants.forEach(ProcessHandle::destroyForcibly);
            // Allow bounded cleanup waits to run, then restore the caller's
            // interruption state before propagating the interruption.
            Thread.interrupted();
            try {
                waitForAll(descendants, 2, TimeUnit.SECONDS);
                process.destroyForcibly();
                process.waitFor(2, TimeUnit.SECONDS);
            } finally {
                Thread.currentThread().interrupt();
            }
            throw e;
        }
    }

    /** Share one deadline so cleanup does not spend a full timeout on every descendant. */
    private static boolean waitForAll(List<ProcessHandle> processes, long timeout, TimeUnit unit)
            throws InterruptedException {
        long deadline = System.nanoTime() + unit.toNanos(timeout);
        for (ProcessHandle process : processes) {
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) {
                return false;
            }
            try {
                process.onExit().get(remaining, TimeUnit.NANOSECONDS);
            } catch (TimeoutException e) {
                return false;
            } catch (ExecutionException e) {
                // The process is already gone or cannot be observed.
            }
        }
        return true;
    }
}
