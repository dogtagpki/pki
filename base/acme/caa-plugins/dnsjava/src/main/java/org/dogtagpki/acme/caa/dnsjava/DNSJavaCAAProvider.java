// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa.dnsjava;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.dogtagpki.acme.caa.CAADNSClient;
import org.dogtagpki.acme.caa.CAADNSClientProvider;
import org.dogtagpki.acme.caa.DNSDomainName;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xbill.DNS.Address;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.DNAMERecord;
import org.xbill.DNS.EDNSOption;
import org.xbill.DNS.ExtendedErrorCodeOption;
import org.xbill.DNS.ExtendedFlags;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.NameTooLongException;
import org.xbill.DNS.Opcode;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.RRSIGRecord;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;
import org.xbill.DNS.WireParseException;
import org.xbill.DNS.io.IoClientFactory;
import org.xbill.DNS.io.TcpIoClient;
import org.xbill.DNS.io.UdpIoClient;
import org.xbill.DNS.lookup.InvalidZoneDataException;
import org.xbill.DNS.lookup.LookupFailedException;
import org.xbill.DNS.lookup.LookupSession;
import org.xbill.DNS.lookup.NoSuchDomainException;
import org.xbill.DNS.lookup.NoSuchRRSetException;
import org.xbill.DNS.lookup.RedirectLoopException;
import org.xbill.DNS.lookup.RedirectOverflowException;
import org.xbill.DNS.lookup.ServerFailedException;

/**
 * Provides DNS resolution for the shared CAA validator using dnsjava and a
 * trusted DNSSEC-validating resolver. This optional adapter keeps dnsjava types
 * and transport details out of the CAA policy engine and its public interfaces.
 *
 * Responsibilities:
 * - Resolve one CAA candidate through dnsjava's LookupSession, which follows
 *   CNAME and DNAME aliases and bounds redirect chains.
 * - Reject incomplete, nonrecursive, truncated or malformed responses instead
 *   of treating them as absence.
 * - Preserve response observations for audit, diagnostics and the engine's
 *   trust check.
 * - Leave parent discovery, issuer matching, wildcard rules and account/method
 *   binding to DefaultCAAValidator. This adapter does not authorize issuance.
 *
 * Resolver configuration:
 * - server is required and must be a numeric loopback address. Numeric addresses
 *   avoid a bootstrap lookup through the host's system DNS configuration.
 * - port is optional and defaults to 53. maxPendingQueries is optional and
 *   defaults to 8. All queries use TCP to avoid UDP truncation and fallback
 *   handling in this adapter.
 * - Settings are fixed for each returned client. The operator supplies and
 *   configures the resolver separately; opening a client validates endpoint
 *   settings but does not prove that the resolver is enforcing DNSSEC correctly.
 *
 * Resolver trust contract:
 * - CAADNSClient defines the shared trust requirement. This adapter implements
 *   it by requiring a numeric loopback endpoint and relying on the configured
 *   resolver for validation. AD-set replies are SECURE; AD-clear success is
 *   UNCLASSIFIED and does not prove that the domain is unsigned.
 * - Resolver errors remain failures. Extended DNS Error information refines a
 *   failure but does not establish assurance. Loopback TCP does not authenticate
 *   the listening process; the host and resolver configuration remain part of
 *   the trust boundary.
 *
 * Resource ownership and lifecycle:
 * - Each client supports concurrent lookups with separate per-query resolver
 *   settings. All queries consume the caller's shared lookup budget; following
 *   an alias does not reset its allowance or deadline.
 * - dnsjava bounds message size and redirect chains. The adapter caps parsed
 *   records and rejects excess resource use rather than queuing it.
 * - Each client caps outstanding TCP queries at maxPendingQueries and rejects
 *   excess queries before sending them. A caller timeout or client shutdown
 *   ends the wait. Outstanding queries keep their slots until their sockets close.
 *
 * Logging:
 * - INFO summaries remain owned by DefaultCAAValidator. This adapter logs
 *   lookup flow, failure detail, response metadata and numeric limits at DEBUG.
 * - DEBUG output includes certificate candidate names and alias targets. Treat
 *   DEBUG logs as potentially sensitive; raw CAA values and EDE text are omitted.
 */
public final class DNSJavaCAAProvider implements CAADNSClientProvider {
    private static final Logger logger = LoggerFactory.getLogger(DNSJavaCAAProvider.class);
    private static final Set<String> CONFIGURATION_KEYS = Set.of("server", "port", "maxPendingQueries");
    // Local processing ceiling after dnsjava parses the response, not a DNS wire limit.
    private static final int MAX_RESPONSE_RECORDS = 1024;
    // Follow dnsjava's initial redirect allowance; count normalized aliases below.
    private static final int MAX_REDIRECTS = LookupSession.DEFAULT_MAX_ITERATIONS;
    // Bound retained EDE text independently of its numeric failure classification.
    private static final int MAX_DIAGNOSTIC_LENGTH = 1024;
    // Match the validator's initial concurrency. Deployment load tuning remains provisional.
    private static final int DEFAULT_MAX_PENDING_QUERIES = 8;
    // Configuration ceiling, not a qualified operating capacity.
    private static final int MAX_MAX_PENDING_QUERIES = 1024;

    /**
     * Creates a concurrently usable client for one trusted resolver endpoint.
     *
     * - Requires server as a numeric loopback address; port defaults to 53 and
     *   maxPendingQueries defaults to 8. Unknown settings, invalid addresses and
     *   invalid numeric settings fail with CONFIGURATION.
     * - Fixes the settings for the returned client's lifetime. The consuming
     *   subsystem owns that client and closes it during shutdown or replacement.
     * - Sends no DNS queries during initialization. A successful open confirms
     *   valid endpoint settings, not resolver availability or correct DNSSEC policy.
     *   The operator must establish and maintain the enforcing-resolver contract.
     */
    @Override
    public CAADNSClient open(Config config) throws DNSLookupException {
        // Run continuations inline, normally on the TCP worker after socket cleanup.
        // A shared parsing queue could retain replies after their callers time out.
        return open(config, Runnable::run);
    }

    /** Let tests control parsing without occupying the JVM's shared worker pool. */
    CAADNSClient open(Config config, Executor lookupExecutor) throws DNSLookupException {
        if (!CONFIGURATION_KEYS.containsAll(config.settings().keySet()) || config.settings().get("server") == null) {
            logger.debug("CAA dnsjava adapter configuration rejected: unknown or missing DNS setting");
            throw failure(DNSLookupException.Reason.CONFIGURATION, "Unknown or missing DNS setting", List.of());
        }

        try {
            String server = config.settings().get("server");
            // Parse only numeric literals so configuration cannot trigger a
            // bootstrap lookup through the machine's system DNS configuration.
            InetAddress address = Address.getByAddress(server);
            int port = Integer.parseInt(config.settings().getOrDefault("port", "53"));
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("Invalid port");
            }

            int maxPendingQueries = Integer.parseInt(config.settings().getOrDefault(
                    "maxPendingQueries", Integer.toString(DEFAULT_MAX_PENDING_QUERIES)));
            if (maxPendingQueries < 1 || maxPendingQueries > MAX_MAX_PENDING_QUERIES) {
                throw new IllegalArgumentException("Invalid maxPendingQueries");
            }

            if (!address.isLoopbackAddress()) {
                logger.debug("CAA dnsjava adapter configuration rejected: resolver is not loopback");
                throw failure(DNSLookupException.Reason.CONFIGURATION,
                        "Delegated DNSSEC requires a loopback resolver address", List.of());
            }

            logger.debug("Opening CAA dnsjava adapter: resolver={} port={} maxPendingQueries={}",
                    address.getHostAddress(), port, maxPendingQueries);
            return new Client(new InetSocketAddress(address, port), maxPendingQueries, lookupExecutor);
        } catch (IOException | IllegalArgumentException e) {
            logger.debug("CAA dnsjava adapter configuration rejected: cause={}", e.getClass().getName());
            throw failure(DNSLookupException.Reason.CONFIGURATION, "Invalid DNS adapter configuration", List.of(), e);
        }
    }

    /**
     * One immutable client configuration, with per-call resolver/deadline state.
     */
    private static final class Client implements CAADNSClient {
        private final InetSocketAddress server;
        private final DNSJavaCAATcpClient tcp;
        private final Executor lookupExecutor;
        // Publish shutdown to caller and resolver threads.
        private volatile boolean closed;
        // Client shutdown cancels outer lookups. Each caller's finally block
        // cancels its resolver's response waits; TCP retains its transport slot.
        private final Set<Future<?>> pending = ConcurrentHashMap.newKeySet();
        // Hold each slot until its TCP operation completes, even if the caller
        // cancels. Otherwise interrupted requests could accumulate network work.
        private final Semaphore transportSlots;
        private final int maxPendingQueries;

        private Client(InetSocketAddress server, int maxPendingQueries, Executor lookupExecutor) {
            this.server = server;
            tcp = new DNSJavaCAATcpClient(maxPendingQueries);
            this.lookupExecutor = lookupExecutor;
            this.maxPendingQueries = maxPendingQueries;
            transportSlots = new Semaphore(maxPendingQueries);
        }

        /**
         * Resolves one candidate through aliases; parent search stays in the engine.
         *
         * - candidate is the original absolute DNS name. dnsjava follows CNAME
         *   and DNAME aliases and returns the terminal CAA RRset or absence.
         * - Every query consumes the caller's shared budget and uses the smaller
         *   of the per-query timeout and the attempt's remaining time.
         * - Lookup failures throw DNSLookupException with observations collected
         *   so far when available. Failed or incomplete lookups do not report absence.
         * - On absence, the engine decides whether to query the original candidate's
         *   parent. This method never climbs the terminal alias target's parents.
         */
        @Override
        public LookupResult resolveCaa(DNSDomainName candidate, LookupBudget budget) throws DNSLookupException {
            // dnsjava records responses on its threads while the waiting caller
            // reads evidence for the result or failure.
            List<ResponseObservation> evidence = new CopyOnWriteArrayList<>();
            if (closed) {
                throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence);
            }

            long started = System.nanoTime();
            Name current;
            try {
                current = Name.fromString(candidate.asciiAbsoluteName());
            } catch (IOException | IllegalArgumentException e) {
                throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                        "Unsupported or malformed DNS name", evidence, e);
            }

            if (current.equals(Name.root)) {
                throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                        "Root CAA lookup is not supported", evidence);
            }

            if (logger.isDebugEnabled()) {
                logger.debug("CAA DNS lookup start: candidate={} resolver={} remainingMs={} queryTimeoutMs={}",
                        candidate.asciiAbsoluteName(), server,
                        budget.remaining().toMillis(), budget.queryTimeout().toMillis());
            }

            // Each call owns its alias history and cancellation state. Only
            // transport admission and client shutdown are shared across callers.
            CAAResolver resolver = new CAAResolver(server, budget, evidence);
            LookupSession session = LookupSession.builder()
                    .resolver(resolver)
                    .executor(lookupExecutor)
                    // dnsjava checks its counter before terminal data as well as
                    // redirects. Our normalized-alias counter enforces the cap;
                    // allow dnsjava to consume terminal data after the last hop.
                    .maxRedirects(MAX_REDIRECTS + 1)
                    .clearSearchPath()
                    .build();

            Future<org.xbill.DNS.lookup.LookupResult> future = null;
            try {
                future = session.lookupAsync(current, Type.CAA).toCompletableFuture();
                pending.add(future);
                LookupResult result = awaitResult(candidate, budget, future, evidence);
                if (logger.isDebugEnabled()) {
                    logger.debug("CAA DNS lookup complete: candidate={} kind={} assurance={} records={} "
                                    + "observations={} queriesReserved={} redirects={} elapsedMs={}",
                            candidate.asciiAbsoluteName(), result.kind(), result.assurance(),
                            result.records().size(), result.observations().size(),
                            resolver.reservedQueries, resolver.redirects, elapsedMillis(started));
                }
                // Conversion and diagnostic logging can outlive the last wait check.
                if (closed) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence);
                }
                if (Thread.currentThread().isInterrupted()) {
                    // Keep the interrupt visible to the caller; evidence collected so far
                    // is preserved with the failure.
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS query interrupted", evidence);
                }
                if (budget.remaining().isZero()) {
                    throw failure(DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded", evidence);
                }
                return result;
            } catch (DNSLookupException e) {
                logLookupFailure(candidate, e, resolver, started);
                throw e;
            } catch (RuntimeException e) {
                DNSLookupException failure = closed
                        ? failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence, e)
                        : mapFailure(e, evidence);
                logLookupFailure(candidate, failure, resolver, started);
                throw failure;
            } finally {
                // Also cancel resolver waits if starting the lookup failed
                // before dnsjava returned an outer future.
                resolver.cancel();
                if (future != null) {
                    pending.remove(future);
                    if (!future.isDone()) {
                        future.cancel(true);
                    }
                }
            }
        }

        private void logLookupFailure(DNSDomainName candidate, DNSLookupException failure,
                CAAResolver resolver, long started) {
            if (!logger.isDebugEnabled()) {
                return;
            }
            List<ResponseObservation> observations = failure.failure().partialObservations();
            ResponseObservation last = observations.isEmpty()
                    ? null : observations.get(observations.size() - 1);
            logger.debug("CAA DNS lookup failed: reason={} elapsedMs={} queriesReserved={} "
                            + "redirects={} observations={} resolver={} rcode={} authenticated={} ede={}",
                    failure.failure().reason(), elapsedMillis(started), resolver.reservedQueries,
                    resolver.redirects, observations.size(), server,
                    last == null ? -1 : last.rcode(),
                    last != null && last.authenticatedData(),
                    last == null ? -1 : last.diagnostic().map(error -> error.code()).orElse(-1));
            logger.debug("CAA DNS lookup failure detail: candidate={} message={} cause={}",
                    candidate.asciiAbsoluteName(), failure.failure().message(),
                    failure.getCause() == null ? "none" : failure.getCause().getClass().getName());
        }

        /**
         * Waits for the whole alias lookup using the attempt's remaining time.
         * Closure and deadline expiry take precedence over a late result,
         * including absence delivered as an exception. resolveCaa() owns cleanup.
         */
        private LookupResult awaitResult(DNSDomainName candidate, LookupBudget budget,
                Future<org.xbill.DNS.lookup.LookupResult> future,
                List<ResponseObservation> evidence) throws DNSLookupException {
            try {
                // Registration may have raced with close(). Cancelling here
                // unblocks this caller; resolveCaa() cleans up its response waits.
                if (closed) {
                    future.cancel(true);
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence);
                }

                Duration remaining = budget.remaining();
                if (remaining.isZero()) {
                    throw failure(DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded", evidence);
                }

                org.xbill.DNS.lookup.LookupResult result = future.get(remaining.toNanos(), TimeUnit.NANOSECONDS);
                // Completion can race with shutdown or expiry; a completed
                // future alone does not make its answer usable.
                if (closed) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence);
                }
                if (budget.remaining().isZero()) {
                    throw failure(DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded", evidence);
                }

                return toLookupResult(candidate, result, evidence);
            } catch (TimeoutException e) {
                throw failure(DNSLookupException.Reason.TIMEOUT, "DNS query timed out", evidence, e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                if (closed) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence, e);
                }
                throw failure(DNSLookupException.Reason.CANCELLED, "DNS query interrupted", evidence, e);
            } catch (CancellationException e) {
                if (closed) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence, e);
                }
                throw failure(DNSLookupException.Reason.CANCELLED, "CAA lookup cancelled", evidence, e);
            } catch (ExecutionException e) {
                // dnsjava reports NXDOMAIN through exceptional completion.
                // Check lifecycle state before accepting it as usable absence.
                if (closed) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence, e);
                }
                if (budget.remaining().isZero()) {
                    throw failure(DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded", evidence);
                }
                return absenceOrFailure(candidate, evidence, e.getCause());
            }
        }

        /** Convert the completed dnsjava result without changing lookup lifecycle state. */
        private LookupResult toLookupResult(DNSDomainName candidate,
                org.xbill.DNS.lookup.LookupResult result, List<ResponseObservation> evidence)
                throws DNSLookupException {
            List<Record> records = result.getRecords();
            if (records.isEmpty()) {
                return new LookupResult(candidate, LookupKind.ABSENT, List.of(), assurance(evidence), evidence);
            }

            List<CAADNSClient.CAARecord> caaRecords = new ArrayList<>();
            try {
                // Keep record owners and value bytes intact. RRset consistency
                // belongs to the shared contract; issuer parsing stays in policy.
                for (Record record : records) {
                    if (record instanceof org.xbill.DNS.CAARecord caa) {
                        caaRecords.add(new CAADNSClient.CAARecord(domain(caa.getName()), caa.getTTL(),
                                caa.getFlags(), caa.getTag(), caa.getValueAsByteArray()));
                    }
                }
                if (caaRecords.isEmpty()) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Lookup returned no CAA records", evidence);
                }
                return new LookupResult(candidate, LookupKind.RRSET, caaRecords, assurance(evidence), evidence);
            } catch (IllegalArgumentException e) {
                throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                        "Malformed CAA record", evidence, e);
            }
        }

        /**
         * Only established DNS negatives become absence. Transport, parsing and
         * resolver failures retain their classification and partial evidence.
         */
        private LookupResult absenceOrFailure(DNSDomainName candidate, List<ResponseObservation> evidence,
                Throwable cause) throws DNSLookupException {
            cause = unwrap(cause);
            if (cause instanceof NoSuchDomainException || cause instanceof NoSuchRRSetException) {
                if (evidence.isEmpty()) {
                    throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                            "DNS absence has no response evidence", evidence, cause);
                }
                try {
                    return new LookupResult(candidate, LookupKind.ABSENT, List.of(), assurance(evidence), evidence);
                } catch (IllegalArgumentException e) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Malformed DNS absence result", evidence, e);
                }
            }
            throw mapFailure(cause, evidence);
        }

        /**
         * Applies the shared budget to each TCP exchange in one lookup.
         * This resolver's alias state and response waits belong to one caller;
         * transport slots belong to the enclosing client and outlive cancellation.
         * Its I/O factory checks dispatch after SimpleResolver has serialized the
         * query. Each TCP exchange owns its connection until completion. Its own
         * lock pairs cancellation with dispatch, keeping lifecycle races local to
         * one lookup.
         */
        private final class CAAResolver extends SimpleResolver implements IoClientFactory, TcpIoClient {
            // The absolute allowance belongs to the exchange being serialized.
            // LookupSession dispatches this lookup's alias queries sequentially.
            private long dispatchDeadline;
            // True once the TCP hook took over the admitted slot's release.
            private boolean slotOwnedByByteExchange;
            private final LookupBudget budget;
            private final List<ResponseObservation> evidence;
            // Tracks only this lookup's timed response futures. Cancelling
            // these waits leaves transport permits held until TCP completes.
            private final Set<Future<?>> lookupPending = ConcurrentHashMap.newKeySet();
            // dnsjava tracks aliases it follows, but the NXDOMAIN shortcut hides
            // the final response from that history. Keep lookup-wide accounting.
            private final Map<Name, Name> aliases = new HashMap<>();
            private int redirects;
            private int reservedQueries;
            // Publish caller cancellation to asynchronous response processing.
            private volatile boolean cancelled;
            // Serializes this lookup's cancellation with its own TCP submission.
            // Client-wide locks would let one lookup's dispatch delay another
            // lookup from finishing its cancellation.
            private final Object cancelLock = new Object();

            private CAAResolver(InetSocketAddress server, LookupBudget budget,
                    List<ResponseObservation> evidence) {
                super(server);
                this.budget = budget;
                this.evidence = evidence;
                setTCP(true);
                setIoClientFactory(this);
                setEDNS(0, 0, ExtendedFlags.DO);
            }

            /** Cancel response waits without releasing slots for TCP work still running. */
            private void cancel() {
                synchronized (cancelLock) {
                    cancelled = true;
                }
                for (Future<?> future : lookupPending) {
                    future.cancel(true);
                }
            }

            /** Alias follow-ups pass through the same query, time and admission limits. */
            @Override
            public CompletionStage<Message> sendAsync(Message query, Executor executor) {
                if (closed) {
                    return failed(DNSLookupException.Reason.CANCELLED, "DNS client is closed");
                }
                if (cancelled) {
                    return failed(DNSLookupException.Reason.CANCELLED, "CAA lookup cancelled");
                }
                slotOwnedByByteExchange = false;

                // Reject overload before charging the caller's query allowance.
                if (!transportSlots.tryAcquire()) {
                    logger.debug("CAA DNS resource limit: resource=PENDING_QUERIES limit={}",
                            maxPendingQueries);
                    return failed(DNSLookupException.Reason.LIMIT_EXCEEDED, "DNS transport is at capacity");
                }

                CompletableFuture<Message> transport;
                Duration timeout;
                try {
                    budget.reserveQuery();
                    reservedQueries++;
                    if (closed) {
                        return failed(DNSLookupException.Reason.CANCELLED, "DNS client is closed");
                    }
                    if (cancelled) {
                        return failed(DNSLookupException.Reason.CANCELLED, "CAA lookup cancelled");
                    }

                    // Start before reading the budget so setup time consumes the
                    // allowance even if the worker pauses while evaluating it.
                    long checkedAt = System.nanoTime();
                    Duration remaining = budget.remaining();
                    Duration queryTimeout = budget.queryTimeout();
                    timeout = remaining.compareTo(queryTimeout) < 0 ? remaining : queryTimeout;
                    if (timeout.isZero() || timeout.isNegative()) {
                        return failed(DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded");
                    }

                    long deadline = checkedAt + timeout.toNanos();
                    query.getHeader().setFlag(Flags.AD);
                    logger.debug("CAA DNS query: resolver={} name={} timeoutMs={} queriesReserved={}",
                            server, query.getQuestion().getName(), timeout.toMillis(), reservedQueries);
                    dispatchDeadline = deadline;
                    // Avoid serialization if setup already exhausted the original allowance.
                    long available = deadline - System.nanoTime();
                    if (available <= 0) {
                        return failed(DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded");
                    }
                    setTimeout(Duration.ofNanos(available));
                    transport = super.sendAsync(query, executor).toCompletableFuture();
                } catch (DNSLookupException | RuntimeException e) {
                    return CompletableFuture.failedFuture(e);
                } finally {
                    // Pre-dispatch failures have no byte exchange to release the slot.
                    if (!slotOwnedByByteExchange) {
                        transportSlots.release();
                    }
                }

                // Byte-level cleanup owns the release: the permit returns when the
                // exchange's socket closes, before a response can start the next
                // query in the alias chain, independent of any queued parsing.
                long exchangeDeadline = dispatchDeadline;
                CompletableFuture<Message> checked = transport.thenApply(
                        response -> processResponse(query, response, exchangeDeadline));
                // Bound the caller's wait independently of worker scheduling and
                // response processing, using the same absolute exchange deadline.
                long waitNanos = Math.max(1, exchangeDeadline - System.nanoTime());
                checked.orTimeout(waitNanos, TimeUnit.NANOSECONDS);
                lookupPending.add(checked);
                if (closed || cancelled) {
                    checked.cancel(true);
                }
                checked.whenComplete((response, error) -> {
                    lookupPending.remove(checked);
                });
                return checked;
            }

            /**
             * Record evidence and validate a reply before alias discovery continues.
             * CompletionException carries checked DNS failures through dnsjava's async API.
             */
            private Message processResponse(Message query, Message response, long exchangeDeadline) {
                try {
                    checkResponseDeadline(exchangeDeadline);
                    evidence.add(observe(response));
                    validateRecordCount(response);
                    Message accepted = stripInapplicableDname(response, query);
                    logger.debug("CAA DNS response: resolver={} name={} rcode={} authenticated={} "
                                    + "answers={} authority={} additional={}",
                            server, query.getQuestion().getName(), accepted.getRcode(),
                            accepted.getHeader().getFlag(Flags.AD),
                            accepted.getSection(Section.ANSWER).size(),
                            accepted.getSection(Section.AUTHORITY).size(),
                            accepted.getSection(Section.ADDITIONAL).size());
                    Message validated = validateResponse(query, accepted);
                    checkResponseDeadline(exchangeDeadline);
                    return validated;
                } catch (DNSLookupException e) {
                    throw new CompletionException(e);
                } catch (RuntimeException e) {
                    throw new CompletionException(failure(
                            DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Malformed DNS response", evidence, e));
                }
            }

            @Override
            public TcpIoClient createOrGetTcpClient() {
                return this;
            }

            @Override
            public UdpIoClient createOrGetUdpClient() {
                throw new UnsupportedOperationException("CAA resolution requires TCP");
            }

            /**
             * Check at dnsjava's byte-transport boundary, after serialization and
             * library logging. This lookup's lock serializes the check with its
             * own cancellation, so a caller finishing a timed-out lookup never
             * waits behind another lookup's dispatch. Client shutdown sets the
             * closed flag and shuts down the transport executor, which rejects
             * later submissions. Already admitted exchanges may finish. Every
             * branch here owns the admitted slot's release: capacity returns when the byte
             * exchange finishes and its socket has closed, not when the caller's
             * parse completes.
             */
            @Override
            public CompletableFuture<byte[]> sendAndReceiveTcp(InetSocketAddress local, InetSocketAddress remote,
                    Message query, byte[] data, Duration timeout) {
                synchronized (cancelLock) {
                    Duration remaining = budget.remaining();
                    long now = System.nanoTime();
                    long available = Math.min(dispatchDeadline - now, remaining.toNanos());
                    CompletableFuture<byte[]> exchange;
                    if (closed) {
                        exchange = CompletableFuture.failedFuture(failure(
                                DNSLookupException.Reason.CANCELLED, "DNS client is closed", List.of()));
                    } else if (cancelled || Thread.currentThread().isInterrupted()) {
                        exchange = CompletableFuture.failedFuture(failure(
                                DNSLookupException.Reason.CANCELLED, "CAA lookup cancelled", List.of()));
                    } else if (available <= 0) {
                        exchange = CompletableFuture.failedFuture(failure(
                                DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded", List.of()));
                    } else {
                        exchange = tcp.send(local, remote, data, now + available);
                    }
                    slotOwnedByByteExchange = true;
                    return exchange.whenComplete((bytes, error) -> transportSlots.release());
                }
            }

            /** A timer installed on an already completed future cannot reject a late response. */
            private void checkResponseDeadline(long deadline) throws DNSLookupException {
                if (closed) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence);
                }
                if (cancelled) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "CAA lookup cancelled", evidence);
                }
                if (deadline - System.nanoTime() <= 0 || budget.remaining().isZero()) {
                    throw failure(DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded", evidence);
                }
            }

            private void validateRecordCount(Message response) throws DNSLookupException {
                int count = response.getSection(Section.ANSWER).size()
                        + response.getSection(Section.AUTHORITY).size()
                        + response.getSection(Section.ADDITIONAL).size();
                if (count > MAX_RESPONSE_RECORDS) {
                    logger.debug("CAA DNS resource limit: resource=RESPONSE_RECORDS actual={} limit={}",
                            count, MAX_RESPONSE_RECORDS);
                    throw failure(DNSLookupException.Reason.LIMIT_EXCEEDED,
                            "DNS response record limit exceeded", evidence);
                }
            }

            /**
             * DNAME redirects descendants, not its owner, including after an alias
             * hop. Track the current name only to filter equal-owner DNAMEs and
             * their signatures before dnsjava normalizes and validates the ordered
             * chain. Class checks use the original records so filtering cannot
             * hide a mixed-class reply from validation. CNAME and DNAME records
             * cannot share an owner, and one owner allows only one DNAME target
             * (RFC 6672 section 2.4); reject both shapes before any removal lets
             * their records pass as a usable answer.
             */
            private Message stripInapplicableDname(Message response, Message query)
                    throws DNSLookupException {
                Name current = query.getQuestion().getName();
                Set<Name> cnameOwners = new HashSet<>();
                Map<Name, Name> dnameTargets = new HashMap<>();
                for (Record record : response.getSection(Section.ANSWER)) {
                    if (record.getDClass() != DClass.IN) {
                        throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                "DNS answer uses a non-IN class", evidence);
                    }
                    if (record.getType() == Type.CNAME) {
                        cnameOwners.add(record.getName());
                    } else if (record.getType() == Type.DNAME) {
                        DNAMERecord dname = (DNAMERecord) record;
                        Name previous = dnameTargets.put(dname.getName(), dname.getTarget());
                        if (previous != null && !previous.equals(dname.getTarget())) {
                            throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                    "DNS response has conflicting DNAME targets at one owner", evidence);
                        }
                    }
                }
                for (Name owner : cnameOwners) {
                    if (dnameTargets.containsKey(owner)) {
                        throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                "DNS response has CNAME and DNAME at the same owner", evidence);
                    }
                }

                Message cleaned = null;
                // Iterate the original section; remove records only from a clone.
                for (Record record : response.getSection(Section.ANSWER)) {
                    if (record.getType() == Type.CNAME && record.getName().equals(current)) {
                        current = ((CNAMERecord) record).getTarget();
                    } else if (record.getType() == Type.DNAME) {
                        DNAMERecord dname = (DNAMERecord) record;
                        if (dname.getName().equals(current)) {
                            if (response.getRcode() == Rcode.NXDOMAIN) {
                                throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                        "NXDOMAIN response contains an exact-owner DNAME", evidence);
                            }
                            if (cleaned == null) {
                                cleaned = response.clone();
                            }
                            cleaned.removeRecord(record, Section.ANSWER);
                            removeDnameSignatures(cleaned, record);
                        } else if (current.subdomain(dname.getName())) {
                            try {
                                current = current.fromDNAME(dname);
                            } catch (NameTooLongException e) {
                                throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                        "DNAME target is too long", evidence, e);
                            }
                        }
                    }
                }
                if (cleaned == null) {
                    return response;
                }
                return cleaned;
            }

            /**
             * dnsjava groups a signature-only RRset under its covered type and
             * casts its first record to a DNAME. The filtered record's matching
             * signatures must leave with it; signatures of other RRsets stay.
             */
            private void removeDnameSignatures(Message cleaned, Record filtered) {
                for (Record record : new ArrayList<>(cleaned.getSection(Section.ANSWER))) {
                    if (record.getType() == Type.RRSIG
                            && record.getName().equals(filtered.getName())
                            && record.getDClass() == filtered.getDClass()
                            && ((RRSIGRecord) record).getTypeCovered() == Type.DNAME) {
                        cleaned.removeRecord(record, Section.ANSWER);
                    }
                }
            }

            /**
             * Rejects response shapes that dnsjava would otherwise normalize or
             * treat as a completed lookup. Correlation is already checked by
             * SimpleResolver before this method runs.
             * Strict normalization must see the answers before the NXDOMAIN
             * workaround removes them; observations retain the response metadata.
             */
            private Message validateResponse(Message query, Message response) throws DNSLookupException {
                if (!response.getHeader().getFlag(Flags.QR)
                        || response.getHeader().getOpcode() != Opcode.QUERY
                        || response.getHeader().getCount(Section.QUESTION) != 1) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Mismatched DNS response", evidence);
                }

                Record responseQuestion = response.getQuestion();
                Record queryQuestion = query.getQuestion();
                if (!responseQuestion.getName().equals(queryQuestion.getName())
                        || responseQuestion.getType() != queryQuestion.getType()
                        || responseQuestion.getDClass() != queryQuestion.getDClass()) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Mismatched DNS question", evidence);
                }

                if (response.getHeader().getFlag(Flags.TC)) {
                    throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                            "Truncated DNS response", evidence);
                }
                if (!response.getHeader().getFlag(Flags.RA)) {
                    throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                            "Nonrecursive DNS response", evidence);
                }
                if (response.getHeader().getFlag(Flags.CD)) {
                    throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                            "DNS response has checking disabled", evidence);
                }

                // LookupSession only interprets error codes when the answer is
                // empty, so reject unexpected RCODEs before it sees the response.
                int rcode = response.getRcode();
                if (rcode != Rcode.NOERROR && rcode != Rcode.NXDOMAIN) {
                    throw rcodeFailure(response);
                }

                List<Record> answers = response.getSection(Section.ANSWER);
                Set<Name> caaOwners = new HashSet<>();
                Map<Name, Name> cnameTargets = new HashMap<>();
                boolean hasDname = false;
                for (Record record : answers) {
                    if (record.getDClass() != DClass.IN) {
                        throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                "DNS answer uses a non-IN class", evidence);
                    }
                    if (record.getType() == Type.CAA) {
                        caaOwners.add(record.getName());
                    } else if (record.getType() == Type.CNAME) {
                        CNAMERecord cname = (CNAMERecord) record;
                        if (cnameTargets.put(cname.getName(), cname.getTarget()) != null) {
                            throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                    "DNS response has duplicate CNAME owners", evidence);
                        }
                    } else if (record.getType() == Type.DNAME) {
                        hasDname = true;
                    }
                }
                if (rcode == Rcode.NXDOMAIN && !caaOwners.isEmpty()) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "NXDOMAIN response contains CAA records", evidence);
                }
                for (Name owner : caaOwners) {
                    if (cnameTargets.containsKey(owner)) {
                        throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                "DNS response has CAA and CNAME at the same owner", evidence);
                    }
                }
                Name questionName = query.getQuestion().getName();
                boolean hasNameServers = false;
                boolean hasNegativeSoa = false;
                boolean hasSoa = false;
                for (Record record : response.getSection(Section.AUTHORITY)) {
                    if (record.getDClass() != DClass.IN) {
                        throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                "DNS authority uses a non-IN class", evidence);
                    }
                    if (record.getType() == Type.NS) {
                        hasNameServers = true;
                    }
                    if (record.getType() == Type.SOA) {
                        hasSoa = true;
                        if (questionName.subdomain(record.getName())) {
                            hasNegativeSoa = true;
                        }
                    }
                }

                if (answers.isEmpty() && hasSoa && !hasNegativeSoa) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Negative SOA does not cover the queried name", evidence);
                }

                // dnsjava rejects authority NS records in some complete negative
                // replies, and follows CNAMEs in NXDOMAIN replies even when the
                // terminal negative data is already complete. Remove only the
                // redundant records after validating the response shape, so
                // LookupSession still reports the same negative result.
                boolean completeNegative = (rcode == Rcode.NXDOMAIN && hasSoa)
                        || (rcode == Rcode.NOERROR && answers.isEmpty() && hasNegativeSoa);

                Message lookupResponse = response;
                if (completeNegative && hasNameServers) {
                    logger.debug("CAA DNS complete negative: name={} removingAuthorityNs=true", questionName);
                    lookupResponse = response.clone();
                    removeAuthorityNs(lookupResponse);
                }

                // dnsjava groups the whole answer section into RRsets, re-scanning
                // it for every new owner, before it rejects irrelevant records. For
                // direct replies, reject unrelated CAA answers first so a
                // record-heavy reply cannot pay for that grouping. Alias relevance
                // stays with dnsjava to avoid duplicating CNAME/DNAME discovery.
                // MAX_RESPONSE_RECORDS bounds the records it groups in that case.
                if (cnameTargets.isEmpty() && !hasDname) {
                    for (Name owner : caaOwners) {
                        if (!owner.equals(questionName)) {
                            throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                    "DNS response has an unrelated CAA answer", evidence);
                        }
                    }
                }

                // Account for the aliases dnsjava will actually follow, including
                // CNAMEs it synthesizes from DNAMEs. Counting only wire CNAMEs
                // would miss mixed-chain loops and redirect overflow.
                lookupResponse = normalizeResponse(query, lookupResponse);
                cnameTargets.clear();
                for (Record record : lookupResponse.getSection(Section.ANSWER)) {
                    if (record instanceof CNAMERecord cname) {
                        // Normalization can synthesize a CNAME from an ancestor DNAME.
                        if (caaOwners.contains(cname.getName())) {
                            throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                    "DNS response has CAA and CNAME at the same owner", evidence);
                        }
                        cnameTargets.put(cname.getName(), cname.getTarget());
                    }
                }
                recordAliases(cnameTargets);

                if (rcode == Rcode.NXDOMAIN && !cnameTargets.isEmpty()) {
                    logger.debug("CAA DNS NXDOMAIN alias shortcut: name={} aliases={} redirects={}",
                            questionName, cnameTargets.size(), redirects);
                    Name terminal = validateAliasChain(questionName, cnameTargets);
                    if (!hasCoveringSoa(terminal, response)) {
                        throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                                "NXDOMAIN alias has no terminal SOA", evidence);
                    }
                    lookupResponse = lookupResponse.clone();
                    lookupResponse.removeAllRecords(Section.ANSWER);
                    removeAuthorityNs(lookupResponse);
                } else if (rcode == Rcode.NOERROR && !cnameTargets.isEmpty() && caaOwners.isEmpty()) {
                    Name terminal = validateAliasChain(questionName, cnameTargets);
                    if (hasCoveringSoa(terminal, response)) {
                        logger.debug("CAA DNS NOERROR NODATA alias shortcut: name={} aliases={} redirects={}",
                                questionName, cnameTargets.size(), redirects);
                        lookupResponse = lookupResponse.clone();
                        lookupResponse.removeAllRecords(Section.ANSWER);
                        removeAuthorityNs(lookupResponse);
                    }
                }

                if (rcode == Rcode.NOERROR && answers.isEmpty()
                        && hasNameServers && !hasNegativeSoa) {
                    throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                            "Unresolved DNS referral", evidence);
                }
                return lookupResponse;
            }

            /**
             * Track normalized CNAMEs across responses because the NXDOMAIN shortcut
             * hides the final answer from dnsjava's redirect history.
             * This state belongs to one resolver, never to other caller lookups.
             */
            private synchronized void recordAliases(Map<Name, Name> cnameTargets)
                    throws DNSLookupException {
                for (Map.Entry<Name, Name> entry : cnameTargets.entrySet()) {
                    Name owner = entry.getKey();
                    Name target = entry.getValue();
                    Name previous = aliases.putIfAbsent(owner, target);
                    if (previous != null) {
                        if (!previous.equals(target)) {
                            throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                    "DNS response changes a CNAME target", evidence);
                        }
                        continue;
                    }
                    if (++redirects > MAX_REDIRECTS) {
                        logger.debug("CAA DNS resource limit: resource=REDIRECTS actual={} limit={}",
                                redirects, MAX_REDIRECTS);
                        throw failure(DNSLookupException.Reason.LIMIT_EXCEEDED,
                                "DNS redirect limit exceeded", evidence);
                    }
                    logger.debug("CAA DNS alias edge: owner={} target={} redirects={}",
                            owner, target, redirects);
                }
                detectAliasLoop();
            }

            /** A final negative reply can point back to an alias from an earlier response. */
            private void detectAliasLoop() throws DNSLookupException {
                Set<Name> complete = new HashSet<>();
                for (Name start : aliases.keySet()) {
                    Set<Name> path = new HashSet<>();
                    Name current = start;
                    while (current != null) {
                        if (!path.add(current)) {
                            throw failure(DNSLookupException.Reason.ALIAS_LOOP, "DNS alias loop", evidence);
                        }
                        if (complete.contains(current)) {
                            break;
                        }
                        current = aliases.get(current);
                    }
                    complete.addAll(path);
                }
            }

            /**
             * Reject irrelevant records and retain dnsjava's synthesized CNAMEs
             * for lookup-wide alias accounting. LookupSession can normalize the
             * returned message again without repeating alias synthesis.
             */
            private Message normalizeResponse(Message query, Message response) throws DNSLookupException {
                try {
                    Message normalized = response.normalize(query, true);
                    if (normalized == null) {
                        throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                "Unable to normalize DNS response", evidence);
                    }
                    return normalized;
                } catch (WireParseException e) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Unable to normalize DNS response", evidence, e);
                }
            }

            /**
             * Validate the normalized alias chain before hiding a final negative
             * answer from LookupSession. The terminal target can be in a different
             * zone from the original question.
             */
            private Name validateAliasChain(Name questionName, Map<Name, Name> cnameTargets)
                    throws DNSLookupException {
                Name current = questionName;
                Set<Name> visited = new HashSet<>();
                while (cnameTargets.containsKey(current)) {
                    if (!visited.add(current)) {
                        throw failure(DNSLookupException.Reason.ALIAS_LOOP, "DNS alias loop", evidence);
                    }
                    current = cnameTargets.get(current);
                }
                if (!visited.equals(cnameTargets.keySet())) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "DNS response has an unrelated CNAME owner", evidence);
                }
                return current;
            }

            private boolean hasCoveringSoa(Name name, Message response) {
                for (Record record : response.getSection(Section.AUTHORITY)) {
                    if (record.getDClass() == DClass.IN
                            && record.getType() == Type.SOA
                            && name.subdomain(record.getName())) {
                        return true;
                    }
                }
                return false;
            }

            /**
             * Remove the authority NS RRset together with its signatures. dnsjava
             * groups a signature-only RRset under its covered type, and its
             * strict normalization rejects NS RRsets in NXDOMAIN and NODATA
             * replies, which a signed authority section would trigger.
             */
            private void removeAuthorityNs(Message response) {
                for (Record record : new ArrayList<>(response.getSection(Section.AUTHORITY))) {
                    if (record.getType() == Type.NS
                            || (record.getType() == Type.RRSIG
                                    && ((RRSIGRecord) record).getTypeCovered() == Type.NS)) {
                        response.removeRecord(record, Section.AUTHORITY);
                    }
                }
            }

            /**
             * Preserve resolver failure classification for explicit RCODE checks.
             * DNSSEC-related extended errors remain validation failures; all other
             * resolver errors remain ordinary RCODE failures.
             */
            private DNSLookupException rcodeFailure(Message response) {
                DNSLookupException.Reason reason = hasDnssecError(response)
                        ? DNSLookupException.Reason.VALIDATION_FAILURE : DNSLookupException.Reason.RCODE_FAILURE;
                return failure(reason, "DNS resolver returned an error", evidence);
            }

            private static CompletionStage<Message> failed(DNSLookupException.Reason reason, String message) {
                return CompletableFuture.failedFuture(failure(reason, message, List.of()));
            }
        }

        /**
         * Captures response metadata for evidence and diagnostics. Aggregate
         * trust is classified later from the complete observation set.
         */
        private ResponseObservation observe(Message response) {
            boolean authenticatedData = response.getHeader().getFlag(Flags.AD);
            // RFC 4035 Section 4.9.3: AD is a resolver assertion, usable
            // only through our trusted enforcing-resolver contract.
            // AD clear does not prove that the zone is unsigned.
            Optional<ExtendedError> diagnostic = Optional.empty();
            Optional<ExtendedErrorCodeOption> error = firstExtendedErrorOption(response);
            if (error.isPresent()) {
                diagnostic = Optional.of(extendedError(error.get()));
            }

            return new ResponseObservation(server.toString(), domain(response.getQuestion().getName()),
                    response.getRcode(), authenticatedData, Instant.now(), "TCP", diagnostic);
        }

        /**
         * Classifies the aggregate assurance under the trusted enforcing-resolver
         * contract. AD distinguishes SECURE from UNCLASSIFIED; it does not
         * establish the trust relationship. EDE diagnostics do not independently
         * establish security or insecurity.
         */
        private static ValidationStatus assurance(List<ResponseObservation> observations) {
            if (observations.isEmpty()) {
                return ValidationStatus.UNTRUSTED;
            }
            for (ResponseObservation observation : observations) {
                if (!observation.authenticatedData()) {
                    return ValidationStatus.UNCLASSIFIED;
                }
            }
            return ValidationStatus.SECURE;
        }

        /**
         * Resolver-supplied text is diagnostic only; bound and flatten it before retaining it.
         */
        private static ExtendedError extendedError(ExtendedErrorCodeOption option) {
            String text = option.getText();
            if (text == null) {
                return new ExtendedError(option.getErrorCode(), Optional.empty());
            }
            text = text.replaceAll("[\\p{Cntrl}\\u2028\\u2029]", " ");
            int end = Math.min(MAX_DIAGNOSTIC_LENGTH, text.length());
            // Keep the String-length cap without splitting a supplementary character.
            if (end < text.length() && end > 0 && Character.isHighSurrogate(text.charAt(end - 1))) {
                end--;
            }
            text = text.substring(0, end);
            return new ExtendedError(option.getErrorCode(), Optional.of(text));
        }

        /**
         * Marks this client closed and cancels its waiting caller futures.
         * Repeated calls are harmless; subsequent lookups fail with CANCELLED.
         *
         * Admitted exchanges close their own connections under their deadlines.
         * Other clients own separate workers and connections.
         */
        @Override
        public void close() {
            closed = true;
            tcp.close();
            logger.debug("Closing CAA dnsjava client: resolver={} pendingLookups={}", server, pending.size());
            // Registrations racing with shutdown check closed after insertion.
            for (Future<?> future : pending) {
                future.cancel(true);
            }
        }
    }

    private static long elapsedMillis(long started) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
    }

    /** Translate library failures while retaining observations from earlier alias exchanges. */
    private static DNSLookupException mapFailure(Throwable cause, List<CAADNSClient.ResponseObservation> evidence) {
        cause = unwrap(cause);

        if (cause instanceof DNSLookupException failure) {
            List<CAADNSClient.ResponseObservation> existing = failure.failure().partialObservations();
            if (existing.containsAll(evidence)) {
                return failure;
            }

            List<CAADNSClient.ResponseObservation> merged = new ArrayList<>(existing);
            for (CAADNSClient.ResponseObservation observation : evidence) {
                if (!merged.contains(observation)) {
                    merged.add(observation);
                }
            }
            DNSLookupException result = new DNSLookupException(new DNSLookupException.Failure(
                    failure.failure().reason(), failure.failure().message(), merged));
            if (failure.getCause() != null) {
                result.initCause(failure.getCause());
            }
            return result;
        }

        // RedirectLoopException extends RedirectOverflowException; check it first.
        if (cause instanceof RedirectLoopException) {
            return failure(DNSLookupException.Reason.ALIAS_LOOP, "DNS alias loop", evidence, cause);
        }
        if (cause instanceof RedirectOverflowException) {
            return failure(DNSLookupException.Reason.LIMIT_EXCEEDED, "DNS redirect limit exceeded", evidence, cause);
        }
        if (cause instanceof ServerFailedException serverFailure) {
            ExtendedErrorCodeOption error = serverFailure.getExtendedRcode();
            boolean validationFailure = error != null && isDnssecError(error.getErrorCode());
            return failure(validationFailure ? DNSLookupException.Reason.VALIDATION_FAILURE
                    : DNSLookupException.Reason.RCODE_FAILURE, "DNS resolver returned an error", evidence, cause);
        }
        if (cause instanceof WireParseException || cause instanceof InvalidZoneDataException
                || cause instanceof IllegalArgumentException) {
            return failure(DNSLookupException.Reason.MALFORMED_RESPONSE, "Malformed DNS response", evidence, cause);
        }
        if (cause instanceof TimeoutException || cause instanceof SocketTimeoutException) {
            return failure(DNSLookupException.Reason.TIMEOUT, "DNS query timed out", evidence, cause);
        }
        if (cause instanceof LookupFailedException) {
            return failure(DNSLookupException.Reason.RCODE_FAILURE, "DNS lookup failed", evidence, cause);
        }
        return failure(DNSLookupException.Reason.UNREACHABLE, "DNS exchange failed", evidence, cause);
    }

    private static DNSDomainName domain(Name name) {
        return new DNSDomainName(name.toString());
    }

    /** Classification considers every EDE, independently of the first diagnostic retained. */
    private static boolean hasDnssecError(Message response) {
        if (response.getOPT() == null) {
            return false;
        }
        for (EDNSOption option : response.getOPT().getOptions()) {
            if (option instanceof ExtendedErrorCodeOption error && isDnssecError(error.getErrorCode())) {
                return true;
            }
        }
        return false;
    }

    /** Retain the first diagnostic; failure classification separately examines every EDE option. */
    private static Optional<ExtendedErrorCodeOption> firstExtendedErrorOption(Message response) {
        if (response.getOPT() == null) {
            return Optional.empty();
        }
        for (EDNSOption option : response.getOPT().getOptions()) {
            if (option instanceof ExtendedErrorCodeOption error) {
                return Optional.of(error);
            }
        }
        return Optional.empty();
    }

    private static boolean isDnssecError(int code) {
        return code == 1 || code == 2 || (code >= 5 && code <= 12) || code == 25 || code == 27;
    }

    private static Throwable unwrap(Throwable cause) {
        Throwable current = cause;
        while (current instanceof CompletionException && current.getCause() != null) {
            current = current.getCause();
        }
        return current;
    }

    private static DNSLookupException failure(DNSLookupException.Reason reason, String message,
            List<CAADNSClient.ResponseObservation> evidence) {
        return new DNSLookupException(new DNSLookupException.Failure(reason, message, evidence));
    }

    /**
     * Preserve the underlying cause without copying it into the public failure message.
     */
    private static DNSLookupException failure(DNSLookupException.Reason reason, String message,
            List<CAADNSClient.ResponseObservation> evidence, Throwable cause) {
        DNSLookupException exception = failure(reason, message, evidence);
        exception.initCause(cause);
        return exception;
    }

}
