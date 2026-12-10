# Optional ACME dnsjava adapter

The adapter is disabled by default and does not enable CAA enforcement by
itself. Ordinary PKI and IdM builds do not require dnsjava.

Enabled RHCS builds bundle the approved PNC JAR privately in the ACME
webapp, without a separate dnsjava dependency RPM. Local binary and RPM
builds require a supplied JAR and matching POM.

See [Testing ACME CAA](../../../../docs/development/Testing-ACME-CAA.adoc)
for Maven tests, reusable JAR/POM inputs, local binary/RPM builds and the
opt-in DNSSEC fixture.

An enabled CAA issuance gate shares one DNS client across its checks. When
all of that client's `maxPendingQueries` slots are occupied, it rejects new
queries with `LIMIT_EXCEEDED` before sending them. While the client is full,
enrollment retries through that gate generate no DNS traffic.

Each TCP exchange uses its own connection, which closes before the transport
future completes. A timed-out query's late reply therefore cannot reach a
later query, even when both use the same DNS message ID and question.
Cancellation ends the caller's wait. Its slot stays held until exchange
completion. Each worker checks an absolute deadline during connect, write
and read operations and closes the connection before completing its future.

dnsjava supplies message serialization, parsing and alias discovery.
Its public TCP hook connects to Dogtag's dispatch checks, bounded TCP
workers and length-prefixed byte exchange. Each lookup pairs its own
cancellation with its dispatch, so finishing a timed-out lookup never
waits behind another lookup. Client shutdown stops the transport executor
from accepting new exchanges. Already admitted exchanges may finish; queued
exchanges check their deadline before connecting.
Parsing and alias continuations run inline, normally on the TCP worker after
socket cleanup. They do not accumulate in a separate shared parsing queue.
Slow processing can occupy a worker; new exchanges remain subject to the
bounded worker queue, transport admission and absolute deadlines.

One connection per query adds loopback connection setup and socket work.
The pending-query limit also bounds each client's TCP worker threads.
The capacity profile measures these costs alongside rejection and recovery.
CAA checks that time out or encounter a full client fail closed.
