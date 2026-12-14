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

dnsjava supplies message serialization, parsing, response correlation,
normalization, alias discovery, loop detection and redirect accounting. The
adapter checks the recursive-resolver contract and answer conflicts, and
prepares responses for strict normalization. The policy engine receives a CAA
RRset, established absence or a typed failure.

DNS evidence permits leading and trailing hyphens in alias labels. Certificate
identities and configured issuer identifiers retain hostname restrictions.
The core name type supports plain ASCII labels containing letters, digits,
hyphens and underscores. Other valid DNS label bytes remain unsupported and
cause a lookup failure that blocks issuance.

Each LookupSession has a private cache so dnsjava can follow aliases using
terminal negative data already supplied in the same response. The cache is
not shared with another resolveCaa() call. Aliases remain visible to dnsjava;
the adapter does not maintain a second alias history or short-circuit discovery.
Strict normalization still rejects unrelated CNAME owners, and LookupSession
rejects a chain that revisits an earlier alias owner, including a changed target.
If the terminal negative data has a zero TTL, or expires before dnsjava uses
it, dnsjava can send another query for the alias target. That query uses the
same attempt budget and deadline, and its response contributes to aggregate
assurance and observations. A failed follow-up blocks issuance even when the
previous response contained complete negative data. This is the availability
trade-off for relying on dnsjava's alias processing.

For NXDOMAIN alias replies, the adapter checks terminal SOA coverage before
LookupSession examines loops and redirect limits. Missing or unrelated terminal
SOA yields `INCOMPLETE_ANSWER`, including for cyclic or overlong chains. The
response is rejected before another query is sent, and its observations are
retained. Because this failure is not `LIMIT_EXCEEDED`, it does not produce
the validator's limit-exhaustion summary.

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
