# Optional ACME dnsjava adapter

The adapter is disabled by default and does not enable CAA enforcement by
itself. Ordinary PKI and IdM builds do not require dnsjava.

See [Testing ACME CAA](../../../../docs/development/Testing-ACME-CAA.adoc)
for Maven tests and the opt-in DNSSEC fixture.

Transport capacity is released when dnsjava completes the TCP operation, even
if its caller has already timed out or cancelled. Its timeout sweep can delay
that release, so new lookups may briefly receive a capacity rejection after a
caller timeout. Caller cancellation does not release slots for work still running.
