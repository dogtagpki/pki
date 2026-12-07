# Optional ACME dnsjava adapter

The adapter is disabled by default and does not enable CAA enforcement by
itself. Ordinary PKI and IdM builds do not require dnsjava.

Enabled RHCS builds bundle the approved PNC JAR privately in the ACME
webapp, without a separate dnsjava dependency RPM. Local binary and RPM
builds require a supplied JAR and matching POM.

See [Testing ACME CAA](../../../../docs/development/Testing-ACME-CAA.adoc)
for Maven tests, reusable JAR/POM inputs, local binary/RPM builds and the
opt-in DNSSEC fixture.

Transport capacity is released when dnsjava completes the TCP operation, even
if its caller has already timed out or cancelled. Its timeout sweep can delay
that release, so new lookups may briefly receive a capacity rejection after a
caller timeout. Caller cancellation does not release slots for work still running.
