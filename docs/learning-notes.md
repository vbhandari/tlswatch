# Learning notes

Keep these notes alongside each small implementation. Record what the evidence
shows, what it does not show, and any open questions before advancing.

## M0: foundations

**At the M0 checkpoint:** Go module identity `github.com/vbhandari/tlswatch`,
Go 1.27.0 baseline, generated-file ignore rules, and learning documentation.
No TLS behavior had been implemented or tested at that point.

The stable baseline was rechecked against the official
[Go downloads API](https://go.dev/dl/?mode=json) during M0 on 2026-11-06:
it listed Go 1.27.3 and Go 1.26.10 as stable releases. Go 1.27 is the current
stable series at this checkpoint. The module's `go` directive sets the minimum
required Go version; it is not a promise to keep using an old patch. Install
the latest supported stable patch and recheck the
[support policy](https://go.dev/doc/devel/release#policy) at future checkpoints.

Module metadata is enough to establish the project's import identity. Empty
packages, placeholder tests, and an empty `go.sum` would not demonstrate working
behavior, so they were intentionally absent in M0. M1 adds a real command and
adjacent tests; it still needs no external dependencies or `go.sum`.

Two design boundaries guide the upcoming exercises:

- **Observation versus policy:** what a connection reveals is evidence; whether
  that evidence meets a requirement is a separate decision.
- **TLS identity versus application access:** authenticating a server does not
  mean an HTTP operation succeeded. Later, accepting a client certificate does
  not by itself authorize that client to perform an operation.

### M0 teach-back

1. What exists today, and which capabilities are only roadmap items?
2. What do the module path and minimum Go version tell a contributor?
3. Why is inspecting module metadata appropriate now, but claiming passing TLS
   tests is not?
4. Why must generated private keys stay out of Git and the lab CA stay out of
   OS trust?
5. Why can a TLS connection succeed while an application denies a request?

**M0 review gate:** inspect the diff and answer these questions before approving
M1. M0 had no executable CI; GitHub Actions starts with M1 code.

## M1: disposable lab CA and server certificate

**Implemented:** `go run ./cmd/labcerts` generates fresh ECDSA P-256 CA/server
keys and certificates in a new `lab/generated/` directory. Existing output is
refused. See the [lab guide](../lab/README.md) for commands, short validity
periods, file roles, permission limitations on Windows, and exact-path cleanup.

The **CA** is the explicit trust anchor used by tests, not an addition to OS
trust. The **SAN** identifies the server: `localhost`, `127.0.0.1`, or `::1`.
A trusted signature does not make a different hostname valid. The server's
**serverAuth EKU** restricts its intended certificate usage; it is not a client
credential or proof of application authorization.

Tests show a two-certificate verified chain with the correct root and name,
and rejection for a wrong root/name, client-auth usage, or invalid time.
They check matching private keys, constraints, fresh material, overwrite/error
behavior, and the compiled CLI. This is offline certificate verification,
**not a network handshake or TLS 1.3 result**. GitHub Actions configuration now
checks formatting, build, vet, and tests on Windows/Linux/macOS; local evidence
is distinct from a remotely executed Actions run. At this checkpoint, Go
output and JSON came first; JUnit XML was added in M18.

### M1 teach-back

1. Which file is the trust anchor, and which files must remain private?
2. Why does the correct root still reject `wrong.example`?
3. How do SAN and serverAuth EKU answer different verification questions?
4. What changes when you delete the disposable output and regenerate it?
5. Why do passing certificate tests not prove an HTTPS request succeeded?
6. Why do Unix key modes not guarantee private Windows ACLs?

**Review gate:** run the lab command and tests, inspect the small diff, and
answer these questions before approving M2a. M2a will make one verified HTTPS
request. Client EKU, mTLS, and authorization scenarios remain M3 work.

## M2a: one verified HTTPS request

**Implemented:** `TestVerifiedHTTPSRequest` creates fresh lab certificates in
a temporary directory, starts an in-process HTTPS server with the generated
server certificate, and makes a request for `localhost`. The client trusts
only the generated CA via its own root pool; it does not use OS trust or skip
verification. Both client and server require TLS 1.3.

The test checks the HTTP status and body, the negotiated TLS version, and the
verified chain from the server certificate to the lab root. This is the first
network handshake in the project. It is still a controlled local test, not a
general endpoint checker.

### M2a teach-back

1. What does the verified chain establish, and what does the HTTP response add?
2. Why does the request use `localhost` even though the test dials the local
   test listener directly?
3. Why is the lab CA added to this client's root pool instead of OS trust?
4. Which settings require TLS 1.3, and what test evidence confirms negotiation?

**Review gate:** inspect the small diff and run the focused integration test
before approving M2b.

## M2b: verification errors and request control

**Implemented:** wrong-root and wrong-host HTTPS requests fail with
certificate-verification errors. The tests use `errors.As` to identify the
specific cause and inspect
`tls.CertificateVerificationError.UnverifiedCertificates` to confirm the
peer's presented server certificate is available as diagnostic evidence.
Those certificates are explicitly **unverified**; their presence does not make
them trusted.

The deadline and cancellation tests send requests with contexts to a handler
that waits for the request context to end. They check that a deadline reports
`context.DeadlineExceeded` and explicit cancellation reports
`context.Canceled`. This demonstrates how a request can stop waiting without
confusing that outcome with certificate verification or an HTTP response.
These remain test-only scenarios; there is not yet a reusable endpoint probe.

### M2b teach-back

1. What is the difference between an unverified peer certificate and a
   certificate in a verified chain?
2. Why can `errors.As` still find a certificate-verification error when the
   HTTP client returns a wrapped request error?
3. What differs between a deadline expiring and explicit cancellation?
4. Which facts can be reported when a TLS handshake fails before any HTTP
   response exists?

**Review gate:** inspect the small diff and tests before approving M3a. The
project teaching review will cover the full flow at the end, as requested.

## M3a: mutual TLS

**Implemented:** the lab generator now creates a client certificate signed by
the disposable CA. Its `clientAuth` EKU distinguishes it from the server
certificate; possessing a trusted client certificate authenticates the
connection but does not authorize an application operation.

The successful mTLS test configures the server to require and verify client
certificates against the lab CA, then checks the verified client identity and
the HTTPS response. The missing-client test confirms the TLS handshake is
rejected and the HTTP handler is never called. Both tests use disposable
materials and TLS 1.3. Invalid credentials and application authorization are
left for M3b.

### M3a teach-back

1. What does the server verify about the client certificate, and what does it
   not decide about the client's application permissions?
2. How does `RequireAndVerifyClientCert` differ from merely requesting a
   client certificate?
3. Why is the missing-client rejection a TLS failure rather than an HTTP
   denial?

**Review gate:** inspect the generator change and mTLS tests before approving
M3b. The project teaching review will cover the full flow at the end.

## M3b: invalid clients and authorization enforcement

**Implemented:** mTLS handshake tests reject a client certificate from an
untrusted CA, one with only `serverAuth` EKU, and an expired client
certificate. The HTTP handler is not reached for these failures. A separate
test proves that a trusted client certificate can complete mTLS yet still be
denied a protected HTTP route with `403`; the denial remains enforced on
repeated requests, while the allowed identity receives the protected
response.

The allowlist in this test fixture compares the client certificate's Common
Name solely to keep this exercise small. It is not a production authorization
scheme. The important boundary is that TLS verifies the client credential,
then the application applies a separate permission decision.

### M3b teach-back

1. Which invalid credentials fail during TLS, and why is there no HTTP status
   for those requests?
2. How can a client be authenticated successfully but receive HTTP `403`?
3. What behavior does the repeated-denial check protect against?
4. Why is the fixture's Common Name allowlist not a complete production
   authorization design?

**Review gate:** inspect the invalid-client and authorization tests before
approving M4. The project teaching review will cover the full flow at the end.

## M4: strict endpoint YAML profiles

**Implemented:** `internal/profile` decodes one YAML document with unknown
fields rejected, then validates every endpoint and reports all errors at once.
A profile names the dialed `address` separately from the verified
`server_name`. It must name a CA file (`trust.ca_file`) as its only roots;
the operating system trust store is not accepted, and verification can never
be disabled. Durations must be strings,
so a bare `5` cannot silently mean five nanoseconds. Relative paths resolve
from the profile's directory, which makes a profile behave the same from any
working directory. `tlswatch validate` also loads the referenced trust and
client material, but it never opens a connection.

The project's first external dependency, `go.yaml.in/yaml/v3`, is the
maintained successor of `gopkg.in/yaml.v3`. The standard library has no YAML
decoder.

### M4 teach-back

1. Why is silently ignoring an unknown field dangerous in a security profile?
2. Why are `address` and `server_name` separate fields?
3. What could go wrong if relative paths resolved from the working directory?
4. Which mistakes does `validate` catch, and which can only `check` reveal?

## M5: observation, policy, and JSON reports

**Implemented:** `tlswatch check` runs each endpoint through three packages.
`internal/probe` records evidence: TLS version, cipher suite, the verified
chain, an optional HTTP status from the same connection, or a failure stage
and kind with any unverified peer certificates. `internal/policy` turns that
evidence into `pass`, `fail`, or `skip` findings: server verification, minimum
TLS version, minimum remaining validity across the chain, and expected HTTP
status. `internal/report` writes a versioned JSON report that keeps decisions
next to the raw observation. Exit codes separate policy failure (`1`) from an
inability to run (`2`). CI uploads `go test -json` output and a lab report as
workflow artifacts.

A notable observation: in TLS 1.3 the client can finish its handshake before
the server rejects a missing client certificate. The rejection usually
arrives as an alert on the first read and appears as an `http` stage
`tls_alert`. However, the server's close can race the request and turn the
alert into a TCP reset. This was seen on Windows during development. The
probe therefore records whether the server requested a client certificate and
whether one was presented, which is reliable evidence regardless of how the
rejection surfaces. The verified server identity is still recorded. Evidence
that a certificate expires soon is likewise clean TLS evidence; only the
policy turns it into a failure.

### M5 teach-back

1. Why do policy tests use constructed observations instead of real servers?
2. Why is `skip` not counted as a pass?
3. Why can a missing client certificate surface after the handshake in TLS
   1.3, and why does the probe record request/presentation evidence instead
   of relying on the alert?
4. Why is an unreachable endpoint exit code `1` while a missing CA file is
   `2`?
5. Why check the earliest expiry in the chain rather than only the leaf?

**Review gate:** inspect the profile schema, CLI, and CI artifacts before
approving M6. The project teaching review will cover the full flow at the end.

## M6: certificate rotation

**Implemented:** in-process TLS tests cover leaf renewal under an unchanged CA
and CA rollover with explicit overlapping trust. The renewal test verifies
that both observations succeed, the leaf fingerprint changes, and the root
fingerprint remains the same. The rollover test verifies the old CA before
rotation, both roots during the transition, and only the new root afterward;
once the old root is pruned, the new certificate verifies and the old one is
rejected.

This is deterministic local evidence, not a command that rotates production
certificates or a test of a remote service.

### M6 teach-back

1. Why does a renewed leaf need a new fingerprint while still chaining to the
   same root?
2. Why should a CA rollover temporarily trust both roots?
3. What test proves that removing the old root has taken effect?

**Review gate:** inspect the rotation sequence and tests before approving M7.
The project teaching review will cover the full flow at the end.

## M7: SQLite history and drift

**Implemented:** `check -db FILE` stores each run and complete endpoint result
in SQLite with one transaction. `history -db FILE` displays the newest checks,
with endpoint and limit filters. There is no database side effect unless
`-db` is supplied.

When recording a run, the report adds drift for each verified observation by
comparing the leaf SHA-256 fingerprint and negotiated TLS version to the
latest earlier verified observation with the same endpoint name, address, and
server name. A failed check is stored but does not become the next baseline.
No prior verified observation means `drift` is absent; a present object with
no changes means both fields were compared and stayed the same. The report
schema is version 2. Database writes for a run are atomic; JSON report writing
happens afterward, so history remains available even if report output fails.

### M7 teach-back

1. Why should an unverified or failed handshake not replace the drift baseline?
2. How is a stable comparison distinguished from a first observation?
3. Why is drift limited to the certificate fingerprint and TLS version here?
4. What does the transaction guarantee if saving one endpoint result fails?

**Review gate:** inspect the persistence and drift behavior before approving
M8. The project teaching review will cover the full flow at the end.

## M8: bounded continuous checks

**Implemented:** `watch -profiles FILE -runs N` reuses the normal check path,
including policy evaluation and optional SQLite history. It prepares the
profile once, starts the first check immediately, waits a fixed interval after
each completed check, and never overlaps cycles. A required run count from
1 through 1,000 and an interval from 1 second through 1 hour (default 1
minute) make the work finite. Policy failures are accumulated while later
runs continue; configuration and database errors stop the command.

The cancellation test stops the watch after one completed run and proves it
does not begin another cycle. Cancellation during an active check reaches
probe contexts, and that cycle's canceled results are recorded before exit.
This is a finite CLI invocation, not a background daemon or a scheduler.

### M8 teach-back

1. Why does the first check run immediately rather than wait for the interval?
2. How does a fixed delay prevent overlapping checks when one run is slow?
3. Why continue after a policy failure but stop on a database error?
4. What is persisted if cancellation happens during an active cycle?

**Review gate:** inspect the finite bounds, cancellation behavior, and history
integration before approving M9. The project teaching review will cover the
full flow at the end.

## M9: loopback read-only history API

**Implemented:** `serve-history -db FILE` opens an existing supported database
without migration or write permission, then serves a versioned HTTP API bound
only to a literal IPv4 or IPv6 loopback address. `GET /api/v1/history` uses
filter-bound keyset cursors; `GET /api/v1/healthz` reports only readiness.
Handlers, the read-only history interface, and the listener lifecycle are
separate so a later transport can reuse the API contract without making this
local command remotely accessible.

The API rejects other methods, unexpected query parameters, duplicate query
values, nonlocal Host headers, and malformed cursors. It sets no CORS policy,
does not expose database errors, and shuts down gracefully on cancellation.
Tests confirm missing databases are not created, unsupported schemas are not
migrated, and write operations fail on the API's database connection.

### M9 teach-back

1. Why should an API read-only guarantee be enforced by SQLite as well as by
   the HTTP routes?
2. How does keyset pagination avoid offset drift when new checks arrive?
3. Why is the loopback listener restricted to literal IP addresses?
4. How can the handler be reused for a future remote deployment without
   weakening this command's local-only security boundary?

## M10: multi-tier chains, key anatomy, and `labserver`

**Implemented:** the lab is now a three-tier PKI. The root (`pathLen 1`) signs
an intermediate (`pathLen 0`), which signs the server and client leaves. Only
the root is a trust anchor; peers must send the intermediate. Fixtures show
two ways a chain to a trusted root can still be invalid: a CA below a
`pathLen 0` intermediate, and a leaf outside its issuer's name constraints.

Each certificate summary now separates *which certificate* (`sha256` of the
whole DER) from *which key* (`spki_sha256` of the SubjectPublicKeyInfo). It
records the key algorithm and size, the issuer's signature algorithm, CA and
path-length constraints, key usages, and the SKID/AKID pair that links a
certificate to its issuer's key. `peer_certificates_count` and
`sent_by_peer` expose what the server actually sent, as distinct from the
path the client built.

Policy can restrict key algorithms and RSA size on non-root certificates,
require that the server send every intermediate, and pin SPKI hashes. Drift
adds `leaf_spki_sha256` and `issuer_sha256`, so a history shows whether a
renewal rotated the key. `labserver` makes these scenarios interactive: it
serves whatever chain file it is given, optionally requires mTLS, and reloads
rotated files without restarting.

### M10 teach-back

1. Why can a browser accept a server whose intermediate is missing while a Go
   client trusting the same root rejects it?
2. What does a changing `sha256` with an unchanged `spki_sha256` tell you about
   how a certificate was renewed?
3. Why does adding the intermediate to your own `ca_file` hide, rather than
   fix, a server that sends only its leaf?
4. Why are root certificates excluded from the key-algorithm and RSA-size
   rules, but not from SPKI pinning?

## M11: negotiated handshake posture and phase timings

**Implemented:** endpoint profiles can offer ALPN protocols; observations
record the selected ALPN, named key-exchange group, whether the TLS session was
resumed, and DNS, connect, handshake, and HTTP first-response-byte timings. By
default each check uses a fresh handshake; `resume_sessions: true` enables a
bounded per-endpoint cache for `watch`. A resumed session uses cached chain
evidence, so it cannot reveal a server certificate rotation or prove which
intermediates were sent on the new connection. The standard dialer's DNS lookup
is traced separately; connect time is the rest of the dial and can include
multiple address attempts under the existing endpoint timeout. TLS 1.3 tickets
arrive after the handshake and are processed when an HTTP response is read.

Policy can require an ALPN value, restrict negotiated cipher suites, require
forward secrecy, and cap handshake duration. TLS 1.3 requires an observed
key-exchange group and TLS 1.2 requires an ECDHE/DHE suite to satisfy the
forward-secrecy rule; static RSA key transport does not. Handshake timing
retains fractional milliseconds for comparisons with duration thresholds.
The sent-intermediates rule fails if a session resumes because that handshake
does not supply the evidence required by the rule.
Because the probe's in-place HTTP request is HTTP/1.1 only, it records a
protocol failure instead of sending HTTP/1.1 after negotiating another ALPN.
`http_ms` stops at the first response byte, before the remaining headers or
response body are read.

History schema 3 compares cipher-suite, ALPN, and key-exchange-group changes.
New columns distinguish a recorded empty ALPN/group from older rows where the
field was never recorded; report schema 4 exposes the additional evidence and
the OpenAPI contract is updated. Tests exercise protocol negotiation,
resumption, phase timing, policy results, and history migration.

### M11 teach-back

1. Why are DNS lookup and TCP connection timed separately, and what can still
   make the resulting measurements vary between checks?
2. How does ALPN prevent a client from speaking a different application
   protocol than the server expects?
3. Why does the probe reject an HTTP/1.1 request after negotiating `h2`?
4. Which TLS 1.2 cipher-suite families provide forward secrecy, and why is
   that property not inferred merely from the certificate's public key?
5. Why does the history schema preserve the distinction between an empty
   negotiated value and evidence absent from an older database?
6. Why can a resumed session hide a rotated certificate, and why is
   resumption disabled by default?

## M12: bounded multi-handshake audit

**Implemented:** `tlswatch audit` runs a fixed TLS protocol-floor, CBC-suite,
missing/unmatched-SNI, and session-resumption sequence against exactly one
literal loopback IP. The profile timeout bounds the complete audit; a verified
baseline is required before further probes run. It cannot resolve hostnames or
connect to remote hosts.

The SNI probes intentionally omit hostname matching so a default certificate
can be observed, but still verify the chain against the profile's explicit CA
roots. A presented certificate is evidence of fallback, not an accepted
identity. Only an explicit `unrecognized_name` alert counts as a strict-SNI
rejection; other errors are inconclusive. The weak-cipher probe offers two
TLS 1.2 CBC suites and is not a full cipher inventory. Session resumption is
observational and requires an HTTP request in the profile to consume TLS 1.3
session tickets; profiles that exclude HTTP/1.1 skip that request to avoid
speaking an incompatible application protocol.

The audit has a separate JSON schema and does not write SQLite history. A
policy finding can pass, fail, or be inconclusive; missing evidence must not be
mistaken for a successful rejection.

### M12 teach-back

1. Why does a successful baseline matter before interpreting a failed
   downgrade or SNI handshake?
2. Why does the SNI probe bypass hostname matching but still verify the chain?
3. What can and cannot be concluded when the server rejects the offered CBC
   suites?
4. Why is an unclassified connection error inconclusive instead of a pass?
5. Why does the audit need an HTTP response to observe TLS 1.3 resumption?

## M13: revocation and transparency

The verified leaf provides issuer URLs, Must-Staple, and embedded SCT metadata.
An OCSP response is useful only after checking its signature, issuer and leaf
identity, delegated responder authorization, and freshness. A signed but
expired response is not a current good result. Active OCSP/CRL checks are
opt-in, limited to literal loopback URLs, and bounded by the endpoint timeout.
Must-Staple is not enforced automatically. Embedded SCTs are counted without
verifying log signatures or inclusion.

### M13 teach-back

1. Why does a signed OCSP response still need issuer, serial, responder, and
   freshness checks?
2. Why does a missing or unknown revocation result not prove a certificate is
   good?
3. What privacy and availability trade-offs distinguish stapling from an
   active lookup?
4. Why do an SCT's presence and timestamp not prove CT inclusion?
5. Why can't a resumed session establish that the current handshake supplied
   a staple?

**Review gate:** inspect the M13 evidence and tests before approving M14.

## M14: DNS fan-out and STARTTLS

`resolve: all` resolves once, then checks every unique IP serially under one
timeout while still verifying the configured `server_name`. Each replica is
independently evaluated, compared for consistent negotiated TLS and chain
evidence, and retained in reports. When SQLite history is enabled, changes to
an address's TLS/certificate evidence or to the replica set fail the
consistency rule. Fan-out uses new sessions so one IP's tickets cannot mask
another IP's live certificate.

The PostgreSQL adapter sends the fixed SSLRequest and requires `S`. SMTP
requires the greeting, EHLO response, and STARTTLS response. IMAP requires
`* OK` and a matching tagged `a001 OK`. A refusal or malformed response stops
before TLS; successful exchanges pass the same normal chain verification.

### M14 teach-back

1. Why preserve `server_name` while connecting directly to each resolved IP?
2. Why should every IP share one overall timeout rather than receive a fresh
   full timeout?
3. What kinds of divergence are reported across replicas, and what baseline
   does SQLite need to detect a change over time?
4. How does a STARTTLS-stripping response differ from a failed certificate
   verification?
5. Why does each fan-out connection need a fresh TLS session?

**Review gate:** inspect the M14 implementation and local listener tests
before approving M15. Complete the end-of-project teaching review after M20.

## M15: offline artifact inspection and report diffing

`tlswatch inspect` works only on local PEM/DER inputs. Certificate summaries
include SANs, EKUs, public-key/SPKI fingerprints, and remaining validity. The
bundle checks require a non-CA leaf first, followed by CA certificates whose
issuer names and signatures link; AKI/SKI is compared when both IDs exist.
These checks do not build a trust path to an explicit root, so
`trust_verified` remains false. CSR signatures are checked independently.

When a private key is supplied inline or through `-key`, TLS Watch marshals
only the public component and compares that to the leaf or CSR public key.
Reports contain algorithm, size, and an SPKI fingerprint, never key bytes.
Encrypted keys are rejected instead of prompting or silently skipping
verification.

`tlswatch diff` compares check decisions and verified evidence, including
replica IPs. It treats pass-to-fail as a regression and fail-to-pass as a
recovery; certificate rotations and negotiated TLS changes are separately
reported as changes, not automatically treated as regressions. SQLite
snapshots are opened read-only. Exit code `1` gates a regression, while
malformed files, bad run IDs, or I/O errors return `2`.

### M15 teach-back

1. What does a matching leaf signature chain establish, and why does offline
   inspection still report `trust_verified: false`?
2. Why does comparing a private key's public component avoid exposing the
   private key while still detecting a key/certificate mismatch?
3. If a certificate fingerprint changes but its SPKI fingerprint does not,
   what likely happened? What if both fingerprints change?
4. Why should a certificate rotation or TLS parameter shift be shown even
   when it is not automatically classified as a regression?
5. What ordering and cryptographic checks distinguish a valid leaf-first
   bundle from an arbitrary collection of certificates?

**Review gate:** inspect the artifact-inspection and report-diff tests, and
answer these questions before advancing. Complete the end-of-project teaching
review after M20.

## M16: SPIFFE workload identity and X.509-SVIDs

The probe records URI SANs as certificate evidence, then checks either an
exact SPIFFE ID or an exact trust-domain host after the certificate chain has
been verified against the profile's explicit CA. URI-only certificates have
no DNS name for Go's built-in TLS client verifier, so SPIFFE profiles use an
explicit `x509.Certificate.Verify` in `VerifyConnection` with server-auth
usage and the same configured roots. An optional SNI override remains subject
to DNS SAN verification; an SNI name does not replace the required SPIFFE
identity.

An identity mismatch is distinct from a chain-validation failure: the
observation retains its verified TLS chain and identity evidence, but stops
before HTTP and fails the SPIFFE policy finding. Its HTTP finding is skipped,
and history does not use it as the next verified baseline. The generated
server SVID intentionally has a URI SAN without DNS/IP SANs; the client SVID
has client-auth usage and is exercised through mTLS. Neither successful TLS
authentication nor a matched workload identity authorizes an application
operation.

Report schema 7 includes certificate `uri_sans` and
`tls.spiffe_identity`. Profile and probe tests cover exact identity and trust
domain matches, suffix-lookalike rejection, URI-only chain validation, DNS
SNI override checks, untrusted chains, and no HTTP request after mismatch.
The lab generator and history tests verify SVID files and baseline behavior.

### M16 teach-back

1. Why does a URI SAN match not replace certificate-chain validation?
2. Why does SPIFFE trust-domain matching compare the parsed trust-domain host
   rather than use a raw string prefix?
3. If `server_name` is supplied with a SPIFFE profile, what two identities
   must the server certificate satisfy?
4. Why is `http_status` skipped rather than passed when identity verification
   stops the probe?
5. Why must an identity-mismatched but chain-verified observation not become
   the TLS drift baseline?
6. What does presenting a client SVID prove, and why is application
   authorization still a separate decision?

**Review gate:** inspect the custom verifier path and focused mTLS tests, and
answer these questions before approving M17. Complete the end-of-project
teaching review after M20.

## M17: post-quantum readiness

The `pq_preferred` profile mode offers hybrid `X25519MLKEM768` as well as
classical groups; `classical` excludes hybrid groups. Hybrid preference can
fall back to classical, so a separate policy is needed to require hybrid
negotiation. A failed handshake retains its socket-byte counts for diagnosis.
The verified-chain and peer-chain byte sizes sum certificate DER payloads;
they are not the encrypted TLS Certificate-message size. Resumption can
reuse a verified chain without sending certificates again.

### M17 teach-back

1. Why does offering a hybrid group not prove the peer negotiated one?
2. How can comparing hybrid and classical failures help diagnose a middlebox?
3. Why can socket-byte counts differ from the sum of DER certificate sizes?
4. Why does a resumed session omit the peer-chain byte count?

## M18: bounded concurrency and CI reports

`check` and finite `watch` default to one endpoint worker; `-concurrency` can
raise the bound to 32. The worker pool passes the check context to each probe
and stores every completed result at its input index, so endpoint ordering is
stable regardless of completion order. SQLite recording happens once after
the ordered cycle results are collected, preserving the existing atomic
per-run transaction.

JUnit XML represents each endpoint as one testcase and failed policy findings
as testcase failures. SARIF 2.1.0 emits failed policy findings and associates
them with endpoint logical locations. OpenMetrics exports endpoint pass state,
earliest verified certificate expiry, and handshake durations, with separate
address labels for DNS replicas. The additional writers use the same
temporary-file-and-rename strategy as JSON. None changes the versioned JSON
report schema.

### M18 teach-back

1. Why should a worker pool be bounded instead of launching one goroutine per
   endpoint?
2. How can concurrent completion still produce deterministic report and
   history ordering?
3. Why is the parent context passed to each worker's probe?
4. What information does each new report format preserve, and which details
   are intentionally specific to its consumer?
5. Why does one SQLite transaction per completed check cycle matter when
   probes run concurrently?
6. Why do the new report formats not require a JSON schema-version increment?

**Review gate:** inspect concurrency and serializer tests. Complete the
end-of-project teaching review after M20.

## M19: continuous monitoring and transition alerts

`monitor` is unbounded, unlike finite `watch`. It checks immediately and
waits a jittered interval after each completed cycle, so cycles do not overlap.
It reloads profile and credential files between cycles; Unix SIGHUP requests a
reload without waiting for the timer. Failed reloads are reported while the
last working targets remain active. Interrupted cycles do not become history.

History schema 4 stores pending webhook events independently of retained runs.
The history run, transition detection, outbox inserts, and per-profile
retention commit together. The first observation is a baseline; only a later
decision transition or new drift queues an event. Webhook delivery signs the
exact JSON bytes with HMAC-SHA256 and uses stable event IDs. Failures leave
events pending; monitoring continues and retries delivery with bounded backoff.
Up to 32 queued events are attempted per cycle, stopping on the first failure,
so outages can still grow the outbox.
Delivery is at least once, so receivers must verify signatures and deduplicate.
Retention can remove older drift baselines and does not compact the database.

### M19 teach-back

1. Why should finite `watch` remain distinct from supervised `monitor`?
2. How do jitter and non-overlapping cycles affect a fleet of monitors?
3. Why is a failed credential reload not allowed to replace a working target?
4. Why must the run, transition event, and retention be transactional?
5. Why can a signed event still be delivered twice, and how should a receiver
   prevent replay from becoming duplicate work?
6. What happens to monitoring when a webhook remains unavailable?

**Review gate:** review the outbox, retention, rotation, and delivery tests.

## M20: remote mTLS and history explorer

`serve-history` remains loopback-only and unauthenticated. `serve-remote`
separately requires TLS 1.3, a server certificate, and a client certificate
verified against explicit roots. Any client authenticated by those roots has
the same read-only access; mTLS alone is not granular authorization. Both
listeners expose the same-origin, read-only explorer and history API.

### M20 teach-back

1. Why does the local API remain loopback-only even though a remote mode exists?
2. What does mTLS authenticate, and what access control does it not provide?
3. Why does a remote listener validate its expected host and certificate?
4. Why should browser-rendered certificate names be treated as untrusted text?

## End-of-project teaching review (M0–M20)

Use this review after the milestone teach-backs to connect the complete system:

1. Trace one check from strict profile parsing through verified observation,
   independent policy evaluation, reporting, and optional history storage.
2. Explain why an explicit trust root, certificate-chain verification, endpoint
   identity, and application authorization are separate decisions.
3. Choose an example where a policy finding must be `skip`, not `pass`, and
   explain what evidence is missing.
4. Compare a local lab test with a live endpoint check: what does each establish,
   and what safety limits apply to audit, DNS fan-out, and revocation lookups?
5. Explain how schema versions, transactional history, and drift records preserve
   meaning across upgrades and repeated checks.
6. Describe the security boundary of the history service: what loopback-only
   access provides, what mTLS adds, and what it still does not authorize.
