# Disposable certificate lab (M1 through M20)

M1 implements **certificate generation only**, using Go's standard library.
M2a adds a test-only HTTPS server and verified request using the generated
certificates. M2b tests verification failures, peer-certificate diagnostics,
deadlines, and cancellation. M3a adds a disposable client-auth certificate and
test-only mTLS. M3b tests invalid client credentials and separates TLS
authentication from application authorization. M4 and M5 add the `tlswatch`
CLI. M10 adds an intermediate CA (a three-tier root → intermediate → leaf
hierarchy), invalid-chain fixtures, and the runnable `labserver` command.
M11 adds handshake negotiation and timing evidence, policy, and history drift;
M12 adds a bounded active audit restricted to a literal loopback IP;
the lab's `ca.pem`, `client-chain.pem`, and `client-key.pem` are referenced by
[`examples/lab.yaml`](../examples/lab.yaml). See the milestone sections below.
M16 adds URI-only SPIFFE SVIDs and an mTLS profile example; M17 compares hybrid
and classical key exchange. M18 adds concurrent checking and CI report
exporters; M19 adds supervised monitoring and signed transition notifications.
M20 uses the disposable server and client credentials for an mTLS history
listener.

## Generate

From the repository root, using a supported Go 1.27 toolchain or newer:

```text
go run ./cmd/labcerts
```

This command works in PowerShell on Windows and shells on Linux/macOS. It
creates a **new** `lab/generated/` directory containing:

| File | Purpose |
| --- | --- |
| `ca.pem` | Self-signed disposable root CA certificate; the only explicit trust anchor. |
| `ca-key.pem` | Root CA private key; can sign intermediates, so keep private. |
| `intermediate.pem` | Intermediate CA signed by the root; signs the server and client. |
| `intermediate-key.pem` | Intermediate CA private key; keep private. |
| `server.pem` | Server leaf only, for localhost server authentication. Serving it alone is the classic "missing intermediate" mistake. |
| `server-chain.pem` | Server leaf followed by the intermediate; what a server should send. |
| `server-key.pem` | Matching server private key; keep private. |
| `client.pem` | Client leaf only, for client authentication. |
| `client-chain.pem` | Client leaf followed by the intermediate; what an mTLS client should send. |
| `client-key.pem` | Matching client private key; keep private. |
| `spiffe-server.pem` | URI-only SPIFFE server SVID (no DNS or IP SAN). |
| `spiffe-server-chain.pem` | SPIFFE server SVID followed by the intermediate. |
| `spiffe-server-key.pem` | Matching SPIFFE server private key; keep private. |
| `spiffe-client.pem` | Client-auth SVID with a SPIFFE URI SAN. |
| `spiffe-client-chain.pem` | SPIFFE client SVID followed by the intermediate. |
| `spiffe-client-key.pem` | Matching SPIFFE client private key; keep private. |
| `fixtures/` | Deliberately invalid chains that verifiers must reject (see M10). |

Expected success output begins with `Created disposable root CA, intermediate
CA, localhost server, client, SPIFFE SVIDs, and invalid-chain fixture
certificates in` and
includes a reminder not to install the CA into
OS trust or commit keys. A repeat invocation fails with `existing paths are
refused`, exits nonzero, and leaves existing files unchanged. Even an empty
output directory is refused; do not create it in advance.

To choose a different **new** directory, use `-out`, for example:

```text
go run ./cmd/labcerts -out "lab/generated/second run"
go run ./cmd/labcerts -h
```

The nested example remains under the ignored directory. A custom path outside
`lab/generated/` is **not automatically protected by this repository's ignore
rules**. Prefer a private directory outside the checkout, or explicitly review
its ignore status. No overwrite flag exists. On generation/write failure the
error identifies the directory, which may contain incomplete material; inspect
and remove that exact disposable output before retrying.

## What the certificates establish

All key pairs are independently generated ECDSA P-256 keys using
`crypto/rand`. Serials are random, positive, and at most 128 bits. The root and
intermediate are valid for 24 hours; the leaves are valid for 12 hours. All
certificates start five minutes before generation to allow small clock
differences. They are deliberately disposable, not production credentials.

The root is a CA with certificate-signing usage and `pathLen 1`: it may sign
one level of intermediate CA. The intermediate is a CA with `pathLen 0`: it may
sign leaves but no further CAs. Each CA has a Subject Key Identifier, and each
child carries the matching Authority Key Identifier, which is how verifiers
link a certificate to its issuer's key. The server is not a CA, has digital
signature usage, and has only **serverAuth EKU**. Its **SANs** are the DNS name
`localhost` and IP addresses `127.0.0.1` and `::1`. The client is not a CA and
has only **clientAuth EKU**. A Common Name is merely a label here, not the
hostname verification mechanism or an authorization policy.

A caller must trust this root explicitly, then verify the requested hostname
and certificate usage. The intermediate is **not** a trust anchor: the peer
must send it. The tests construct an `x509.CertPool`, add `ca.pem`, pass the
intermediate as an untrusted intermediate, and use `x509.Certificate.Verify`; network tests also verify HTTPS and mTLS
handshakes. They prove rejection for a different root or hostname, wrong
certificate usage, missing client certificate, or invalid time. These tests do
not implement application authorization.

## Evidence and CI

Run from the repository root:

```text
go test -count=1 -v ./...
go test -count=1 -json ./...
go build ./...
go vet ./...
```

Expected evidence: passing tests for CA/server/client properties and matching
keys, localhost/loopback verification, negative verification cases, fresh
random material, verified mTLS and missing-client rejection, request deadlines
and cancellation, output errors, unchanged files after overwrite refusal, and
the compiled CLI's default/custom output and exit behavior. Tests use
disposable temporary directories and do not install trust or print private
keys.

[GitHub Actions](../.github/workflows/ci.yml) checks formatting, build, vet, and
tests on Windows, Linux, and macOS with the latest Go 1.27 patch. Actions are
pinned to reviewed official commit revisions, repository access is read-only,
checkout credentials are not persisted, and dependency caching is disabled.
The workflow uses the checked-in `go.sum` and uploads the Go test JSON event
stream for 14 days; lab private keys are not written to the artifact directory.
Native Go output and JSON remain primary; check reports also support JUnit,
SARIF, and OpenMetrics. Local checks do not imply that a remote Actions run
has executed.

## Private keys and cleanup

Never commit or upload generated private keys, and **never install this lab CA
into OS trust**. The output directory requests mode `0700` and private keys
`0600`; on Unix these restrict access to the owner (a umask may restrict further).
**Windows does not enforce these Unix mode bits as private ACLs.** Use a
directory whose inherited Windows ACL grants access only to intended users;
this generator does not modify ACLs. Inspect access before storing sensitive
material on shared machines. PEM keys are unencrypted.

For the default output only, inspect the exact directory before removing it:

PowerShell (Windows):

```powershell
Get-ChildItem -LiteralPath .\lab\generated
Remove-Item -LiteralPath .\lab\generated -Recurse
```

Linux/macOS:

```sh
ls -la -- ./lab/generated
rm -r -- ./lab/generated
```

For a custom output, inspect and remove only that specific directory, never
the repository or a broad parent. Regeneration creates new keys and a new root;
old server certificates will not be trusted by the new root.

## Review before M2a

Explain why a CA signature alone does not establish hostname validity, why SAN
and serverAuth EKU matter, and why explicit lab trust must not become global
trust. See [learning notes](../docs/learning-notes.md). Pause at M1; the next
approved exercise was one verified HTTPS request, not mTLS.

## M2a: verified HTTPS request

Run the integration test from the repository root:

```text
go test -count=1 -v ./cmd/labcerts -run '^TestVerifiedHTTPSRequest$'
```

The test generates keys and certificates inside a temporary directory, starts
a local HTTPS server with the generated server certificate, then requests
`https://localhost` using a client whose root pool contains only the generated
CA. It verifies the HTTP response, negotiated TLS 1.3, and the server-to-root
verified chain. The test dials the in-process listener directly while retaining
`localhost` as the request hostname, so the certificate's DNS SAN is verified
without relying on machine DNS or proxies. Temporary files are cleaned up by
the test; no files are written to `lab/generated/`.

This proves one verified local HTTPS exchange. It does not provide a reusable
endpoint checker.

## M2b: verification failures and request control

Run the failure and request-control tests from the repository root:

```text
go test -count=1 -v ./cmd/labcerts -run '^(TestHTTPSVerificationFailures|TestHTTPSRequestDeadline|TestHTTPSRequestCancellation)$'
```

The verification tests make requests with an unrelated root and an incorrect
hostname. Each request must fail, and the tests check the specific error type
plus the server certificate reported in
`tls.CertificateVerificationError.UnverifiedCertificates`. This field
contains peer-provided certificates that did not verify; it is diagnostic
evidence, not a trusted chain.

The deadline and cancellation tests use a handler that waits for the request
context to end. A timed-out context returns `context.DeadlineExceeded`; an
explicitly canceled context returns `context.Canceled`. All certificates and
network listeners are temporary test resources. This milestone still does not
provide a reusable endpoint checker.

## M3a: mutual TLS

Run the mTLS tests from the repository root:

```text
go test -count=1 -v ./cmd/labcerts -run '^TestMTLS'
```

The lab generator creates a client certificate with `clientAuth` EKU and its
matching private key. The server trusts the lab CA and requires a verified
client certificate. The successful test checks the server-observed client
identity and verified HTTPS response. The missing-client test expects a TLS
certificate-required rejection and confirms the HTTP handler is not reached.
This proves client authentication only; authorization and invalid-client
scenarios are covered by M3b.

## M3b: invalid clients and authorization enforcement

Run the M3b tests from the repository root:

```text
go test -count=1 -v ./cmd/labcerts -run '^(TestMTLSRejectsInvalidClientCertificates|TestMTLSAuthorizationEnforcement)$'
```

The invalid-client test presents certificates that are untrusted, have only
`serverAuth` EKU, or are expired. Each fails before the HTTP handler runs. The
authorization test then uses valid mTLS for both identities: the allowed
client gets the protected response, while a different trusted client gets
HTTP `403` on repeated requests without receiving the protected body. The
fixture's Common Name allowlist is intentionally simple and must not be copied
as a production authorization policy.

## M4/M5: profiles against lab material

After generating fresh output, validate the example lab profile offline:

```text
go run ./cmd/tlswatch validate -profiles examples/lab.yaml
```

A `lab/generated/` directory created before M3a has no client certificate, so
validation reports a missing `client.pem` with exit code `2`; output created
before M10 has no `client-chain.pem`. Delete and regenerate it using the
[cleanup steps](#private-keys-and-cleanup). The end-to-end lab checks also run
as tests:

```text
go test -count=1 -v ./cmd/tlswatch ./internal/...
```

To run `check` against a live server, use `labserver` as described in M10.

## M10: multi-tier chains, key anatomy, and `labserver`

### Invalid-chain fixtures

`labcerts` writes two deliberately broken chains into `fixtures/`. Both chain
up to the real lab root, so the root is not the problem; the constraints are.

| File | What is wrong | Go verifier reason / TLS Watch kind |
| --- | --- | --- |
| `pathlen-chain.pem` + `pathlen-key.pem` | A sub-CA was signed by the `pathLen 0` intermediate, then signed the leaf. | `x509.TooManyIntermediates` / `path_length_exceeded` |
| `name-constrained-chain.pem` + `name-constrained-key.pem` | The issuing intermediate's critical name constraint permits only `lab.test`, but the leaf is for `localhost`. | `x509.CANotAuthorizedForThisName` / `name_constraint_violation` |

### Run the lab server

`labserver` serves a chain file over HTTPS on a **literal loopback IP only**
(the default is `127.0.0.1:8443`; `localhost` and `0.0.0.0` are refused). It
answers `GET /healthz` with `200 ok`. Press Ctrl+C to shut it down gracefully.

```text
go run ./cmd/labserver -h
go run ./cmd/labserver                                     # serves server-chain.pem
go run ./cmd/labserver -client-ca lab/generated/ca.pem     # also requires mTLS
go run ./cmd/labserver -min-tls 1.2 -max-tls 1.2           # TLS 1.2 only
```

In a second terminal, check it with the example profile (which expects mTLS):

```text
go run ./cmd/tlswatch check -profiles examples/lab.yaml -report lab/generated/report.json
```

The startup line reports how many certificates it is serving, for example
`"CN=TLS Watch localhost lab server" with 2 certificate(s)`.

### Scenario: the missing intermediate

Restart the server with the leaf only:

```text
go run ./cmd/labserver -cert lab/generated/server.pem -client-ca lab/generated/ca.pem
```

`tlswatch check` now fails at the handshake with `unknown_authority`: Go's
client trusts only `ca.pem` and does not fetch missing intermediates, so it
cannot build a path from the leaf to the root. Browsers sometimes hide this
mistake by caching intermediates or following AIA URLs, which is why it often
reaches production.

If you "fix" it on the client by adding `intermediate.pem` to the `ca_file`,
verification succeeds but the intermediate becomes a local trust anchor. The
report shows `peer_certificates_count: 1` and `sent_by_peer: false` on the
intermediate, and `require_sent_intermediates: true` (set in the example
profile) fails the `sent_intermediates` rule so the server misconfiguration
remains visible.

### Scenario: live rotation

`labserver` re-reads the certificate and key when either file's modification
time or size changes, checked on each new handshake. Generate a second lab
into a new directory and copy its server chain and key over the served files
(also copy that lab's `ca.pem`, or the client will reject the new chain). The
next check reports drift: `leaf_certificate_sha256` and `leaf_spki_sha256`
both change for a new key; a renewal that reused the key would change only the
first. If a reload fails—for example, the key no longer matches the
certificate mid-copy—the server logs `keeping current certificate` and keeps
serving the last good pair.

### Key anatomy in reports

Every certificate summary now includes `spki_sha256`, `public_key_algorithm`,
`public_key_size`, `public_key_curve` (ECDSA), `signature_algorithm`, `is_ca`,
`max_path_len`, `key_usage`, `ext_key_usage`, `subject_key_id`, and
`authority_key_id`. Verified-chain entries also record `sent_by_peer`. The
tests that prove this run with:

```text
go test -count=1 -v ./internal/probe -run "Chain|KeyAlgorithms|MissingIntermediate"
go test -count=1 -v ./cmd/labserver ./cmd/labcerts
```

## M11: negotiated handshake posture and timings

The lab server advertises `http/1.1`, which the example profile offers and
requires. A `check` report records the selected ALPN, named key-exchange group,
session-resumption status, and separate DNS, connect, handshake, and HTTP
first-response-byte timings. The policy also restricts cipher suites, requires
forward secrecy, and sets a handshake-time ceiling. The lab tests use an
in-process TLS server that negotiates `h2` to prove ALPN observation and that
the probe does not send its HTTP/1.1 request after selecting another protocol.

The example defaults to fresh handshakes to detect certificate rotation and
enforce sent intermediates. To observe resumption, create a copy of the
profile in the `examples` directory, set `resume_sessions: true` on the
endpoint, and remove `require_sent_intermediates` from its policy. Then run:

```text
go run ./cmd/tlswatch watch -profiles examples/lab-resume.yaml -runs 3 -interval 1s -db tlswatch.db
go run ./cmd/tlswatch serve-history -db tlswatch.db
```

With the history API running, open
`http://127.0.0.1:8080/api/v1/history?endpoint=lab-mtls&limit=3` and inspect
`items[].observation.tls.did_resume` (newest first). The `history` command
shows a summary and drift, not this raw field. Later checks may resume a
session and report a cached chain rather than the server's current certificate;
resumption depends on the server issuing and accepting tickets. The
sent-intermediates rule fails for resumed sessions because the current
handshake cannot establish that evidence.

History schema 3 reports drift in cipher suite, ALPN, and key-exchange group
alongside certificate and TLS-version changes. `http_ms` stops at the first
response byte; it does not include reading the remaining headers or body. The
probe does not implement HTTP/2 or gRPC request framing.

## M12: bounded local TLS posture audit

With the M10 lab server running, use the example profile:

```text
go run ./cmd/tlswatch audit -profiles examples/lab.yaml -report audit.json
```

`audit` accepts exactly one endpoint and refuses hostnames or non-loopback
addresses before connecting. Its fixed probe sequence shares the endpoint's
profile timeout and stops when the normal verified baseline fails. The audit
does not enumerate remote hosts or arbitrary cipher suites.

The default `labserver` intentionally allows TLS 1.2, while the example
profile requires TLS 1.3, so the protocol-floor finding should report that
TLS 1.2 is accepted below policy. The missing/unmatched SNI checks should
capture the lab's default certificate rather than mistake certificate
verification errors for a server rejection. The weak-cipher check offers only
two TLS 1.2 CBC suites; whether either can be negotiated is reported as
evidence. The resumption observation uses the profile's client certificate
and HTTP request to receive TLS 1.3 tickets and check a second handshake.
If the profile does not offer HTTP/1.1, the audit skips its HTTP-based
resumption check rather than sending an incompatible request.

Audit report `schema_version: 1` is separate from the check-report and history
schemas. Each posture rule reports `pass`, `fail`, or `inconclusive`; an
inconclusive network or verification error is not treated as rejection. Session
resumption is reported as observed evidence, not a policy requirement.

## M13: local revocation and transparency evidence

Run the M13 lab evidence without a live CA or public network:

```text
go test -count=1 -v ./internal/probe -run 'TestStapleEvidence|TestLeafLifecycleMetadata|TestActiveRevocation|TestCRLVerificationAndScope'
go test -count=1 -v ./internal/policy -run TestLifecyclePolicy
```

The tests create disposable leaf certificates, signed OCSP staples, and a
loopback responder for OCSP and CRLs. The ordinary lab server has no staple
by default. A `check` against it therefore reports no staple; requiring one
will fail. Use `revocation.mode: ocsp` or `crl` only with a certificate whose
first matching URL points to a literal loopback IP. See the
[profile reference](../docs/profiles.md#revocation-and-transparency-m13) for
validation, limits, and the difference between embedded SCT metadata and
verified transparency.

## M14: DNS fan-out and STARTTLS adapters

The automated lab tests use fake DNS answers for two local loopback listeners
and in-process SMTP, IMAP, and PostgreSQL listeners. They verify the original
`server_name` on each IP, retain a certificate result per replica, detect
replica mismatch and per-IP history drift, complete TLS handshakes after each
protocol upgrade, and fail a server that rejects SMTP STARTTLS.

```text
go test -count=1 -v ./internal/probe -run 'TestRunFansOut|TestRunReplicaFanout|TestRunAllResolution|TestRunStartTLS|TestRunDetectsSMTP'
go test -count=1 -v ./internal/probe/starttls
go test -count=1 -v ./internal/history -run TestRecordReportsPerReplicaDrift
```

In a profile, set `resolve: all` to fan out a DNS endpoint or choose
`starttls: postgres`, `starttls: smtp`, or `starttls: imap`. Do not combine
`starttls` with an HTTP request; the adapters observe the TLS handshake only.
Fan-out is sequential and shares the normal endpoint timeout; its maximum DNS
answer is 32 addresses. See the [M14 profile reference](../docs/profiles.md#dns-fan-out-and-starttls-m14).

## M15: offline artifact inspection and report diffing

Inspect the generated chain and matching key without connecting to a server:

```text
go run ./cmd/tlswatch inspect -key lab/generated/server-key.pem lab/generated/server-chain.pem
go run ./cmd/tlswatch inspect -format json lab/generated/server.pem
```

Inspection reports certificate validity and leaf-first issuer links, but does
not verify trust against the generated CA. Key output is restricted to public
metadata and an SPKI fingerprint. Compare two check reports with
`tlswatch diff before.json after.json`, or compare stored checks using
`tlswatch diff -db tlswatch.db -from RUN_ID -to RUN_ID`. The diff returns exit
code `1` for regressions and reports rotations and TLS parameter shifts
separately.

## M16: SPIFFE workload identity

After generating fresh lab material, start the server with its URI-only SVID
and require a client SVID signed by the disposable CA:

```text
go run ./cmd/labserver -cert lab/generated/spiffe-server-chain.pem -key lab/generated/spiffe-server-key.pem -client-ca lab/generated/ca.pem
```

In another terminal, validate and run the checked-in profile:

```text
go run ./cmd/tlswatch validate -profiles examples/spiffe.yaml
go run ./cmd/tlswatch check -profiles examples/spiffe.yaml
```

The profile sets `spiffe_id` and omits `server_name`; the custom verifier still
checks the certificate chain against `ca.pem`, validity, server-auth usage,
and constraints, then matches the URI SAN before making the HTTP request.
`min_remaining_validity: 15m` demonstrates an SVID renewal window. The client
certificate uses the generated client SVID chain/key. To test an SNI override,
use a certificate containing both the SPIFFE URI SAN and the matching DNS SAN,
then configure `spiffe_trust_domain` plus that DNS `server_name`. The generated
URI-only SVID deliberately cannot satisfy the optional DNS check.

Focused automated coverage:

```text
go test -count=1 -v ./internal/spiffe ./internal/profile ./internal/probe ./internal/policy ./internal/history ./cmd/labcerts
```

The tests also prove that an identity mismatch sends no HTTP request, an
untrusted URI-bearing certificate is rejected, and an identity failure does
not replace the verified history baseline.

## M17: post-quantum readiness

The focused tests compare hybrid-preferred and classical-only negotiation
against in-process TLS servers, exercise fallback to a classical server, and
check chain-size and hybrid-key-exchange policies. They use no external
services:

```text
go test -count=1 -v ./internal/probe -run 'TestKeyExchangeModesAndHandshakeSizes|TestPQPreferredFallsBackToClassicalServer'
go test -count=1 -v ./internal/policy -run TestPQAndChainSizePolicy
go test -count=1 -v ./internal/profile -run TestPQConfigurationValidation
```

In a local copy of `examples/lab.yaml`, use `key_exchange: pq_preferred` to
offer a hybrid group and `policy.require_pq_key_exchange: true` to fail unless
a recognized hybrid group was negotiated. `policy.max_chain_bytes` limits the
verified-chain DER size, including the trusted root. These are separate
concerns: preference can fall back to classical, while a failed handshake
retains socket-byte evidence. See the [M17 profile reference](../docs/profiles.md#post-quantum-readiness-m17).

## M18: concurrent checks and CI reports

The CLI remains sequential by default. To run up to four endpoints at once
while writing all report formats:

```text
go run ./cmd/tlswatch check -profiles examples/lab.yaml -concurrency 4 -report report.json -junit report.xml -sarif report.sarif -metrics metrics.txt
```

The result ordering remains the same as the profile ordering, even when
endpoints finish at different times. Concurrency is limited to 32; finite
`watch` uses the same worker pool for each cycle. JUnit has one test case per
endpoint, SARIF reports failed policy findings, and OpenMetrics includes
endpoint status plus available verified-chain expiry and handshake timing
evidence. Each output file is written atomically. Focused tests run with:

```text
go test -count=1 -v ./internal/runner ./internal/report ./cmd/tlswatch
```

## M19: continuous monitoring

With the lab server running, start a foreground monitor:

```text
go run ./cmd/tlswatch monitor -profiles examples/lab.yaml -db tlswatch.db -interval 1m -max-runs 100 -retain-days 7
```

Ctrl+C stops it; on Unix a supervisor can also use SIGTERM to stop and SIGHUP
to reload files. Every platform reloads files between cycles. Unlike `watch`,
this command keeps running until stopped or an operational error occurs.
The [monitor guide](../docs/profiles.md#continuous-monitoring-m19) explains
jitter, retention, the optional signed webhook, retries, and secret handling.

The focused tests use disposable local TLS and HTTP servers:

```text
go test -count=1 -v ./internal/history ./internal/monitor ./cmd/tlswatch -run 'TestMonitor|TestWebhook'
```

## M20: remote mTLS history and explorer

Use only a complete generated lab set and the loopback lab. The generator
refuses to overwrite existing output; see the inspection and cleanup steps
above before refreshing old material. Start the local server with its default
certificate and require a client certificate:

```text
go run ./cmd/labserver -client-ca lab/generated/ca.pem
```

In another terminal, create history from the lab profile. In a third, expose
that existing database through the TLS 1.3 mTLS listener on a separate local
port:

```text
go run ./cmd/tlswatch check -profiles examples/lab.yaml -db tlswatch.db
go run ./cmd/tlswatch serve-remote -db tlswatch.db -listen 127.0.0.1:9443 -host localhost -server-cert lab/generated/server-chain.pem -server-key lab/generated/server-key.pem -client-ca lab/generated/ca.pem
```

Open `https://localhost:9443/explorer` in a browser configured to trust the
lab CA and present `client-chain.pem` with `client-key.pem`, or query the API
with:

```text
curl --cacert lab/generated/ca.pem --cert lab/generated/client-chain.pem --key lab/generated/client-key.pem https://localhost:9443/api/v1/history
```

On PowerShell, invoke `curl.exe` to avoid its `curl` alias. This listener is
for local demonstration only; every client trusted by the configured CA gets
the same read-only access. The
[history API guide](../docs/history-api.md#remote-mtls-and-explorer-m20)
covers listener limits and deployment considerations.
