# Milestone guide

## Scope and setup

**M1 implements a disposable root CA and localhost server certificate
generator, with real tests and CI configuration. M2a adds a test-only verified
HTTPS request. M3a adds test-only mutual TLS. M4 adds strict endpoint YAML
profiles, and M5 adds the `tlswatch check` probe, separate policy evaluation,
and JSON reports. M6 exercises certificate rotation, M7 adds local SQLite
history and drift, M8 adds bounded repeated checks, M9 adds a loopback-only,
read-only history API, M10 adds a three-tier lab PKI, X.509 key anatomy, chain
policy rules, and the runnable `labserver`, M11 adds handshake negotiation
evidence, timing, and policy, and M12 adds a bounded loopback-only TLS posture
audit.** M0 foundations are retained. Remote API access and an always-on
monitoring service are not implemented.
See the root [README](../README.md#setup) for cross-platform setup and module
inspection commands. Go 1.27.0 is the baseline; install its latest stable patch
or a newer supported stable release.

The planned tool actively observes TLS/mTLS endpoints, then applies policy
separately. A verified TLS server identity does not establish application
success or authorization. Start with a native Windows/Linux/macOS CLI and a
reproducible Go-generated HTTPS/TLS 1.3 lab; profiles can also allow TLS 1.2.

## Release checkpoints

M0 through M12 are implemented.

| Release | Small checkpoints |
| --- | --- |
| v0.1 | **M0:** foundations (this checkpoint). **M1:** smallest CA/server certificate Go generator. **M2a:** one verified HTTPS request. **M2b:** failures, `UnverifiedCertificates`, deadlines, and cancellation. **M3a:** successful mTLS and missing-client rejection. **M3b:** invalid clients, authorization, and enforcement regression. |
| v0.2 | **M4:** strict endpoint YAML profiles. **M5:** policy and JSON reports with GitHub Actions artifacts. |
| v0.3 | **M6:** rotation. **M7:** SQLite, history, and drift. |
| v0.4 | **M8:** bounded continuous checks. **M9:** loopback read-only history API. |
| v0.5 | **M10:** multi-tier PKI chains, X.509 key anatomy, and `labserver`. **M11:** ALPN, named groups, session resumption, phase timings, and handshake policy. **M12:** bounded multi-handshake audit (loopback only). |
| v0.6 | **M13:** OCSP, CRL metadata, and Certificate Transparency. **M14:** multi-IP DNS and STARTTLS adapters. **M15:** offline certificate/CSR inspection and report diffing. |

SPIFFE and deliberate post-quantum testing are optional later work; see the
[future roadmap](roadmap.md) for planned M13–M20 directions. This roadmap does
not authorize starting the next milestone.

At every checkpoint, review the small diff, inspect runnable evidence once code
exists, and answer the teach-back questions in [learning notes](learning-notes.md).
Pause for review before advancing; each approval applies only to the next small
checkpoint. M0 evidence was module/documentation inspection; M1 through M12
have runnable tests.

## Testing and CI

Real Go tests and [GitHub Actions CI](../.github/workflows/ci.yml) are present
from M1. CI checks gofmt, build, vet, and tests on Windows/Linux/macOS.
Use native Go test output and `go test -json` first.
Since M5, each CI run also uploads `go test -json` output and a JSON report
produced against in-process lab endpoints as the `tlswatch-<os>` artifact.
JUnit is optional future XML report interoperability, not a Java dependency
or a replacement Go test framework.

## M2 and M3 evidence

`TestVerifiedHTTPSRequest` generates disposable certificates in a temporary
directory, starts an in-process HTTPS server with the generated server
certificate, and makes a request for `localhost` using a client that trusts
only the generated CA. It checks the HTTP response, TLS 1.3 negotiation, and
the verified two-certificate chain.

M2b adds wrong-root and wrong-host requests. They assert the specific
verification errors and inspect `tls.CertificateVerificationError`'s
`UnverifiedCertificates` to confirm which peer certificate failed validation.
Separate requests use a deadline or explicit cancellation while the local
handler waits, and check the returned context error. These are test scenarios,
not a reusable endpoint probe.

M3a extends the lab with a client-auth certificate. Its test-only HTTPS server
requires and verifies that certificate against the explicit lab CA. One test
checks the verified client identity; another confirms that a client without a
certificate receives a TLS rejection before the HTTP handler runs. These tests
establish client authentication, not application authorization.

M3b verifies that an untrusted issuer, server-only EKU, and expired client
certificate are rejected during the TLS handshake. It also exercises a
test-only allowlist: an authenticated client with the allowed identity can
access a protected route, while a different, CA-trusted client receives HTTP
403 on repeated attempts. The simple Common Name policy is only a learning
fixture, not a production authorization design. Authentication failures and
HTTP authorization denials remain distinct outcomes.

M1 provides a small runnable command and real tests of certificate properties,
including server SAN names, explicit serverAuth EKU, and CA signing. Teach SAN and trust
through M1/M2; teach mTLS, client EKU, and authorization through M3. Introduce
advanced chains, ALPN, and fingerprints only when an implemented scenario needs
them.

## M4 and M5 evidence

M4's `internal/profile` tests accept a complete profile, apply defaults, and
resolve relative paths from the profile's directory. Table tests reject
unknown fields, duplicate keys, multiple documents, bare-integer durations,
an empty, missing, or system-store (`system_roots`) trust setting, malformed
addresses, and invalid policy
values. They also confirm that all endpoint errors are reported together.
`tlswatch validate` is shown to load material without opening a connection.

M5's probe tests observe in-process servers: a verified TLS 1.3 handshake with
HTTP status, negotiated TLS 1.2, unknown authority with unverified
certificates, hostname mismatch, an expired certificate, successful mTLS,
post-handshake rejection of a missing client certificate (with
request/presentation evidence), connection refusal,
timeout, and cancellation. Policy tests use constructed observations only, so
pass/fail logic is tested apart from networking. CLI tests check exit codes,
stdout/stderr separation, and the JSON report. See
[profiles and reports](profiles.md) for the schema.

## M6 and M7 evidence

M6 uses only in-process TLS servers and disposable certificates. A renewed
leaf remains trusted under the same CA while its fingerprint changes. The CA
rollover sequence begins with the old root, temporarily trusts both roots while
the server moves to the new CA, then removes the old root and confirms the new
certificate still verifies while the old one no longer does.

M7's SQLite store records each endpoint result and its observation in a
transaction. Persistence is opt-in with `check -db FILE`; `history -db FILE`
shows recent results, optionally filtered by endpoint and limited to 1,000
rows. A report compares verified observations with the latest prior verified
observation for the same endpoint name, address, and server name. It reports
leaf-certificate SHA-256 and negotiated TLS-version changes. Failed checks do
not replace the comparison baseline. An empty change list means the fields
were compared and unchanged; no `drift` object means no verified baseline was
available. JSON report schema version 2 adds this optional field.

## M8 evidence

`tlswatch watch` loads and prepares the profile once, runs the first complete
check immediately, then waits the configured fixed delay after each completed
run. It never overlaps cycles and requires a finite `-runs` count from 1 to
1,000. The interval defaults to one minute and is bounded from one second to
one hour. SQLite persistence is optional; when enabled, every cycle is stored
as an independent check run and receives the same drift comparison as `check`.

Policy failures do not prevent later cycles, but any failed cycle makes the
final exit code `1`. Configuration or database errors stop the watch with exit
code `2`. Cancellation during the wait prevents another cycle; cancellation
during a check cancels its probes, records their outcomes, and then stops.

## M9 evidence

`tlswatch serve-history -db FILE` opens an existing supported SQLite database
in read-only mode and serves a versioned JSON API. It defaults to
`127.0.0.1:8080` and refuses hostnames or non-loopback listen addresses.
`GET /api/v1/history` returns endpoint-check records with exact filters and
bounded cursor pagination; `GET /api/v1/healthz` exposes only API readiness.
Other methods are rejected. The API handler is separate from the listener and
storage implementation so a future, separately secured remote mode can reuse
the contract without making the M9 CLI remotely accessible.

The API tests cover pagination, filter-bound cursors, methods, error responses,
host validation, cancellation, and read-only database behavior. The
[OpenAPI specification](openapi.yaml) and [API guide](history-api.md) document
the client contract.

## M10 evidence

`labcerts` now writes a root (`pathLen 1`), an intermediate (`pathLen 0`), and
server/client leaves signed by the intermediate, as leaf-only and leaf+chain
files. Its tests verify the constraints and the SKID/AKID linkage, that a leaf
without its intermediate fails with an unknown authority, and that the
`fixtures/` chains fail for the documented reasons (`TooManyIntermediates`,
`CANotAuthorizedForThisName`). `internal/testpki` builds the same shapes in
memory with RSA, ECDSA P-256/P-384, and Ed25519 keys.

Probe tests confirm each certificate's anatomy (`spki_sha256`, key algorithm,
size and curve, signature algorithm, CA flag, path length, key usages, key
identifiers), `peer_certificates_count`, and `sent_by_peer`, including the
case where a locally trusted intermediate masks a server that sends only its
leaf. Path-length and name-constraint violations get their own failure kinds.
Policy tests cover `allowed_public_key_algorithms`, `min_rsa_bits`,
`require_sent_intermediates`, and `pinned_spki_sha256`, all scoped to non-root
certificates except the pin. History schema 2 adds SPKI and issuer drift; a
migration test upgrades a schema 1 database and proves that its old baselines
cause no false drift, while the read-only API still opens schema 1. Report
schema version 3 records these changes.

`labserver` tests serve a full chain and a leaf-only chain, require mTLS when
`-client-ca` is set, enforce TLS version bounds, reload a rotated certificate
without restarting, keep the last good pair after a broken reload, refuse
non-loopback listeners, and shut down cleanly. See the
[lab guide](../lab/README.md#m10-multi-tier-chains-key-anatomy-and-labserver).

## M11 evidence

The probe offers configured ALPN protocols and records the negotiated protocol,
key-exchange group, session-resumption result, and DNS/connect/handshake/HTTP
phase timings. DNS lookup time is traced during the standard dial; connect
time is the remaining dial time and may include multiple connection attempts.
The HTTP timing ends at the first response byte; when a peer selects a
non-HTTP/1.1 ALPN protocol, the probe does not send an incompatible HTTP/1.1
request. Resumption is opt-in: resumed sessions reuse cached certificate
evidence and cannot show a new certificate or prove intermediate transmission.
The sent-intermediates rule fails when this evidence is unavailable.

Profiles can require one ALPN protocol, restrict cipher suites, require forward
secrecy, and cap handshake duration. The forward-secrecy rule requires an
observed key-exchange group for TLS 1.3 and an ECDHE/DHE cipher suite for
TLS 1.2, rejecting static key transport. History
schema 3 records cipher-suite, ALPN, and key-exchange-group drift, preserving
empty negotiated values separately from data not present in pre-M11 rows.
Report schema 4 and the OpenAPI contract include the new evidence. Tests cover
ALPN negotiation, session resumption, separate DNS/connect timing, policy
outcomes, and migration from earlier history schemas. The history API omits
`did_resume` for observations recorded before that evidence existed.

## M12 evidence

`tlswatch audit -profiles FILE` accepts exactly one endpoint whose address is a
literal loopback IP. It does not resolve hostnames or connect to non-loopback
targets. One profile timeout bounds the entire audit. A verified baseline is
required before the additional probes run.

The audit tests a TLS version immediately below the configured minimum, offers
two TLS 1.2 CBC suites, and tries both missing and unmatched SNI. TLS-chain
verification remains enabled for SNI probes, but hostname matching is omitted
so the audit can observe and fingerprint a default certificate without
trusting its name. Successful fallback handshakes fail the strict-SNI rule;
only an explicit `unrecognized_name` alert confirms rejection. Other errors
are inconclusive rather than being treated as a pass. Session resumption is
observed with two HTTP requests when the profile includes an HTTP check and
offers HTTP/1.1 (or omits ALPN); TLS 1.3 tickets are delivered after the
handshake. A successful fresh second handshake is reported as observed but
does not mean resumption was available.

Audit reports use their own `schema_version: 1`; they are distinct from check
reports and are not written to SQLite history. A failed posture rule exits 1;
inconclusive required probes exit 2. See the [audit instructions](../lab/README.md#m12-bounded-local-tls-posture-audit).

**M0 to M12 are implemented.** The deferred project teaching review is recorded
in [learning notes](learning-notes.md).
