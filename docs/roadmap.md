# Future Roadmap: Deep TLS Introspection & Posture (M10–M20)

## Purpose and guiding principles

Milestones **M0 through M9 (`v0.1`–`v0.4`)** established TLS Watch's core foundation: disposable lab PKI (`cmd/labcerts`), strict YAML endpoint profiles (`internal/profile`), active TLS/mTLS probing (`internal/probe`), decoupled policy evaluation (`internal/policy`), atomic versioned JSON reports (`internal/report`), SQLite persistence with baseline drift (`internal/history`), bounded continuous checks (`watch`), and a loopback read-only API (`internal/historyapi`).

This document charts a concrete future roadmap (**M10 through M20**, `v0.5`–`v1.0`) to evolve TLS Watch into a surgical, high-signal TLS introspection and regression tool. Because TLS has a wide surface area, each milestone below includes:

1. **TLS domain concept** — plain-English explanation of what the protocol mechanism is and what goes wrong in real systems.
2. **Observation (`internal/probe`)** — new raw evidence to record without making pass/fail judgments.
3. **Policy & profile (`internal/policy`, `internal/profile`)** — optional rules operators can enforce on that evidence.
4. **Lab & test evidence (`internal/testpki`, `cmd/labcerts`)** — how to reproduce every scenario offline in Go tests before touching live networks.

All future work preserves TLS Watch's foundational invariants:

- **Observation versus policy:** probes record objective evidence; policy evaluates constructed observations without opening connections.
- **TLS authentication versus application authorization:** proving peer identity never implies application-layer permission.
- **Explicit trust without silent fallbacks:** all server chains are verified against trust anchors explicitly configured in the profile. SPIFFE URI-only profiles use a custom verifier because Go requires a DNS name for its built-in TLS client verifier; this verifier still checks the chain, server-auth usage, validity, constraints, and any configured DNS override.
- **Lab-first reproducibility:** every new failure mode or protocol feature is paired with deterministic, disposable local fixtures.

---

## Roadmap overview

| Release | Theme | Milestones |
| --- | --- | --- |
| **v0.5** | Deep Handshake & Chain Anatomy | **M10:** Intermediate CAs, full X.509 key/extension anatomy, and `labserver`. **M11:** ALPN, key-exchange curves, cipher posture, and phase timings. **M12:** Multi-handshake posture auditing (downgrade, SNI, resumption). |
| **v0.6** | Revocation, Transparency & Multi-Protocol | **M13:** OCSP stapling, CRL/AIA inspection, and Certificate Transparency (SCTs). **M14:** Multi-IP DNS fan-out and STARTTLS protocols (SMTP, Postgres, IMAP). **M15:** Offline certificate/CSR inspection (`inspect`) and report diffing (`diff`). |
| **v0.7** | Workload Identity & Post-Quantum TLS | **M16:** SPIFFE / X.509-SVID URI SANs and mTLS trust-domain verification. **M17:** Post-quantum hybrid key exchange (`X25519MLKEM768`) and handshake size budgets. |
| **v0.8** | CI/CD & Fleet Operations | **M18:** Bounded concurrent probing and JUnit XML / SARIF / OpenMetrics outputs. **M19:** Scheduled monitoring daemon, retention, and state-transition webhooks. |
| **v1.0** | Authenticated Remote Service & Explorer | **M20:** mTLS-secured remote history API (`serve-remote`) and terminal/web timeline UI. |

---

## Phase 1 (`v0.5`): Deep Handshake & Chain Anatomy

### M10: Multi-tier PKI chains, X.509 key anatomy, and runnable `labserver`

**Status: implemented.** See the [lab guide](../lab/README.md#m10-multi-tier-chains-key-anatomy-and-labserver) and [M10 evidence](README.md#m10-evidence).

#### Domain concept
In production, Root CAs stay offline and sign **Intermediate CAs**, which in turn sign server leaf certificates (`Root -> Intermediate -> Leaf`). One of the most common TLS outages happens when a server presents *only* its leaf certificate and forgets to bundle the intermediate certificate. Desktop browsers often mask this bug by downloading the missing intermediate out-of-band (AIA fetching), whereas Go services, CLI tools, and strict API clients immediately fail with `unknown_authority`.

Additionally, two valid certificates can have drastically different cryptographic hygiene: an aging RSA-2048 key reused across every renewal versus fresh ECDSA P-256 or Ed25519 keys, or missing KeyUsage/ExtendedKeyUsage constraints.

#### What to build
- **Lab (`cmd/labcerts`, `cmd/labserver`, `internal/testpki`):**
  - Generate a 3-tier chain (`ca.pem` root, `intermediate.pem`, `server.pem` leaf, `server-chain.pem` bundle) plus fixtures for missing intermediates, `pathLenConstraint` violations, and X.509 Name Constraints.
  - Add a small runnable `cmd/labserver` binary (supporting TLS 1.2/1.3, optional mTLS, and chain reload) so users can interactively run `tlswatch check` and `tlswatch watch` without relying solely on `go test`.
- **Observation (`internal/probe`):**
  - Record both `peer_certificates_count` (what the server actually sent on the wire) and `verified_chain` (the path built to the root).
  - Enrich `probe.Certificate` with:
    - `public_key_algorithm` (`ECDSA`, `RSA`, `Ed25519`) and `public_key_size` / curve (`P-256`, `P-384`, `2048`, `4096`)
    - `signature_algorithm` (e.g., `ECDSA-SHA256`, `SHA256-RSA`)
    - `spki_sha256` (SHA-256 of the Subject Public Key Info — stays identical if a renewal reuses the same private key, and changes when keys are rotated)
    - `is_ca`, `key_usage`, `ext_key_usage`, `subject_key_id`, and `authority_key_id`
- **Policy & drift (`internal/policy`, `internal/history`):**
  - Policy rules: `allowed_public_key_algorithms`, `min_rsa_bits`, `require_sent_intermediates` (fails if a multi-tier leaf relies on luck or local caches instead of sending its intermediate), and `pinned_spki_sha256`.
  - Drift tracking: record `leaf_spki_sha256` and `issuer_sha256` alongside `leaf_certificate_sha256`—allowing operators to see at a glance whether a cert renewal rotated the private key or reused it.

---

### M11: ALPN, key-exchange curves, session resumption, and phase timings

**Status: implemented.** See the [M11 evidence](README.md#m11-evidence) and
[profile reference](profiles.md).

#### Domain concept
During the TLS handshake, client and server negotiate much more than `"1.2"` or `"1.3"`:
- **ALPN (Application-Layer Protocol Negotiation):** agrees during the TLS handshake whether the connection will speak HTTP/2 (`h2`), HTTP/1.1 (`http/1.1`), or gRPC (`h2`), avoiding extra round-trips. Misconfigured proxies frequently break gRPC or HTTP/2 by failing to negotiate `h2`.
- **Key Exchange / Named Groups (`CurveID`):** determines ephemeral forward secrecy (such as `X25519` or `P-256`).
- **Phase Latency:** knowing a check took `450ms` is ambiguous; splitting `dns_ms`, `connect_ms`, `handshake_ms`, and `http_ms` helps distinguish network routing delays from CPU-heavy TLS handshakes or slow backend handlers.

#### What to build
- **Observation (`internal/probe`):**
  - Extend `TLSState` with `alpn` (`state.NegotiatedProtocol`), `key_exchange_group` (`state.CurveID.String()`), and `did_resume` (`state.DidResume`).
  - Add `Timings` (`dns_ms`, `connect_ms`, `handshake_ms`, `http_ms`) to `Observation`.
- **Profile & policy (`internal/profile`, `internal/policy`):**
  - Allow profiles to configure client-offered `alpn` protocols (e.g., `["h2", "http/1.1"]`).
  - Add policy rules: `expected_alpn`, `allowed_cipher_suites`, `require_forward_secrecy` (crucial when TLS 1.2 is permitted, rejecting static RSA key transport), and `max_handshake_duration`.
  - Extend SQLite drift comparisons to detect changes in `cipher_suite`, `alpn`, and `key_exchange_group`.

---

### M12: Active multi-handshake posture auditing (`tlswatch audit`)

**Status: implemented with a loopback-only safety boundary.** The audit accepts
one endpoint with a literal loopback IP, uses one profile timeout for its
complete bounded probe sequence, and stops if the verified baseline fails.
See the [M12 evidence](README.md#m12-evidence) and
[lab guide](../lab/README.md#m12-bounded-local-tls-posture-audit).

#### Domain concept
A single `tlswatch check` handshake proves what a modern client negotiates *by preference* (usually TLS 1.3 with strong defaults). It **cannot** reveal what the server still *permits* if a misconfigured or downgraded client connects. A server that negotiates TLS 1.3 today might still silently accept deprecated TLS 1.0/1.1, weak TLS 1.2 CBC ciphers, or serve an internal certificate when SNI (Server Name Indication) is omitted.

#### What to build
- **Probe matrix (`internal/audit`):** the fixed sequence tests one version
  below `policy.min_tls_version`, offers two TLS 1.2 CBC suites, tries missing
  and unmatched SNI, and makes two HTTP requests with a shared session cache
  when the profile has an HTTP check. It requires the profile's explicit CA
  file for baseline and chain-only SNI verification. It does not probe arbitrary
  hosts, enumerate all cipher suites, or change profile settings.
- **Policy evidence:** `reject_below_min_tls_version`,
  `reject_weak_tls12_ciphers`, and `require_strict_sni` report pass, fail, or
  inconclusive. An inconclusive network or verification error is never a
  successful rejection. A default certificate presented without matching SNI
  is fingerprinted as evidence. Session resumption is observational rather
  than a pass/fail security requirement.

---

## Phase 2 (`v0.6`): Revocation, Transparency & Multi-Protocol Introspection

### M13: OCSP stapling, CRL metadata, and Certificate Transparency (SCTs)

**Status: implemented with a loopback-only active lookup boundary.** See
[M13 evidence](README.md#m13-evidence) and the
[profile reference](profiles.md#revocation-and-transparency-m13).

#### Domain concept
Expiration (`not_after`) only catches old certificates; it does not catch a certificate whose private key was leaked yesterday. Two ecosystems govern certificate lifecycle integrity:
- **Revocation (OCSP & CRLs):** Certificate Authorities publish revocation status via **CRLs** (downloadable lists of revoked serials) and **OCSP** (per-certificate signed responses). Because querying a CA live during a browser connection hurts privacy and availability, servers use **OCSP Stapling**: the server periodically fetches a signed OCSP response from its CA and "staples" it directly into the TLS handshake. Some certificates include the X.509 **Must-Staple** (`status_request`) extension requiring a valid staple.
- **Certificate Transparency (CT / SCTs):** SCTs are signed promises by CT logs to incorporate a certificate or precertificate. This milestone only parses embedded SCTs; it does not verify signatures, promises, or inclusion.

#### What to build
- **Passive handshake inspection first (zero extra network connections):**
  - Inspect `tls.ConnectionState.OCSPResponse` in `internal/probe`: record whether an OCSP staple was presented, its status (`good`, `revoked`, `unknown`), `produced_at`, `this_update`, `next_update`, and remaining staple validity.
  - Extract X.509 AIA `ocsp_servers`, `crl_distribution_points`, Must-Staple extension presence, and embedded SCT count/timestamps from the leaf certificate.
- **Optional active revocation check:**
  - Opt-in profile setting (`revocation.mode: passive | ocsp | crl`) bounded by the endpoint timeout, never enabled implicitly. Active lookup uses only the first URL and requires a literal loopback host; redirects and proxies are disabled.
- **Lab (`internal/testpki`):**
  - In-process OCSP response signer producing valid `good`, `revoked`, and expired staples attached to test `tls.Certificate.OCSPStaple` fixtures.
- **Policy (`internal/policy`):**
  - `require_ocsp_staple`, `min_ocsp_remaining_validity`, `forbid_revoked_status`, and `min_sct_count`. Must-Staple is recorded but not enforced automatically, and SCT count does not establish CT compliance.

---

### M14: Multi-IP DNS fan-out and STARTTLS protocol adapters

**Status: implemented.** See [M14 evidence](README.md#m14-evidence) and the
[profile reference](profiles.md#dns-fan-out-and-starttls-m14).

#### Domain concept
Two blind spots limit HTTP-only single-socket checkers in real infrastructure:
1. **Load-balancer / DNS round-robin split-brain:** `api.example.com` often resolves to multiple IPv4 (`A`) and IPv6 (`AAAA`) addresses behind DNS or anycast. If 3 out of 4 nodes rotated their certificate and 1 node failed rotation, single-connection checks pass 75% of the time and flap mysteriously.
2. **Non-HTTP & STARTTLS protocols:** PostgreSQL, MySQL, SMTP, IMAP, and LDAP rely heavily on TLS/mTLS, often starting over a cleartext TCP socket and exchanging a brief framing handshake (`STARTTLS` or Postgres `SSLRequest`) before upgrading the socket to TLS.

#### What to build
- **DNS multi-target fan-out (`internal/probe`):**
  - Optional `resolve: all` (or `ip_family: ipv4 | ipv6 | both`) in endpoint profiles: resolve `address` once, then probe *every* returned IP individually while verifying the same `server_name`, reporting per-IP observations and failing policy if any replica drifts or serves an expired chain.
- **STARTTLS framing (`internal/probe/starttls`):**
  - Clean pre-handshake upgraders over the dialed `net.Conn` before wrapping with `tls.Client`:
    - `postgres` (8-byte `SSLRequest` packet -> `'S'` byte)
    - `smtp` (`220` banner -> `EHLO` -> `STARTTLS` -> `220`)
    - `imap` (`* OK` banner -> `a001 STARTTLS` -> `a001 OK`)
- **Lab:**
  - Minimal in-process Postgres `SSLRequest` and SMTP `STARTTLS` test listeners verifying both successful TLS upgrades and cleartext `STARTTLS`-stripping detection.

---

### M15: Offline artifact inspection (`tlswatch inspect`) and regression diffing (`tlswatch diff`)

**Status: implemented.** See [M15 evidence](README.md#m15-evidence) and the
[CLI guide](../README.md#inspect-artifacts-and-compare-reports).

#### Domain concept
Operators frequently debug certificate incidents *before* deploying files to a server, or inside CI pipelines reviewing certificate updates and change windows. Reusing TLS Watch's exact certificate-summary and comparison models offline bridges local file hygiene with live network probing.

#### Implemented behavior
- **`tlswatch inspect`:**
  - Accepts PEM/DER certificate bundles, supported private keys, and PKCS#10 CSRs. An optional `-key` reads a separate private-key file.
  - Checks leaf-first ordering, issuer names and signatures, CA issuers, AKI/SKI matches when both identifiers are present, SANs, EKUs, certificate validity, CSR signatures, and certificate/request-to-key public-component matches.
  - Emits human summaries or schema-versioned JSON; private-key bytes are never emitted. Inspection is offline and does not establish trust in a root.
- **`tlswatch diff`:**
  - Compares check-report files (`tlswatch diff before.json after.json`) or SQLite snapshots (`tlswatch diff -db tlswatch.db -from 12 -to 15`); history access is read-only.
  - Highlights pass-to-fail regressions, fail-to-pass recoveries, endpoint/replica changes, leaf-certificate rotations, and TLS version, cipher, ALPN, named-group, or resumption shifts.
  - Exit code `0` means no regression, `1` means a regression (or an invalid inspected artifact), and `2` means invalid input or an operational error.

---

## Phase 3 (`v0.7`): Workload Identity & Post-Quantum Readiness

### M16: Workload identity and SPIFFE / X.509-SVID introspection

**Status: implemented.** See the [SPIFFE profile guide](profiles.md#spiffe-workload-identity-m16), [M16 evidence](README.md#m16-evidence), and [SPIFFE lab](../lab/README.md#m16-spiffe-workload-identity).

#### Domain concept
Modern cloud-native and zero-trust platforms (Istio, Envoy, Linkerd, SPIRE) authenticate services using **SPIFFE** (Secure Production Identity Framework for Everyone). Instead of relying on DNS hostnames or IP addresses—which are brittle in dynamic container schedulers—a SPIFFE X.509-SVID encodes a workload's cryptographic identity as a **URI SAN**, such as `spiffe://prod.example.internal/ns/payments/sa/checkout`, signed by a trust-domain bundle and rotated automatically every few hours. Standard hostname-centric TLS checkers reject valid X.509-SVIDs because they intentionally carry no DNS SAN!

#### What to build
- **Observation (`internal/probe`):**
  - Extract `uri_sans` (`c.URIs`) in `probe.Certificate`.
  - Support custom root + peer verification hooks (`tls.Config.VerifyConnection`) when an endpoint profile declares `spiffe` identity verification instead of `server_name` DNS verification—still enforcing full cryptographic chain verification against `trust.ca_file`.
- **Profile & policy (`internal/profile`, `internal/policy`):**
  - Allow mutually clear identity modes: DNS/IP `server_name` (existing) or `spiffe_id` / `spiffe_trust_domain` (with optional SNI override).
  - Policy rules checking exact URI SANs or trust-domain prefixes, plus short-lived SVID rotation windows (e.g., `min_remaining_validity: 15m`).
- **Lab (`cmd/labcerts`):**
  - Disposable X.509-SVID generator producing URI-SAN server and client credentials for end-to-end mTLS SPIFFE lab tests.

---

### M17: Post-Quantum Cryptography (PQC) readiness and handshake budgets

**Status: implemented.** See the [PQC profile guide](profiles.md#post-quantum-readiness-m17).

#### Domain concept
To defend against "harvest now, decrypt later" adversaries, modern TLS stacks (including Go's `crypto/tls`) support hybrid post-quantum key exchange such as **`X25519MLKEM768`** (combining classical `X25519` with NIST ML-KEM-768). While hybrid key exchange works transparently over TLS 1.3 when both peers support it, post-quantum keys, key shares, and future PQ certificates (`ML-DSA`) are significantly larger on the wire. Oversized handshakes or certificate chains can stall behind legacy firewalls, load balancers, or middleboxes that assume a ClientHello or ServerHello fits in a single TCP packet.

#### What to build
- **Observation (`internal/probe`):**
  - Classify negotiated `key_exchange_group` as `post_quantum_hybrid` vs `classical` (e.g., recognizing `X25519MLKEM768`).
  - Record wire-level certificate chain size (`verified_chain_bytes` and `peer_chain_bytes`) via a lightweight counting `net.Conn` wrapper around the handshake (`handshake_rx_bytes`, `handshake_tx_bytes`).
- **Profile & policy (`internal/profile`, `internal/policy`):**
  - Profile option to test classical-only vs PQ-preferred `CurvePreferences` (`X25519MLKEM768`, `X25519`, `P-256`) to diagnose middlebox intolerance ("PQ handshake hangs, classical succeeds").
  - Policy rules: `require_pq_key_exchange` (for internal TLS 1.3 fleet posture) and `max_chain_bytes` (flagging bloated certificate bundles).

---

## Phase 4 (`v0.8`–`v1.0`): CI/CD Ecosystem, Fleet Scale & Remote Service

### M18: Bounded concurrent probing and CI/CD native report formats

**Status: implemented.** See the [M18 evidence](README.md#m18-evidence) and [profile/report reference](profiles.md#bounded-concurrency-and-ci-reports-m18).

#### What to build
- **Bounded concurrency (`cmd/tlswatch`, `internal/runner`):**
  - Add `-concurrency N` (default sequential `1`, maximum `32`) using a context-aware worker pool so profiles with 100–256 endpoints finish in seconds while still producing deterministically ordered JSON reports and atomic SQLite run transactions.
- **Ecosystem report formats (`internal/report`):**
  - Complete the deferred **JUnit XML** output (`-junit FILE`) mentioned in earlier milestones so CI systems render per-endpoint findings natively in pull-request test tabs.
  - Add **SARIF** output (`-sarif FILE`) for GitHub Security / code-scanning integration and **OpenMetrics / Prometheus** text format (`tlswatch_endpoint_pass`, `tlswatch_cert_earliest_expiry_seconds`, `tlswatch_handshake_duration_ms`) for monitoring scrapers.

---

### M19: Continuous monitoring scheduler, retention, and transition alerts

**Status: implemented.** See the [monitor guide](profiles.md#continuous-monitoring-m19) and [M19 evidence](README.md#m19-evidence).

#### What to build
- **Daemon/service mode (`tlswatch monitor`):**
  - Separate from bounded `watch` (which remains strictly finite for CLI scripting), add an explicit `monitor` subcommand designed for supervised background execution (`systemd`, Windows Service, Kubernetes Deployment).
  - Support interval jitter (avoiding thundering herds), graceful `SIGHUP` / signal reload of rotated client certificates and CA bundles, and bounded SQLite retention (`--retain-days` / `--max-runs` pruning).
- **State-transition notifications:**
  - Optional webhook sink firing structured signed JSON payloads strictly on state transitions (`pass -> fail`, `fail -> pass`, or new `drift` changes) to avoid alert fatigue.

---

### M20 (`v1.0`): mTLS-secured remote history API and posture explorer

**Status: implemented.** See the [remote history and explorer guide](history-api.md#remote-mtls-and-explorer-m20).

#### What to build
- **Secured remote listener (`tlswatch serve-remote`):**
  - Fulfill M9's architectural boundary: keep `serve-history` permanently loopback-only and unauthenticated, and introduce a separate `serve-remote` command that reuses `internal/historyapi`'s handler over **TLS 1.3 + mandatory mTLS client verification** (`RequireAndVerifyClientCert` against an explicit client CA bundle). TLS Watch secures its own remote control plane using the exact principles it teaches.
- **Interactive timeline & chain explorer (`tlswatch tui` or embedded read-only UI):**
  - Build a zero-external-service terminal UI or static read-only web view backed by `/api/v1/history` to visualize certificate chains, expiry countdowns, rotation timelines, and drift diffs across endpoints.

---

## Suggested learning & teach-back checkpoints

As you tackle any milestone above, continue the [learning notes](learning-notes.md) workflow—small diffs, runnable lab tests first, and teach-back questions before moving on:

- **After M10–M12 (`v0.5`):**
  1. Why can a browser accept a server whose intermediate CA certificate is missing while a Go service trusting the same Root CA rejects it?
  2. What does a changing certificate `sha256` with an unchanged `spki_sha256` tell you about how a server renewed its certificate?
  3. Why does a single passing TLS 1.3 handshake not prove that TLS 1.0/1.1 or weak ciphers are disabled on that endpoint?
- **After M13–M15 (`v0.6`):**
  1. How does OCSP stapling avoid the privacy and availability pitfalls of live client OCSP lookups?
  2. Why can probing a hostname once succeed while 25% of production traffic to that same hostname fails TLS verification?
  3. What vulnerability occurs if a `STARTTLS` client falls back to plaintext when the upgrade response is tampered with?
- **After M16–M17 (`v0.7`):**
  1. Why do SPIFFE X.509-SVIDs use URI SANs instead of DNS SANs, and why must trust-domain verification still stay strictly enabled?
  2. Why do hybrid post-quantum handshakes (`X25519MLKEM768`) combine a classical curve with ML-KEM rather than switching to ML-KEM alone immediately, and why can handshake byte size suddenly cause timeouts on legacy networks?

---

## Post-M20 Implementation Review (M0–M20)

All packages currently build cleanly, pass `gofmt` and `go vet ./...`, and pass `go test -count=1 ./...`. Track the items below as a punch list before cutting `v1.0`.

### 1. Defects & edge-case bugs

- [x] **Replica drift baseline corruption after transient failures (`M7` / `M14`)** — [`internal/history/store.go`](../internal/history/store.go) (`compareReplicaPrevious`):
  - `compareReplicaPrevious` queries `ORDER BY id DESC LIMIT 1` without requiring verified replica evidence (unlike `comparePrevious`, which filters `AND tls_version <> '' AND leaf_sha256 <> ''`).
  - If Run 1 passes on replicas `A, B`, Run 2 hits a transient DNS error or timeout (`Replicas` empty or `replica.TLS == nil`), and Run 3 recovers with the same IPs and certificates, Run 3 compares against Run 2's empty `old` map, flags every healthy replica as `replica_added`, fails `replica_consistency` (`Decision = fail`), and loses real certificate/TLS drift relative to Run 1. A single-replica transient timeout in Run 2 similarly causes that replica to fail Run 3 as `replica_added`.
  - Also exclude replicas with failed SPIFFE identity (`SPIFFEIdentity != nil && !SPIFFEIdentity.Matched`) when building `old`, matching `verifiedReplicaEvidence`.
- [x] **`tlswatch history` drops TLS columns and replica drift for `resolve: all` (`M7` / `M14`)** — [`cmd/tlswatch/main.go`](../cmd/tlswatch/main.go) (`showHistory`, `historyDrift`):
  - `showHistory` reads only `entry.Result.Observation.TLS` (always `nil` when `Observation.Replicas` is populated), leaving `TLS` and `LEAF SHA-256` blank.
  - `historyDrift` returns `"none"` when `len(drift.Changes) == 0` without checking `drift.Replicas`, causing runs that failed on replica drift to display `DECISION = fail` with `DRIFT = none`.
- [x] **IPv6 HTTP request URL fails on port `443` (`M5` / `M16`)** — [`internal/probe/probe.go`](../internal/probe/probe.go) (`get`):
  - When `e.Address` uses port `443` (e.g., `[::1]:443`) and `host` is an IPv6 literal (`server_name: "::1"`, or SPIFFE mode with `server_name: ""` where `net.SplitHostPort` strips brackets to `"::1"`), `if port != "443"` skips `net.JoinHostPort`, producing `"https://::1/..."` and failing `http.NewRequestWithContext` (`invalid port ":1" after host`). Also handle IPv6 zone IDs (`%`) safely when constructing request URLs/Host headers.
- [x] **SPIFFE ID and trust-domain validation diverges from the SPIFFE spec (`M16`)** — [`internal/spiffe/identity.go`](../internal/spiffe/identity.go):
  - Per the SPIFFE standard (§2.1–2.2), trust domains must be lowercase `[a-z0-9._-]` (underscores allowed; uppercase forbidden) and path segments `[a-zA-Z0-9._-]`.
  - `ValidateTrustDomain` currently allows uppercase `A-Z` (making `Match` case-sensitive for `spiffe_id` vs. case-insensitive via `strings.EqualFold` for `spiffe_trust_domain`) and rejects valid underscores `_`; `parseID` allows characters outside `[a-zA-Z0-9._-]` (such as `@`, `:`, `;`) in path segments. Note that `profile.go` also reuses `ValidateTrustDomain` for `server_name` SNI overrides, so separate DNS-hostname validation from SPIFFE trust-domain validation if needed.
- [x] **`serve-history` port `80` `Host` header rejection & IPv6 `Host` normalization (`M9` / `M20`)** — [`internal/historyapi/handler.go`](../internal/historyapi/handler.go) (`NewRemoteHandler`, `allowedHost`):
  - `allowedHost` permits portless `Host` headers only when `!h.local && h.port == "443"`. Binding `serve-history -listen 127.0.0.1:80` rejects standard HTTP requests (`Host: 127.0.0.1` or `Host: localhost`) with `421 Misdirected Request`.
  - Normalize IPv6 `-host` values via `net.ParseIP` so non-canonical IPv6 representations accepted by `leaf.VerifyHostname` do not fail `strings.EqualFold` in `allowedHost`.
- [x] **STARTTLS IMAP untagged lines and pre-TLS buffered data check (`M14`)** — [`internal/probe/starttls/starttls.go`](../internal/probe/starttls/starttls.go):
  - `imap()` reads only a single line after `a001 STARTTLS\r\n`; RFC 3501 allows untagged responses (e.g., `* CAPABILITY ...`) before the tagged `a001 OK` line.
  - `Upgrade` discards its 512-byte `bufio.Reader` without asserting `reader.Buffered() == 0`, silently dropping any pipelined plaintext bytes sent after `220` / `a001 OK` / `'S'` instead of rejecting unexpected pre-TLS data (CVE-2011-0411 class).
- [x] **Profile path normalization in `monitor` (`M19`)** — [`cmd/tlswatch/monitor.go`](../cmd/tlswatch/monitor.go), [`internal/report/report.go`](../internal/report/report.go):
  - Clean `profilePath` (`filepath.Clean` before `filepath.ToSlash`) so invoking `-profiles ./examples/lab.yaml` vs. `-profiles examples/lab.yaml` across restarts does not change the `profile` key used by `PendingMonitorEvent`, transition lookups, and `pruneRuns`.

### 2. Incomplete cross-milestone interactions & polish

- [x] **`tlswatch audit` behavior with SPIFFE (`M16`), STARTTLS (`M14`), and `-report` path safety (`M12`)** — [`internal/audit/audit.go`](../internal/audit/audit.go), [`cmd/tlswatch/main.go`](../cmd/tlswatch/main.go):
  - Either support or explicitly reject URI-only SPIFFE (`server_name == ""`) and `starttls` profiles in `audit.ValidateTarget` instead of failing baseline as `inconclusive`.
  - Fix `ServerNameSent` in `handshakeWithCiphers` (`serverName != "" && net.ParseIP(serverName) == nil`).
  - Guard `audit -report` from overwriting `-profiles` (using shared output-path validation with `check`).
- [x] **`tlswatch diff` key/issuer rotation fields and `resolve: all` transition (`M10` / `M15`)** — [`internal/reportdiff/diff.go`](../internal/reportdiff/diff.go):
  - Report `leaf_spki_sha256`, `issuer_sha256`, and `key_exchange_class` shifts in `compareTLS` so `diff` distinguishes key reuse from key/issuer rotation.
  - Avoid emitting a spurious `replica_removed` with empty `Address: ""` when comparing snapshots before and after enabling `resolve: all`.
- [x] **`tlswatch inspect` human output & EKU formatting consistency (`M15`)** — [`cmd/tlswatch/main.go`](../cmd/tlswatch/main.go), [`internal/artifact/inspect.go`](../internal/artifact/inspect.go):
  - Omit empty parentheses `()` in `writeInspectionSummary` when `PublicKeyCurve` is empty (RSA / Ed25519 certificates and CSRs).
  - Align EKU naming between `artifact` (`oid:...`, `unknown:...`) and `probe` (bare OID, `ext_key_usage_...`), or document the difference if intentional.
- [x] **`serve-remote` startup checks & `/explorer` UX (`M20`)** — [`cmd/tlswatch/remote.go`](../cmd/tlswatch/remote.go), [`internal/historyapi/explorer.js`](../internal/historyapi/explorer.js), [`internal/historyapi/handler.go`](../internal/historyapi/handler.go):
  - Validate at startup that `serve-remote`'s leaf certificate is within `[NotBefore, NotAfter]` and includes `serverAuth` EKU (and set `pair.Leaf = leaf`).
  - In `explorer.js`, skip rendering `"Verified chain: No verified certificate chain recorded."` when `item.observation.replicas` is non-empty, and clarify `expiry()` messaging when a historical certificate is already past `not_after`. Consider handling `/explorer/` (trailing slash).

### 3. Documentation, CLI usage & repository hygiene

- [x] **Update [`docs/profiles.md`](profiles.md) and [`docs/openapi.yaml`](openapi.yaml):**
  - Add M17 rules (`require_pq_key_exchange`, `max_chain_bytes`) to the policy rules reference table and add M16/M17 fields to the top reference YAML example in `profiles.md`.
  - Include `identity` (`StageIdentity`), `spiffe_identity_mismatch`, and `canceled` in the failure stages/kinds descriptions in `profiles.md` and `openapi.yaml`.
- [x] **Add `[-concurrency N]` to `monitor` usage string** in [`cmd/tlswatch/main.go`](../cmd/tlswatch/main.go).
- [x] **Complete and order learning/lab docs:**
  - Add the deferred end-of-project teaching review to [`docs/learning-notes.md`](learning-notes.md) (referenced as complete by `README.md` and `docs/README.md`, while still marked deferred inside `learning-notes.md`) and move `## M17` before `## M18`.
  - Add `## M17` and `## M20` lab walkthrough sections to [`lab/README.md`](../lab/README.md), and update stale M1 claims in `lab/README.md` (`"because there is no go.sum"` and `"No private keys or other artifacts are uploaded"`).
- [x] **Update [`.gitignore`](../.gitignore) and clean local workspace artifacts:**
  - Add `/labcerts` and `/labserver` alongside `/tlswatch` in `.gitignore` for extensionless Unix builds.
  - Remove untracked local `labcerts.exe` and regenerate stale M1-era `lab/generated/` before running `examples/lab.yaml` or `examples/spiffe.yaml`.

### 4. Optional feature enhancements

- [x] **`-webhook-ca-file` on `tlswatch monitor`** ([`internal/monitor/webhook.go`](../internal/monitor/webhook.go)): allow explicit trust roots for internal/lab HTTPS webhook receivers instead of relying solely on OS roots.
- [x] **Resilient monitoring during webhook outages** ([`cmd/tlswatch/monitor.go`](../cmd/tlswatch/monitor.go)): add bounded delivery backoff or continue recording check cycles while draining `monitor_outbox` so a down webhook receiver does not halt TLS observation history.
- [x] **Index `check_runs(profile, id DESC)`** ([`internal/history/store.go`](../internal/history/store.go)): avoid full-table scans during per-cycle `pruneRuns` when `-max-runs` is large.
- [x] **Single-pass CI test run & race detector** ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)): avoid running `go test ./...` twice per OS, and consider `go test -race` on Linux/macOS jobs.
