# Profiles and reports

## Endpoint profiles (M4)

A profile is one YAML document. Parsing is strict: unknown fields, duplicate
keys, extra documents, and wrongly typed values are errors, and every invalid
endpoint is reported, not just the first one. Profiles are limited to 1 MiB
and 256 endpoints.

```yaml
version: 1                       # required; only 1 is accepted
endpoints:
  - name: lab-mtls               # required; lowercase, digits, . _ -; unique
    address: "localhost:8443"    # required host:port that is dialed
    server_name: localhost       # required; name verified against the certificate
    # M16: set exactly one identity selector; remove server_name for URI-only SVIDs.
    # spiffe_id: spiffe://lab.test/ns/tlswatch/sa/server
    # spiffe_trust_domain: lab.test
    # M17: pq_preferred offers hybrid and classical groups; classical excludes hybrids.
    # key_exchange: pq_preferred
    # resolve: all                # optional; check every DNS IP under one server_name
    # starttls: smtp              # postgres, smtp, or imap; remove the http section
    timeout: 5s                  # optional Go duration string; default 10s, max 2m
    alpn: [h2, http/1.1]         # optional client offer, in preference order
    resume_sessions: false       # optional; enable reuse across watch cycles
    revocation:
      mode: passive              # passive (default), ocsp, or crl
    trust:                       # required
      ca_file: ../lab/generated/ca.pem   # explicit PEM roots; no system trust store
    client_certificate:          # optional mTLS credential; both fields required
      cert_file: ../lab/generated/client-chain.pem   # leaf first, then intermediates
      key_file: ../lab/generated/client-key.pem
    http:                        # optional; one GET after the handshake
      path: /healthz             # absolute request path
      expect_status: 200
    policy:
      min_tls_version: "1.3"     # "1.2" or "1.3"; default "1.3"
      min_remaining_validity: 1h # optional; earliest-expiring chain certificate
      expected_alpn: http/1.1    # must also appear in endpoint alpn
      allowed_cipher_suites: [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384]
      require_forward_secrecy: true
      max_handshake_duration: 500ms
      require_ocsp_staple: true
      min_ocsp_remaining_validity: 30m
      forbid_revoked_status: true
      min_sct_count: 2           # counts unverified embedded SCTs
      # Optional chain rules (M10); each is evaluated only when set.
      allowed_public_key_algorithms: [ECDSA]   # subset of RSA, ECDSA, Ed25519
      min_rsa_bits: 3072                       # 2048 to 16384
      require_sent_intermediates: true         # server must send every intermediate
      pinned_spki_sha256:                      # 1 to 16 lowercase hex SHA-256 values
        - 0000000000000000000000000000000000000000000000000000000000000000
      # M17 options; classical key_exchange conflicts with require_pq_key_exchange.
      # require_pq_key_exchange: true
      # max_chain_bytes: 4096
```

- Relative file paths resolve from the profile file's directory, not the
  current working directory.
- Durations must be strings. `timeout: 5` is rejected instead of meaning five
  nanoseconds.
- Every endpoint must name a `trust.ca_file`. The operating system trust store
  is intentionally not an option, so a profile always states exactly which
  roots it trusts. To check a public endpoint, supply a PEM bundle of the roots
  you choose to trust.
- `check` never disables certificate verification. `server_name` is separate
  from `address` so you can dial an IP or alias yet still verify the intended
  name. Only M12's marked SNI probes omit hostname matching, while still
  validating the chain; they are restricted to loopback targets.
- `tlswatch validate` also loads every CA, certificate, and key, so missing or
  malformed material fails before any endpoint is contacted. It never opens
  network connections.

## Bounded local posture audit (M12)

`tlswatch audit -profiles FILE [-report FILE|-]` requires exactly one endpoint
and a literal loopback IP address such as `127.0.0.1:8443` or `[::1]:8443`.
Hostnames and remote IPs are refused before dialing; no DNS lookup or remote
scan is performed. The profile timeout bounds the complete sequence, and a
failed verified baseline stops the remaining probes.

The audit makes a deterministic baseline and then checks one protocol below
`policy.min_tls_version`, offers two TLS 1.2 CBC cipher suites, and tests both
missing and unmatched SNI. Each handshake uses only the profile's CA roots.
SNI probes omit hostname matching, but still validate the certificate chain
and server-auth usage; presented fallback certificates are fingerprinted.
Only an explicit `unrecognized_name` alert counts as rejection. Other errors
are reported as inconclusive.

If the profile has an HTTP request and offers HTTP/1.1 (or omits ALPN), the
audit uses two sequential requests with a shared TLS session cache to report
whether the server resumed the session. This also consumes TLS 1.3
post-handshake tickets. Otherwise resumption is skipped; a successful second
fresh handshake is reported as observed, not as proof that resumption is
enabled.

Audit output is a separate `schema_version: 1` JSON document, not a regular
check report or SQLite history record. A failed posture finding returns exit
code `1`. An inconclusive required probe returns `2`; inspect the per-probe
errors rather than treating missing evidence as a pass. The audit is a
targeted lab check, not a complete TLS configuration scanner.

## Revocation and transparency (M13)

Every verified check records leaf OCSP responder and CRL distribution-point
URLs, the TLS Feature `status_request` (Must-Staple) flag, and structurally
parsed embedded SCT count and timestamps. Malformed extensions are reported
as `metadata_error` or `sct_error`. The SCTs' log signatures, log identity,
distinctness, inclusion, and trust are **not verified**; neither their
presence nor `min_sct_count` proves Certificate Transparency compliance.
SCTs delivered outside the leaf certificate are not counted.

The stapled OCSP response is checked against the verified leaf and issuer,
including signature, issuer hashes, responder identity and delegated signer
authorization. A response is usable only with `this_update <= now <
next_update`, a `produced_at` between `this_update` and now, and a recognized status. No clock
skew is allowed and a missing `next_update` is unusable. `valid` means these
checks passed at observation time; `status` may also be shown on an expired
response, accompanied by `error`. `remaining_seconds` is rounded down at
observation time. No response is not a good response. Must-Staple is reported
but not automatically enforced: set `require_ocsp_staple` explicitly.

`revocation.mode` defaults to `passive` and makes no additional connections.
Opting into `ocsp` or `crl` makes one lookup using the first corresponding
certificate URL. Only HTTP(S) URLs with literal loopback IP hosts are
accepted; hostnames, remote IPs, userinfo, fragments, redirects, and proxies
are rejected or disabled. HTTPS uses the verified endpoint chain's trust
anchor and normal hostname/IP verification. The lookup shares the endpoint
timeout and caps the response at 2 MiB. OCSP uses POST; CRLs must be signed
by the verified issuer, fresh, and complete (delta, scoped, indirect and
other unsupported CRL extensions are rejected). No alternate URL is tried.
An active mode adds an `active_revocation` finding which fails if the lookup
does not establish authenticated, current `good` status. This lookup discloses
the checked certificate to the local responder. `audit` does not perform
active revocation lookups, regardless of this setting.

On resumed TLS sessions, the verified chain is cached; staple and active
revocation evidence are unavailable rather than attributed to a fresh
handshake. Disable `resume_sessions` when enforcing these rules. Lifecycle
evidence is absent from pre-M13 history records.

## DNS fan-out and STARTTLS (M14)

`resolve: all` is opt-in. The address must contain a DNS hostname and port.
TLS Watch resolves that hostname once, deduplicates and sorts the returned IPs,
then dials each IP directly while continuing to verify the configured
`server_name` and explicit CA roots. At most 32 addresses are accepted; if DNS
fails, returns no addresses, or exceeds the bound, no partial fan-out is
reported as success. The configured endpoint timeout covers DNS and the
sequential probes for every IP. Each replica gets a fresh TLS session (session
resumption is disabled for fan-out), and its own handshake, certificate,
HTTP, timing and error evidence appears in `observation.replicas`.
The top-level observation records the configured `resolve` and `starttls` modes.
Configured policy is evaluated for every replica; any failure fails the
endpoint. `replica_consistency` also fails when verified chain fingerprints or
negotiated TLS parameters differ across replicas. When `-db` is enabled,
per-IP certificate and TLS drift, plus replica additions/removals, are
compared with previous verified replica evidence and fail the finding if
changed. Enabling fan-out for the first time establishes a clean replica
baseline without reporting IP additions against earlier non-replica runs.

`starttls` selects one cleartext upgrade: `postgres` sends the PostgreSQL
8-byte `SSLRequest`, `smtp` requires a 220 greeting, performs EHLO and requires
220 after STARTTLS, and `imap` requires a `* OK` greeting and tagged `a001 OK`
response. Replies are size/line bounded and refusals or malformed replies are
protocol failures before TLS. The TLS handshake then uses the same normal
certificate verification and policy path. HTTP requests cannot be configured
with STARTTLS adapters; use them to inspect the protocol's TLS handshake only.
This release does not implement MySQL or LDAP STARTTLS.

## SPIFFE workload identity (M16)

Use exactly one of `spiffe_id` or `spiffe_trust_domain` as the peer-identity
selector when the server certificate identifies a workload with a SPIFFE URI
SAN. Unlike DNS mode, `server_name` is optional. The
[SPIFFE lab profile](../examples/spiffe.yaml) checks an exact ID,
uses the disposable CA explicitly, and presents a client SVID for mTLS. Its
server SVID intentionally has no DNS or IP SAN.

```yaml
address: localhost:8443
spiffe_id: spiffe://lab.test/ns/tlswatch/sa/server
trust:
  ca_file: ../lab/generated/ca.pem
```

`server_name` is optional in SPIFFE mode. If set, it is an SNI override and
must match a DNS SAN as well as the configured SPIFFE identity; ordinary
hostname verification is not relaxed. With no override, TLS Watch still
verifies the certificate chain, validity, server-auth usage, and constraints
against only `trust.ca_file`, then checks the URI SAN. Go's TLS client requires
a DNS name for its built-in verifier, so URI-only profiles use
`VerifyConnection` with an explicit `x509.Certificate.Verify` call; this
preserves chain verification while allowing URI-based identity. A failed
SPIFFE match stops before any HTTP request.

The observation includes each certificate's `uri_sans` and
`tls.spiffe_identity` (`mode`, `expected`, optional `matched_uri`, and
`matched`). The `spiffe_identity` finding fails on mismatch; `http_status` is
skipped when identity verification prevents the request. Configure
`min_remaining_validity` to enforce a renewal window for short-lived SVIDs.
Report schema 7 adds the URI SAN and identity evidence. Identity-mismatched
observations do not replace verified TLS history baselines.

## Observation, policy, and reports (M5)

`tlswatch check` runs three separate steps for each endpoint:

1. **Observe** (`internal/probe`): dial, run the TLS handshake with the
   profile's CA file as the only roots, and optionally send one HTTP/1.1 GET on that same
   verified connection. Failures record a stage (`connect`, `handshake`,
   `identity`, or `http`) and kind (for example `unknown_authority`,
   `hostname_mismatch`, `certificate_expired`, `name_constraint_violation`,
   `path_length_exceeded`, `certificate_invalid`, `tls_alert`, `timeout`,
   `canceled`, or `spiffe_identity_mismatch`). Peer certificates that failed
   verification appear as `unverified_certificates`; they are diagnostics,
   not trusted identities.
2. **Evaluate** (`internal/policy`): apply rules to the evidence. Each finding
   is `pass`, `fail`, or `skip`. A skip means earlier evidence was missing; it
   is never a pass on its own.
3. **Report** (`internal/report`): write the decision, findings, and the raw
   observation side by side.

| Rule | Present when | Fails when |
| --- | --- | --- |
| `server_verified` | always | no verified handshake |
| `min_tls_version` | always | negotiated version is below the minimum |
| `expected_alpn` | `expected_alpn` set | negotiated application protocol differs |
| `allowed_cipher_suites` | list set | negotiated cipher suite is not listed |
| `forward_secrecy` | `require_forward_secrecy: true` | no ephemeral key exchange is evidenced (TLS 1.2 requires ECDHE/DHE; TLS 1.3 requires a negotiated group) |
| `max_handshake_duration` | configured | recorded handshake time exceeds the maximum |
| `min_remaining_validity` | configured | any verified chain certificate expires sooner |
| `http_status` | `http` configured | request fails or status differs |
| `public_key_algorithm` | `allowed_public_key_algorithms` set | a non-root chain certificate uses another algorithm |
| `min_rsa_bits` | `min_rsa_bits` set | a non-root RSA key is smaller (non-RSA keys are ignored) |
| `sent_intermediates` | `require_sent_intermediates: true` | an intermediate came from the local `ca_file`, or this session resumed and transmission cannot be checked |
| `spki_pin` | `pinned_spki_sha256` set | no verified-chain certificate's `spki_sha256` matches a pin |
| `ocsp_staple` | `require_ocsp_staple: true` | no authenticated, current staple reports good |
| `min_ocsp_remaining_validity` | configured | staple is unusable/not good or expires before the threshold |
| `forbid_revoked_status` | `forbid_revoked_status: true` | any current evidence reports revoked, or no current evidence reports good |
| `active_revocation` | `revocation.mode: ocsp` or `crl` | active lookup cannot establish current good status |
| `min_sct_count` | positive count configured | fewer embedded SCTs than required, or SCT data is malformed |
| `replica_consistency` | `resolve: all` | resolved replicas disagree on negotiated TLS parameters or verified certificate chain, or persisted history detects a per-IP change |
| `spiffe_identity` | `spiffe_id` or `spiffe_trust_domain` configured | no verified URI SAN matches the configured identity |
| `require_pq_key_exchange` | `policy.require_pq_key_exchange: true` | negotiated group is classical, unavailable, or unrecognized |
| `max_chain_bytes` | `policy.max_chain_bytes` configured | verified-chain DER size exceeds the maximum or is unavailable |

"Non-root" means the verified chain without its final trust anchor; a leaf
that is itself the anchor is still checked. Roots are excluded because the
profile's `ca_file` already decides which roots to trust. A pin may name the
leaf, an intermediate, or the root key; pinning a CA key survives leaf
rotation, while pinning the leaf key requires updating the pin on every key
rotation. Every chain rule is skipped when there is no verified handshake.

TLS observations also record the negotiated `alpn`, `key_exchange_group`,
`did_resume`, and phase timings (`dns_ms`, `connect_ms`, `handshake_ms`,
`http_ms`). Timing fields are omitted when that phase was not attempted.
`dns_ms` measures the dialer's traced name lookup and is absent for literal
IP addresses. `connect_ms` is the remaining dial time after subtracting that
lookup; it can include multiple connection attempts and dialer overhead.
Positive DNS, connect, and HTTP timings are rounded up to whole milliseconds.
By default, every check uses a fresh handshake. Opting in with
`resume_sessions: true` enables a per-endpoint cache reused by `watch`; a
one-shot `check` cannot reuse a prior process's cache. Resumption depends on
the server accepting session tickets. TLS 1.3 tickets arrive after the
handshake; this probe processes them while reading an HTTP response, so a
TLS-only TLS 1.3 check does not populate the session cache. On a resumed
connection, the verified chain is cached from the earlier session and cannot
establish the server's current certificate or whether it sent intermediates.
Therefore `peer_certificates_count` is zero, `sent_by_peer` is absent, and the
`require_sent_intermediates` policy fails rather than claiming success.
Disable resumption to detect certificate rotation and check chain transmission.
Handshake timing includes fractional milliseconds, so duration thresholds
are not rounded to whole milliseconds. The HTTP phase time measures
request start through the first response byte, or until an earlier error;
reading the remaining headers and body is excluded. The probe's simple HTTP
request uses HTTP/1.1 when ALPN is absent or selects `http/1.1`; it records
a protocol failure rather than sending HTTP/1.1 bytes after negotiating
another ALPN protocol.

Each certificate summary includes its anatomy: `sha256` (whole certificate),
`spki_sha256` (public key only), `public_key_algorithm`, `public_key_size`,
`public_key_curve`, `signature_algorithm`, `is_ca`, `max_path_len` (absent
when unconstrained), `key_usage`, `ext_key_usage`, `subject_key_id`, and
`authority_key_id`. `tls.peer_certificates_count` is how many certificates the
server sent; on full handshakes each verified-chain entry has `sent_by_peer`.

In TLS 1.3, a server can reject a missing or unacceptable client certificate
after the client's handshake has finished. The rejection then usually appears
as an `http` stage `tls_alert`. If the server's close races the request, it
can appear as a `network` reset instead. The observation's
`client_certificate_requested` and `client_certificate_presented` fields
explain either outcome. Without an `http` check, the rejection may not be
observed at all.

The JSON report has `schema_version: 8`; version 5 added lifecycle evidence,
version 6 per-IP replica evidence, and version 7 URI SAN and SPIFFE identity
evidence. Version 8 adds PQ classification and handshake and chain sizes.
A compatibility-visible shape or meaning change increments it. Version 3 split name-constraint and
path-length failures out of `certificate_invalid` and added certificate
anatomy. Top-level fields: `tool`,
`generated_at` (UTC), `profile`, `summary` (`endpoints`, `passed`, `failed`),
and `results`. Each result has `endpoint`, `decision`, `findings`, and
`observation`. With history enabled, a result can also contain `drift`.
Report files are written to a temporary file, then renamed.

## Post-quantum readiness (M17)

Set `key_exchange: pq_preferred` to offer `X25519MLKEM768`, `X25519`, and
classical NIST curves, or `key_exchange: classical` to exclude hybrid groups.
Omitting the setting preserves the Go runtime's default preferences. Compare
separate checks with each mode to diagnose handshake intolerance; the setting
does not disable TLS certificate verification.

Set `policy.require_pq_key_exchange: true` to require a recognized hybrid
negotiated group. An unavailable or unrecognized group fails this requirement;
a failed handshake skips it while failing server verification. Set
`policy.max_chain_bytes` to a positive maximum number of DER certificate bytes
in the verified chain, including the locally trusted root. Classical mode and
the PQ requirement cannot be combined. Both policies apply to each replica.

`tls.key_exchange_class` is `post_quantum_hybrid` or `classical` for recognized
groups, and omitted for unknown groups. The recognized hybrid groups include
`X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`.
`tls.verified_chain_bytes` sums the
DER lengths in the first verified chain; `tls.peer_chain_bytes` sums the DER
lengths actually presented on a full handshake and is omitted on resumption.
These are certificate payload sizes, not TLS Certificate-message wire sizes.
`timings.handshake_rx_bytes` and `handshake_tx_bytes` count socket bytes during
the TLS handshake, including framing and any buffered records but excluding
TCP/IP overhead and plaintext STARTTLS negotiation. They remain available on
handshake failure and are per replica for `resolve: all`.

## Bounded concurrency and CI reports (M18)

`check` and finite `watch` accept `-concurrency N`, from 1 to 32. The default
is 1, preserving sequential behavior. Concurrent checks share the caller's
context; result arrays retain profile order, and each completed cycle is
recorded in one history transaction. DNS fan-out within an endpoint remains
sequential and uses its existing endpoint timeout.

`check` can write any combination of JSON (`-report FILE`), JUnit XML
(`-junit FILE`), SARIF 2.1.0 (`-sarif FILE`), and OpenMetrics text
(`-metrics FILE`). File outputs must be distinct and cannot replace the
profile or SQLite database. Each may use `-` for stdout,
but only one format at a time; the human summary moves to stderr when a report
uses stdout. JUnit writes one testcase per endpoint and attaches failed policy
findings. SARIF emits failed findings as errors with endpoint logical
locations. OpenMetrics exports `tlswatch_endpoint_pass` for every endpoint,
`tlswatch_cert_earliest_expiry_seconds` for verified chains, and
`tlswatch_handshake_duration_ms` when timing evidence exists; replica metrics
include their address label. All report files are written atomically through a
temporary file and rename.

Exit codes: `0` all endpoints passed, `1` at least one failed policy
(including unreachable endpoints), `2` usage, profile, material, database, or
report-writing errors. Ctrl+C cancels active probes; canceled endpoints remain
in the ordered report.

## Rotation, local history, and drift (M6/M7)

Rotation tests use disposable certificates and in-process servers only. They
show that a renewed leaf changes its fingerprint while remaining trusted by
the same CA, and that CA rollover works through an explicit overlap: trust the
old CA, temporarily trust both CAs while switching the server, then remove the
old CA. After pruning, the new certificate remains valid and the old one is
rejected.

History is opt-in. Pass `-db FILE` to `check` to record every endpoint result
and its raw observation in a local SQLite database. Each check run is stored
atomically. If report writing fails after the database commit, the completed
observations remain in history.

```text
go run ./cmd/tlswatch check -profiles examples/lab.yaml -db tlswatch.db -report report.json
go run ./cmd/tlswatch history -db tlswatch.db
go run ./cmd/tlswatch history -db tlswatch.db -endpoint lab-mtls -limit 5
```

`history` shows the newest rows first; `-limit` accepts 1 through 1,000 and
defaults to 20. SQLite files and sidecars are ignored by Git. The database
contains endpoint observations, not private keys.

For each verified observation, drift is compared with the most recent prior
verified observation for the same endpoint name, dial address, and verified
server name. It reports changes to `tls_version`, `cipher_suite`, `alpn`,
`key_exchange_group`, `leaf_certificate_sha256`, `leaf_spki_sha256`, and
`issuer_sha256` (the fingerprint of the certificate directly above the leaf).
Handshake fields are compared when both records contain M11 evidence.
Comparing the certificate and SPKI hashes distinguishes a renewal that reused
the private key (only the certificate changes) from a key rotation (both
change). The SPKI and issuer fields are compared only when both observations
recorded them, so a database created before M10 never reports false drift.
Opening an older database with `-db` migrates it to history schema 5 in a
single transaction; `serve-history` reads supported older versions without
migrating. Observations recorded before M11 omit `did_resume` because that
evidence was not collected. Failed checks are retained but do not reset that
baseline. An absent `drift` field means there was no prior verified
observation; a present field with an empty `changes` array means the compared
fields are unchanged. Without `-db`, checks remain stateless and no drift is
reported.

## Bounded repeated checks (M8)

`watch` repeats the same prepared endpoint set, using the existing probe,
policy, report, and optional SQLite history path:

```text
go run ./cmd/tlswatch watch -profiles examples/lab.yaml -runs 3 -interval 1m -db tlswatch.db
```

`-runs` is required and must be 1 through 1,000. The first run starts
immediately. `-interval` is a Go duration, defaults to `1m`, and must be from
`1s` through `1h`; it is a fixed delay after a full run, so cycles never
overlap. The profile and referenced trust/client material are loaded once at
startup. The command does not accept `-report`; use `-db` for durable
per-cycle observations.

Policy failures do not stop the remaining runs, but any failing run makes the
final exit code `1`. Usage, profile, or database errors return `2`. Ctrl+C
during an interval stops before the next cycle. Ctrl+C during a cycle cancels
the probe contexts; canceled endpoint observations are recorded for that
cycle, then the watch exits. A finite run count and bounded interval prevent
an accidentally unbounded process.

## Continuous monitoring (M19)

`monitor` is a separate, unbounded foreground process intended for a
supervisor. It requires a profile and SQLite database; `watch` remains finite.

```text
tlswatch monitor -profiles examples/lab.yaml -db tlswatch.db -interval 1m -jitter 0.1 -max-runs 1000 -retain-days 30
tlswatch monitor -profiles examples/lab.yaml -db tlswatch.db -webhook https://alerts.example.org/tls -webhook-secret-file /private/tlswatch-webhook.key
```

The first cycle runs immediately; subsequent cycles wait `interval` after the
previous cycle and delivery complete, multiplied by a random factor in
`[1-jitter, 1+jitter]`. Interval is 1s–1h, jitter is 0–0.5 (default 0.1),
and `-concurrency` is 1–32 (default 1). Cycles never overlap. Policy failures
are recorded and do not stop the service. Ctrl+C and Unix SIGTERM stop it;
an interrupted cycle is discarded, so cancellation cannot create a false
transition. A graceful stop returns 0; fatal operational errors return 2.

The profile, CA bundle, client certificates, webhook secret, and optional
webhook CA bundle are reloaded
between cycles on all platforms. Unix SIGHUP also requests a reload while
waiting, or after the current cycle. Windows has no SIGHUP; its next-cycle
reload provides rotation support. Reload is all-or-nothing: a failure is
reported on stderr and the last working configuration remains in use.
Reloading recreates prepared TLS targets and clears their session caches.

`-max-runs` defaults to 1000 (range 1–1000000); `-retain-days` defaults to 0
(disabled, maximum 36500 days). After each completed cycle, pruning deletes
older runs and their endpoint checks for this exact profile path only; the
current run is retained. If both limits are set, both apply. Pruning can
remove old drift baselines, does not shrink the SQLite file automatically,
and does not delete other profiles or undelivered webhook events. Use one
monitor per profile/database pair.

The optional webhook requires both `-webhook` and `-webhook-secret-file`.
Only HTTPS is accepted, except HTTP to a literal loopback IP for local labs.
HTTPS uses the platform's standard TLS trust; `-webhook-ca-file` adds a PEM
bundle of trusted roots for private HTTPS receivers. Redirects are not followed.
The secret file must contain 16–65536 raw bytes (including any newline); keep
it private and do not commit it. The POST body is versioned JSON containing an
event ID, timestamp, profile, endpoint, prior/current decisions, event types,
and optional drift. `X-TLSWatch-Event-ID` repeats the ID.
`X-TLSWatch-Signature` is `sha256=` followed by lowercase hex HMAC-SHA256 of
the exact request body with the secret file bytes as key. Receivers should
verify the signature in constant time and deduplicate by event ID.

The first observation establishes a baseline without an alert. Later checks
emit one event when the decision changes or new evidence drift occurs (both
types can appear in the same event). Results, events, and pruning commit in
one SQLite transaction. Delivery is ordered and **at least once**: a 2xx
response acknowledges an event; network errors, timeouts, redirects, and
non-2xx responses leave it pending. The error is logged and monitoring
continues, retrying after exponential backoff of up to one minute at cycle
boundaries. Up to 32 queued events are delivered per cycle, stopping when the
outbox is empty or the first delivery fails. Larger backlogs or an extended
outage can still grow the outbox until delivery catches up.
On startup, one bounded delivery batch is attempted before the first check.
A crash after delivery but before acknowledgement may cause a duplicate.
Pending events are bound to their original URL; changing or removing the
webhook while events are pending fails explicitly. Retries use the currently
configured secret, so coordinate key rotation with the receiver. Do not rely
on retention as an alert-delivery mechanism or expose the webhook secret in
command-line arguments.

The loopback-only history API is documented separately in the
[history API guide](history-api.md) and its [OpenAPI specification](openapi.yaml).
