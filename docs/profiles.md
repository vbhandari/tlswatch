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
    address: "127.0.0.1:8443"    # required host:port that is dialed
    server_name: localhost       # required; name verified against the certificate
    timeout: 5s                  # optional Go duration string; default 10s, max 2m
    alpn: [h2, http/1.1]         # optional client offer, in preference order
    resume_sessions: false       # optional; enable reuse across watch cycles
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
      # Optional chain rules (M10); each is evaluated only when set.
      allowed_public_key_algorithms: [ECDSA]   # subset of RSA, ECDSA, Ed25519
      min_rsa_bits: 3072                       # 2048 to 16384
      require_sent_intermediates: true         # server must send every intermediate
      pinned_spki_sha256:                      # 1 to 16 lowercase hex SHA-256 values
        - 0000000000000000000000000000000000000000000000000000000000000000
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

## Observation, policy, and reports (M5)

`tlswatch check` runs three separate steps for each endpoint:

1. **Observe** (`internal/probe`): dial, run the TLS handshake with the
   profile's CA file as the only roots, and optionally send one HTTP/1.1 GET on that same
   verified connection. Failures record a stage (`connect`, `handshake`,
   `http`) and kind (for example `unknown_authority`, `hostname_mismatch`,
   `certificate_expired`, `name_constraint_violation`,
   `path_length_exceeded`, `certificate_invalid`, `tls_alert`, `timeout`). Peer certificates that
   failed verification appear as `unverified_certificates`; they are
   diagnostics, not trusted identities.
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

The JSON report has `schema_version: 4`. A compatibility-visible shape or
meaning change increments it. Version 3 split name-constraint and
path-length failures out of `certificate_invalid` and added certificate
anatomy. Top-level fields: `tool`,
`generated_at` (UTC), `profile`, `summary` (`endpoints`, `passed`, `failed`),
and `results`. Each result has `endpoint`, `decision`, `findings`, and
`observation`. With history enabled, a result can also contain `drift`.
Report files are written to a temporary file, then renamed.

Exit codes: `0` all endpoints passed, `1` at least one failed policy
(including unreachable endpoints), `2` usage, profile, material, database, or
report-writing errors. Checks run sequentially. Ctrl+C cancels the current
check, and the remaining endpoints are recorded as `canceled`.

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
Opening an older database with `-db` migrates it to history schema 3 in a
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

The loopback-only history API is documented separately in the
[history API guide](history-api.md) and its [OpenAPI specification](openapi.yaml).
