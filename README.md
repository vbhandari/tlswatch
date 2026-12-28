# TLS Watch

[![CI](https://github.com/vbhandari/tlswatch/actions/workflows/ci.yml/badge.svg)](https://github.com/vbhandari/tlswatch/actions/workflows/ci.yml)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**TLS Watch** is a cross-platform command-line tool, written in Go, that checks
the TLS and mTLS posture of your endpoints and catches regressions over time.

It makes real connections, records **what was observed** separately from
**whether it passed policy**, and produces reports for both people and CI
systems. It runs natively on Windows, Linux, and macOS.

```mermaid
flowchart LR
    P[YAML profile] --> V[validate]
    V --> O[Observe<br/>TLS handshake, chain,<br/>HTTP request]
    O --> E[Evaluate<br/>policy rules]
    E --> R[Reports<br/>JSON · JUnit · SARIF · OpenMetrics]
    E --> DB[(SQLite history)]
    DB --> D[Drift and diffs]
    DB --> H[History API<br/>and explorer]
    DB --> M[Monitor<br/>signed webhooks]
```

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Example profile](#example-profile)
- [Exit codes](#exit-codes)
- [Outputs](#outputs)
- [Security model](#security-model)
- [Documentation](#documentation)
- [Development](#development)
- [License](#license)

## Features

### Connection and identity checks

| Feature | What it does |
| --- | --- |
| TLS and mTLS checks | Verifies the server's certificate chain against an explicit CA file and can present a client certificate |
| HTTP checks | Sends a request over the verified connection and checks the expected status |
| SPIFFE identity | Verifies an exact SPIFFE ID or trust domain from a URI SAN |
| DNS fan-out | Optionally checks every IP address a hostname resolves to and flags replicas that disagree |
| STARTTLS | Upgrades PostgreSQL, SMTP, and IMAP connections before the TLS handshake |
| Revocation evidence | Validates stapled OCSP responses; OCSP/CRL lookups are opt-in and loopback-only |

### Policy rules

| Area | Examples |
| --- | --- |
| Protocol | Minimum TLS version, allowed cipher suites, expected ALPN, forward secrecy |
| Certificates | Minimum remaining validity, public-key algorithms, minimum RSA size, SPKI pins, sent intermediates |
| Revocation | Required OCSP staple, forbidden revoked status, minimum embedded SCT count |
| Performance | Maximum handshake duration and maximum certificate chain size |
| Post-quantum | Prefer or require hybrid post-quantum key exchange such as `X25519MLKEM768` |

### Change tracking and monitoring

| Feature | What it does |
| --- | --- |
| Local history | Stores results in SQLite and reports drift from the last verified observation |
| Drift detection | Flags certificate renewals, key and issuer rotations, and TLS parameter changes |
| Report diffs | Compares two report files or two stored runs and highlights regressions |
| Repeated checks | `watch` runs a fixed number of checks at an interval |
| Continuous monitoring | `monitor` adds jitter, retention, credential reloads, and signed webhook alerts |
| History explorer | Read-only API and web explorer, local or behind mTLS |

### Local tools

| Feature | What it does |
| --- | --- |
| Posture audit | Probes one loopback target for old TLS versions, CBC ciphers, SNI handling, and session resumption |
| Offline inspection | Reads certificates, private keys, and CSRs without making network connections |
| Disposable lab | Generates a throwaway PKI and HTTPS server for safe experimentation |

## Quick start

### Requirements

- [Go](https://go.dev/doc/install) **1.27.0** or newer
- Git

### 1. Clone and build

```sh
git clone https://github.com/vbhandari/tlswatch.git
cd tlswatch
go build ./...
```

These commands work in PowerShell on Windows and in a shell on Linux or macOS.

### 2. Generate the lab and start a test server

```sh
go run ./cmd/labcerts
go run ./cmd/labserver -client-ca lab/generated/ca.pem
```

`labcerts` writes a disposable root CA, intermediate CA, server and client
certificates, SPIFFE SVIDs, and invalid-chain fixtures to `lab/generated/`.
It refuses to overwrite an existing directory. The server runs until you
press <kbd>Ctrl</kbd>+<kbd>C</kbd>.

> [!WARNING]
> Lab keys are for testing only. Never commit them or install the lab CA into
> your operating system's trust store.

### 3. Check the endpoint

In a second terminal:

```sh
go run ./cmd/tlswatch validate -profiles examples/lab.yaml
go run ./cmd/tlswatch check -profiles examples/lab.yaml -report report.json -db tlswatch.db
go run ./cmd/tlswatch history -db tlswatch.db
```

See the [lab guide](lab/README.md) for scenarios such as a missing intermediate
certificate and live certificate rotation.

## Commands

| Command | Purpose | Network access |
| --- | --- | --- |
| `validate` | Parse a profile strictly and load its trust material | None |
| `check` | Observe each endpoint once and evaluate policy | Configured endpoints |
| `audit` | Run a bounded set of extra handshakes against one target | Loopback IP only |
| `watch` | Repeat `check` a fixed number of times | Configured endpoints |
| `monitor` | Check continuously with retention and optional webhooks | Endpoints and webhook |
| `history` | Print stored results | None |
| `inspect` | Examine certificate, key, or CSR files | None |
| `diff` | Compare two reports or two stored runs | None |
| `serve-history` | Serve history read-only over loopback HTTP | Listens on loopback |
| `serve-remote` | Serve history read-only over TLS 1.3 with required client certificates | Listens on configured IP |

### Usage

```text
tlswatch validate -profiles FILE
tlswatch check    -profiles FILE [-report FILE|-] [-junit FILE|-] [-sarif FILE|-] [-metrics FILE|-] [-concurrency N] [-db FILE]
tlswatch audit    -profiles FILE [-report FILE|-]
tlswatch watch    -profiles FILE -runs N [-interval D] [-concurrency N] [-db FILE]
tlswatch monitor  -profiles FILE -db FILE [-interval D] [-jitter F] [-concurrency N] [-max-runs N] [-retain-days N]
                  [-webhook URL -webhook-secret-file FILE [-webhook-ca-file FILE]]
tlswatch history  -db FILE [-endpoint NAME] [-limit N]
tlswatch inspect  [-format human|json] [-key PRIVATE_KEY_FILE] FILE
tlswatch diff     [-format human|json] BEFORE.json AFTER.json
tlswatch diff     [-format human|json] -db FILE -from RUN_ID -to RUN_ID
tlswatch serve-history -db FILE [-listen LOOPBACK-IP:PORT]
tlswatch serve-remote  -db FILE -host HOST -server-cert FILE -server-key FILE -client-ca FILE [-listen IP:PORT]
```

### Common flags

| Flag | Applies to | Description |
| --- | --- | --- |
| `-profiles FILE` | validate, check, audit, watch, monitor | YAML endpoint profile |
| `-db FILE` | check, watch, monitor, history, diff, serve-* | SQLite history database |
| `-report FILE` | check, audit | JSON report; `-` writes to stdout and sends the summary to stderr |
| `-concurrency N` | check, watch, monitor | Probe up to `N` endpoints at once (1–32, default 1); reports keep profile order |
| `-interval D` | watch, monitor | Delay between runs, such as `30s` or `1m` |
| `-format` | inspect, diff | `human` (default) or `json` |

### Examples

```sh
# Write every report format and run up to four probes at once
tlswatch check -profiles examples/lab.yaml -report report.json -junit report.xml \
  -sarif report.sarif -metrics metrics.txt -concurrency 4 -db tlswatch.db

# Run three checks one minute apart
tlswatch watch -profiles examples/lab.yaml -runs 3 -interval 1m -db tlswatch.db

# Monitor continuously and keep the latest 1,000 runs
tlswatch monitor -profiles examples/lab.yaml -db tlswatch.db -interval 1m -max-runs 1000

# Inspect a certificate chain and confirm that a private key matches it
tlswatch inspect -format json -key lab/generated/server-key.pem lab/generated/server-chain.pem

# Compare two reports or two stored runs
tlswatch diff before.json after.json
tlswatch diff -db tlswatch.db -from 1 -to 3

# Browse history at http://127.0.0.1:8080/explorer
tlswatch serve-history -db tlswatch.db
```

Use `go run ./cmd/tlswatch` in place of `tlswatch` to run from a checkout
without installing.

## Example profile

Profiles are strict YAML: unknown fields are errors. Relative paths are
resolved from the profile's directory.

```yaml
version: 1
endpoints:
  - name: lab-mtls
    address: "127.0.0.1:8443"
    server_name: localhost
    timeout: 5s
    trust:
      ca_file: ../lab/generated/ca.pem      # required; the OS trust store is never used
    client_certificate:
      cert_file: ../lab/generated/client-chain.pem
      key_file: ../lab/generated/client-key.pem
    http:
      path: /healthz
      expect_status: 200
    policy:
      min_tls_version: "1.3"
      min_remaining_validity: 1h
      require_forward_secrecy: true
      max_handshake_duration: 2s
```

The full example is [examples/lab.yaml](examples/lab.yaml), and a SPIFFE
example is [examples/spiffe.yaml](examples/spiffe.yaml). Every field is
described in the [profile and report reference](docs/profiles.md).

## Exit codes

| Code | `check`, `watch`, `audit` | `inspect` | `diff` |
| :---: | --- | --- | --- |
| `0` | All results passed | Artifacts are valid | No regressions |
| `1` | A policy check failed | An artifact is invalid | A regression was found |
| `2` | Usage or operational error | Usage or operational error | Invalid input, usage, or operational error |

## Outputs

| Format | Flag | Typical use |
| --- | --- | --- |
| Human summary | *(default)* | Terminal output |
| JSON | `-report` | Versioned report for automation and `diff` |
| JUnit XML | `-junit` | CI test result dashboards |
| SARIF | `-sarif` | Code-scanning tools |
| OpenMetrics | `-metrics` | Metrics collectors such as Prometheus |
| SQLite | `-db` | History, drift detection, and the explorer |

## Security model

| Principle | Behavior |
| --- | --- |
| Explicit trust | Each endpoint names its own CA file; the OS trust store is not used for checks |
| Observation vs. policy | Raw evidence is recorded separately from pass/fail decisions |
| Authentication vs. authorization | A verified TLS identity does not imply application access |
| Bounded active probing | `audit` and network revocation lookups only contact literal loopback IPs |
| Read-only history | `serve-history` binds to loopback; `serve-remote` requires TLS 1.3 and client certificates |
| Signed alerts | Webhooks are HMAC-SHA256 signed and delivered at least once |
| No private key output | `inspect` reports public metadata and fingerprints only |

## Documentation

| Guide | Contents |
| --- | --- |
| [Profile and report reference](docs/profiles.md) | Profile fields, policy rules, reports, drift, and monitoring |
| [History API and explorer](docs/history-api.md) | API routes, explorer, and remote mTLS setup |
| [Lab guide](lab/README.md) | Lab PKI, test server, and hands-on scenarios |
| [Learning notes](docs/learning-notes.md) | TLS concepts behind each feature |
| [Development history](docs/README.md) | Milestone-by-milestone build log |
| [Roadmap](docs/roadmap.md) | Planned and completed work |

## Development

Generate lab material, then run the same checks as CI:

```sh
go run ./cmd/labcerts
go test -count=1 ./...
go vet ./...
gofmt -l .
```

Integration tests create their own certificates in temporary directories and
do not need `lab/generated/`.

[GitHub Actions](.github/workflows/ci.yml) checks formatting, build, vet, and
tests on Windows, Linux, and macOS, with the race detector on Linux and macOS.
Each run uploads `go test -json` output and a sample lab report as artifacts.

Dependencies:

| Module | Purpose |
| --- | --- |
| `go.yaml.in/yaml/v3` | Strict YAML profile parsing |
| `modernc.org/sqlite` | Pure-Go SQLite for history |
| `golang.org/x/crypto/ocsp` | OCSP response parsing |

## License

[MIT](LICENSE)
