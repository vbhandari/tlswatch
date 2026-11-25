# TLS Watch

TLS Watch is a Go TLS/mTLS posture and regression tool. It makes active
connections and records observations separately from policy decisions.
Server authentication is distinct from application behavior and authorization.
The first target is a native Windows, Linux, and macOS CLI with a reproducible
Go-generated HTTPS lab, starting with TLS 1.3.

**Current checkpoint: M20 (remote mTLS history and posture explorer).**
The `labcerts` command generates a disposable three-tier lab PKI (root CA,
intermediate CA, localhost server, client-auth certificate, and URI-only
SPIFFE server/client SVIDs) plus invalid-chain fixtures, and `labserver` serves
that material on a loopback HTTPS port.
The `tlswatch` command strictly validates endpoint YAML profiles (M4), then
observes each endpoint, applies its policy separately, and writes a versioned
JSON report (M5). M6 exercises certificate renewal and CA rollover; M7 can
persist checks locally and report TLS/certificate drift. M8 adds finite,
cancellable repeated checks. M9 serves stored history through a loopback-only,
read-only API. M10 records X.509 key anatomy (SPKI hashes, algorithms, key
usage, path length), adds chain policy rules, and reports key-rotation and
issuer drift. M11 records ALPN, named groups, session resumption, and phase
timings; it adds ALPN, cipher-suite, forward-secrecy, and handshake-duration
policy plus handshake drift. M12 adds `tlswatch audit` for a bounded TLS
version, CBC cipher, SNI, and session-resumption audit of one explicit
loopback target. It cannot audit DNS names or remote hosts. M13 adds validated
OCSP staple and leaf revocation/transparency metadata, optional policy, and
explicitly opted-in loopback-only OCSP/CRL lookups. M14 adds opt-in TLS checks
for every resolved DNS address and bounded PostgreSQL, SMTP, and IMAP TLS
upgrades. M15 adds offline certificate, private-key, and PKCS#10 CSR
inspection plus report/history diffing. M16 adds exact SPIFFE ID or
trust-domain verification, URI SAN evidence, DNS-verified SNI overrides, and
mTLS SVID fixtures. M17 adds hybrid post-quantum readiness and handshake
budgets. M18 adds opt-in bounded concurrency and JUnit XML, SARIF, and
OpenMetrics outputs. M19 adds supervised continuous monitoring, retention,
credential reloads, and signed transition webhooks. M20 adds a separately
secured remote history listener and embedded read-only explorer.

## Setup

Install Go using the [official instructions](https://go.dev/doc/install), plus
Git. The module baseline is **Go 1.27.0**; use the latest stable patch in the
1.27 series or a newer supported stable release. Check
[downloads](https://go.dev/dl/) and the
[support policy](https://go.dev/doc/devel/release#policy) before installing.
Go supports each major release until two newer major releases exist.

These commands work in PowerShell on Windows and a shell on Linux or macOS:

```text
git clone https://github.com/vbhandari/tlswatch.git
cd tlswatch
go version
go mod edit -json
```

If you already have a checkout, run the final two commands from its root.
`go mod edit -json` displays module metadata; it does not run the project.
Generate disposable lab material and check the implementation from the root:

```text
go run ./cmd/labcerts
go test -count=1 -v ./...
go build ./...
go vet ./...
```

Generation refuses an existing `lab/generated/` directory, even if empty.
Read the [lab guide](lab/README.md) for output, alternate directories,
certificate properties, private-key permissions, and safe cleanup. The
external dependencies include the strict YAML parser `go.yaml.in/yaml/v3`,
the pure-Go SQLite driver `modernc.org/sqlite`, and the Go OCSP package
`golang.org/x/crypto/ocsp`, recorded in `go.mod` and `go.sum`.

### Check endpoints

Start the lab server in one terminal (Ctrl+C stops it):

```text
go run ./cmd/labserver -client-ca lab/generated/ca.pem
```

Then, in another terminal:

```text
go run ./cmd/tlswatch validate -profiles examples/lab.yaml
go run ./cmd/tlswatch check -profiles examples/lab.yaml -report report.json -junit report.xml -sarif report.sarif -metrics metrics.txt -concurrency 4 -db tlswatch.db
go run ./cmd/tlswatch audit -profiles examples/lab.yaml -report audit.json
go run ./cmd/tlswatch watch -profiles examples/lab.yaml -runs 3 -interval 1m -db tlswatch.db
go run ./cmd/tlswatch monitor -profiles examples/lab.yaml -db tlswatch.db -interval 1m -max-runs 1000
go run ./cmd/tlswatch history -db tlswatch.db
go run ./cmd/tlswatch serve-history -db tlswatch.db
```

`validate` parses the profile strictly and loads its trust material without
opening connections. `check` contacts each endpoint. Every endpoint must name
an explicit `trust.ca_file`; the operating system trust store is not used.
`-db` is optional; when supplied, it stores the results and adds drift against
the previous verified observation for that endpoint. `history` reads the
stored results; `-endpoint` and `-limit` filter them.
`audit` is deliberately separate from `check`: it makes a fixed set of
additional TLS handshakes, accepts exactly one endpoint, and only connects to
a literal loopback IP. Its profile timeout bounds the complete audit. The
lab's expected findings and the audit report fields are described in the
[lab guide](lab/README.md#m12-bounded-local-tls-posture-audit).
`watch` runs its first check immediately, waits the interval after each
completed run, and stops after the required finite run count. Its defaults
and limits are documented in the [profile and report reference](docs/profiles.md).
`monitor` is a separate continuous service with jitter, credential reloads,
per-profile retention, and optional signed transition alerts; see the
[monitor guide](docs/profiles.md#continuous-monitoring-m19). For private HTTPS
webhook receivers, `-webhook-ca-file` adds a PEM CA bundle to system trust roots.
`serve-history` exposes the existing database read-only on `127.0.0.1:8080`;
`serve-remote` provides a separate TLS 1.3 mTLS listener. Both offer a
read-only explorer at `/explorer`; see the
[history API and security guide](docs/history-api.md).
Revocation lookups are passive by default; the
[profile reference](docs/profiles.md#revocation-and-transparency-m13) explains
the loopback-only opt-in and the limits of unverified SCT counts.
`-report -` writes JSON to stdout and moves the human summary to stderr. Check
and watch run sequentially by default; `-concurrency N` enables up to 32
simultaneous endpoint probes while preserving profile order in reports.
For `check`, `watch`, and `audit`, exit codes are `0` for all passing results,
`1` for a policy failure, and `2` for usage or operational errors. `inspect`
and `diff` use code `1` for invalid artifacts and regressions, respectively.
See the [profile and report reference](docs/profiles.md).

### Inspect artifacts and compare reports

`inspect` makes no network connections. It accepts PEM or DER certificate
bundles, supported private keys, and PKCS#10 requests. Use `-key` to compare a
separate private key with the bundle's first certificate or the CSR; output
contains public-key metadata and fingerprints only, never private-key bytes.
Offline inspection checks certificate dates and chain links but does not
establish trust in a configured root.

```text
go run ./cmd/tlswatch inspect -format json -key lab/generated/server-key.pem lab/generated/server-chain.pem
go run ./cmd/tlswatch diff before.json after.json
go run ./cmd/tlswatch diff -db tlswatch.db -from 1 -to 3
```

`diff` compares check reports or two SQLite run IDs, reporting pass/fail
transitions, leaf-certificate rotations, and negotiated TLS changes. Exit code
`1` indicates a failed inspection or a diff regression; `2` indicates invalid
input, usage, or an operational error.

## Learn and review

Start with the [milestone guide](docs/README.md),
[learning notes](docs/learning-notes.md), and the
[future roadmap](docs/roadmap.md). Each checkpoint ends with a small-diff
review, runnable evidence once code exists, and teach-back questions before
advancing.

**M0 through M20 are implemented.** The end-of-project teaching review remains
in the [learning notes](docs/learning-notes.md).
Integration tests create their certificates in temporary directories; they do
not require the manual `lab/generated/` output. Never commit private lab keys
or install the lab CA into OS trust.

GitHub Actions checks formatting, build, vet, and Go tests on Windows,
Linux, and macOS in [the CI workflow](.github/workflows/ci.yml). Each run
uploads `go test -json` output and a lab-generated JSON report as workflow
artifacts. A local check does not imply a remotely executed Actions run.
Native Go test output and JSON remain primary; check reports can also be
written as JUnit XML, SARIF, or OpenMetrics.

## License

[MIT](LICENSE).
