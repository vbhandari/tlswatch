# TLS Watch

TLS Watch is a Go TLS/mTLS posture and regression tool. It makes active
connections and records observations separately from policy decisions.
Server authentication is distinct from application behavior and authorization.
The first target is a native Windows, Linux, and macOS CLI with a reproducible
Go-generated HTTPS lab, starting with TLS 1.3.

**Current checkpoint: M12 (bounded local TLS posture audit).** The `labcerts`
command generates a disposable three-tier lab PKI (root CA, intermediate CA,
localhost server, and client-auth certificate) plus invalid-chain fixtures,
and `labserver` serves that material on a loopback HTTPS port.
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
loopback target. It cannot audit DNS names or remote hosts. Remote API access
and an always-on monitoring service remain outside the current roadmap.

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
external dependencies are the strict YAML parser `go.yaml.in/yaml/v3` and the
pure-Go SQLite driver `modernc.org/sqlite`, recorded in `go.mod` and `go.sum`.

### Check endpoints

Start the lab server in one terminal (Ctrl+C stops it):

```text
go run ./cmd/labserver -client-ca lab/generated/ca.pem
```

Then, in another terminal:

```text
go run ./cmd/tlswatch validate -profiles examples/lab.yaml
go run ./cmd/tlswatch check -profiles examples/lab.yaml -report report.json -db tlswatch.db
go run ./cmd/tlswatch audit -profiles examples/lab.yaml -report audit.json
go run ./cmd/tlswatch watch -profiles examples/lab.yaml -runs 3 -interval 1m -db tlswatch.db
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
`serve-history` exposes the existing database read-only on `127.0.0.1:8080`;
see the [history API contract](docs/history-api.md).
`-report -` writes JSON to stdout and moves
the human summary to stderr. Exit codes: `0` every endpoint passed, `1` an
endpoint failed policy, `2` a usage, profile, material, database, or
report-writing error. See the [profile and report reference](docs/profiles.md).

## Learn and review

Start with the [milestone guide](docs/README.md),
[learning notes](docs/learning-notes.md), and the
[future roadmap](docs/roadmap.md). Each checkpoint ends with a small-diff
review, runnable evidence once code exists, and teach-back questions before
advancing.

**M0 to M12 are implemented.** The next project step is the deferred end-of-project
teaching review in the [learning notes](docs/learning-notes.md).
Integration tests create their certificates in temporary directories; they do
not require the manual `lab/generated/` output. Never commit private lab keys
or install the lab CA into OS trust.

GitHub Actions checks formatting, build, vet, and Go tests on Windows,
Linux, and macOS in [the CI workflow](.github/workflows/ci.yml). Each run
uploads `go test -json` output and a lab-generated JSON report as workflow
artifacts. A local check does not imply a remotely executed Actions run.
Native Go test output and JSON come first; JUnit is deferred.

## License

[MIT](LICENSE).
