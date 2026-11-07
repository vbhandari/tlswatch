# TLS Watch

TLS Watch is a planned Go TLS/mTLS posture and regression tool. It will make
active connections and record observations separately from policy decisions.
Server authentication is distinct from application behavior and authorization.
The first target is a native Windows, Linux, and macOS CLI with a reproducible
Go-generated HTTPS lab, starting with TLS 1.3.

**Current checkpoint: M1 (disposable lab certificates).** A small Go command
generates a root CA and localhost server certificate, with real tests and
GitHub Actions CI configuration. There is no HTTPS server, TLS checker, mTLS
client, or database yet. Future capabilities are planned, not implemented.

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
certificate properties, private-key permissions, and safe cleanup.
There are no external dependencies, and no `go.sum` is needed.

## Learn and review

Start with the [milestone guide](docs/README.md) and
[learning notes](docs/learning-notes.md). Each checkpoint ends with a small-diff
review, runnable evidence once code exists, and teach-back questions before
advancing.

**Next exercise (M2a, not implemented):** make one verified HTTPS request using
the generated server certificate and explicitly trusted root. First review M1
and explain SAN names, serverAuth EKU, and CA trust. Keep generated material under
`lab/generated/`; never commit private lab keys or install the lab CA into OS
trust.

GitHub Actions checks formatting, build, vet, and generator tests on Windows,
Linux, and macOS in [the CI workflow](.github/workflows/ci.yml). A local check
does not imply a remotely executed Actions run.
Native Go test output and JSON come first; JUnit is deferred.

## License

[MIT](LICENSE).
