# Milestone guide

## Scope and setup

**M1 implements a disposable root CA and localhost server certificate generator,
with real tests and CI configuration.** M0 foundations are retained.
No HTTPS server/probe, mTLS clients, database, or history API exists yet.
See the root [README](../README.md#setup) for cross-platform setup and module
inspection commands. Go 1.27.0 is the baseline; install its latest stable patch
or a newer supported stable release.

The planned tool actively observes TLS/mTLS endpoints, then applies policy
separately. A verified TLS server identity does not establish application
success or authorization. Start with a native Windows/Linux/macOS CLI and a
reproducible Go-generated HTTPS/TLS 1.3 lab; TLS 1.2 compatibility comes later.

## Release checkpoints

M0 and M1 are implemented; all remaining checkpoints below are planned.

| Release | Small checkpoints |
| --- | --- |
| v0.1 | **M0:** foundations (this checkpoint). **M1:** smallest CA/server certificate Go generator. **M2a:** one verified HTTPS request. **M2b:** failures, `UnverifiedCertificates`, deadlines, and cancellation. **M3a:** successful mTLS and missing-client rejection. **M3b:** invalid clients, authorization, and enforcement regression. |
| v0.2 | **M4:** strict endpoint YAML profiles. **M5:** policy and JSON reports with GitHub Actions artifacts. |
| v0.3 | **M6:** rotation. **M7:** SQLite, history, and drift. |
| v0.4 | **M8:** bounded continuous checks. **M9:** loopback read-only history API. |

SPIFFE and deliberate post-quantum testing are optional later work. This roadmap
does not authorize starting the next milestone.

At every checkpoint, review the small diff, inspect runnable evidence once code
exists, and answer the teach-back questions in [learning notes](learning-notes.md).
Pause for review before advancing; approval of M1 starts M1 only. M0 evidence
was module/documentation inspection; M1 now has runnable generation and tests.

## Testing and CI

Real Go tests and [GitHub Actions CI](../.github/workflows/ci.yml) are present
in M1. CI checks gofmt, build, vet, and tests on Windows/Linux/macOS.
Use native Go test output and `go test -json` first.
Later M5 adds report/artifact handling. JUnit is optional future XML report
interoperability, not a Java dependency or a replacement Go test framework.

## Current exercise: M1

Use the [lab guide](../lab/README.md) to run the CA/server generator and tests,
inspect evidence, and clean up. Default output is `lab/generated/` (ignored by Git). Never
commit generated private lab keys or install the lab CA into OS trust; later
clients will trust it explicitly for the lab only. Ignore rules are a safeguard,
not a guarantee: inspect staged files and do not force-add generated secrets.

M1 provides a small runnable command and real tests of certificate properties,
including server SAN names, explicit serverAuth EKU, and CA signing. Teach SAN and trust
through M1/M2; teach mTLS, client EKU, and authorization through M3. Introduce
advanced chains, ALPN, and fingerprints only when an implemented scenario needs
them.

**Next exercise (M2a, planned):** one verified HTTPS request. M1 certificate
verification tests do not yet demonstrate a network handshake or TLS 1.3.
