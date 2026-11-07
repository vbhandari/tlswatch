# Learning notes

Keep these notes alongside each small implementation. Record what the evidence
shows, what it does not show, and any open questions before advancing.

## M0: foundations

**At the M0 checkpoint:** Go module identity `github.com/vbhandari/tlswatch`,
Go 1.27.0 baseline, generated-file ignore rules, and learning documentation.
No TLS behavior had been implemented or tested at that point.

The stable baseline was rechecked against the official
[Go downloads API](https://go.dev/dl/?mode=json) during M0 on 2026-11-06:
it listed Go 1.27.3 and Go 1.26.10 as stable releases. Go 1.27 is the current
stable series at this checkpoint. The module's `go` directive sets the minimum
required Go version; it is not a promise to keep using an old patch. Install
the latest supported stable patch and recheck the
[support policy](https://go.dev/doc/devel/release#policy) at future checkpoints.

Module metadata is enough to establish the project's import identity. Empty
packages, placeholder tests, and an empty `go.sum` would not demonstrate working
behavior, so they were intentionally absent in M0. M1 adds a real command and
adjacent tests; it still needs no external dependencies or `go.sum`.

Two design boundaries guide the upcoming exercises:

- **Observation versus policy:** what a connection reveals is evidence; whether
  that evidence meets a requirement is a separate decision.
- **TLS identity versus application access:** authenticating a server does not
  mean an HTTP operation succeeded. Later, accepting a client certificate does
  not by itself authorize that client to perform an operation.

### M0 teach-back

1. What exists today, and which capabilities are only roadmap items?
2. What do the module path and minimum Go version tell a contributor?
3. Why is inspecting module metadata appropriate now, but claiming passing TLS
   tests is not?
4. Why must generated private keys stay out of Git and the lab CA stay out of
   OS trust?
5. Why can a TLS connection succeed while an application denies a request?

**M0 review gate:** inspect the diff and answer these questions before approving
M1. M0 had no executable CI; GitHub Actions starts with M1 code.

## M1: disposable lab CA and server certificate

**Implemented:** `go run ./cmd/labcerts` generates fresh ECDSA P-256 CA/server
keys and certificates in a new `lab/generated/` directory. Existing output is
refused. See the [lab guide](../lab/README.md) for commands, short validity
periods, file roles, permission limitations on Windows, and exact-path cleanup.

The **CA** is the explicit trust anchor used by tests, not an addition to OS
trust. The **SAN** identifies the server: `localhost`, `127.0.0.1`, or `::1`.
A trusted signature does not make a different hostname valid. The server's
**serverAuth EKU** restricts its intended certificate usage; it is not a client
credential or proof of application authorization.

Tests show a two-certificate verified chain with the correct root and name,
and rejection for a wrong root/name, client-auth usage, or invalid time.
They check matching private keys, constraints, fresh material, overwrite/error
behavior, and the compiled CLI. This is offline certificate verification,
**not a network handshake or TLS 1.3 result**. GitHub Actions configuration now
checks formatting, build, vet, and tests on Windows/Linux/macOS; local evidence
is distinct from a remotely executed Actions run. Go output and JSON come
first, with JUnit still deferred.

### M1 teach-back

1. Which file is the trust anchor, and which files must remain private?
2. Why does the correct root still reject `wrong.example`?
3. How do SAN and serverAuth EKU answer different verification questions?
4. What changes when you delete the disposable output and regenerate it?
5. Why do passing certificate tests not prove an HTTPS request succeeded?
6. Why do Unix key modes not guarantee private Windows ACLs?

**Review gate:** run the lab command and tests, inspect the small diff, and
answer these questions before approving M2a. M2a will make one verified HTTPS
request. Client EKU, mTLS, and authorization scenarios remain M3 work.
