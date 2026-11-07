# Disposable certificate lab (M1)

M1 implements **certificate generation only**, using Go's standard library.
There is no HTTPS server, probe, TLS protocol scenario, client certificate,
intermediate CA, or mTLS behavior yet. Tests verify the generated certificate
chain in memory; they do not make a network request.

## Generate

From the repository root, using a supported Go 1.27 toolchain or newer:

```text
go run ./cmd/labcerts
```

This command works in PowerShell on Windows and shells on Linux/macOS. It
creates a **new** `lab/generated/` directory containing:

| File | Purpose |
| --- | --- |
| `ca.pem` | Self-signed disposable root CA certificate; explicit test trust anchor. |
| `ca-key.pem` | Root CA private key; can sign lab certificates, so keep private. |
| `server.pem` | Certificate signed by the root for localhost server authentication. |
| `server-key.pem` | Matching server private key; keep private. |

Expected success output begins with `Created disposable CA and localhost server
certificate in` and includes a reminder not to install the CA into OS trust or
commit keys. A repeat invocation fails with `existing paths are refused`, exits
nonzero, and leaves existing files unchanged. Even an empty output directory is
refused; do not create it in advance.

To choose a different **new** directory, use `-out`, for example:

```text
go run ./cmd/labcerts -out "lab/generated/second run"
go run ./cmd/labcerts -h
```

The nested example remains under the ignored directory. A custom path outside
`lab/generated/` is **not automatically protected by this repository's ignore
rules**. Prefer a private directory outside the checkout, or explicitly review
its ignore status. No overwrite flag exists. On generation/write failure the
error identifies the directory, which may contain incomplete material; inspect
and remove that exact disposable output before retrying.

## What the certificates establish

Both keys are independently generated ECDSA P-256 keys using `crypto/rand`.
Serials are random, positive, and at most 128 bits. The root is valid for 24
hours and the server for 12 hours; both start five minutes before generation to
allow small clock differences. They are deliberately disposable, not
production credentials.

The root is marked as a CA with certificate-signing usage and a zero
intermediate path-length constraint. The server is not a CA, has digital
signature usage, and has only **serverAuth EKU**. Its **SANs** are the DNS name
`localhost` and IP addresses `127.0.0.1` and `::1`. A Common Name is merely a
label here, not the hostname verification mechanism.

A caller must trust this root explicitly, then verify the requested hostname
and server usage. The tests construct an `x509.CertPool`, add `ca.pem`, and use
`x509.Certificate.Verify`. They also prove that the same server is rejected
with a different root or hostname, for client authentication, or outside its
validity period. These results demonstrate certificate properties, not an HTTPS
handshake, negotiated TLS version, or application authorization.

## Evidence and CI

Run from the repository root:

```text
go test -count=1 -v ./...
go test -count=1 -json ./...
go build ./...
go vet ./...
```

Expected evidence: passing tests for CA/server properties and matching keys,
localhost/loopback verification, negative verification cases, fresh random
material, output errors, unchanged files after overwrite refusal, and the
compiled CLI's default/custom output and exit behavior. Tests use disposable
temporary directories and do not install trust or print private keys.

[GitHub Actions](../.github/workflows/ci.yml) checks formatting, build, vet, and
tests on Windows, Linux, and macOS with the latest Go 1.27 patch. Actions are
pinned to reviewed official commit revisions, repository access is read-only,
checkout credentials are not persisted, and dependency caching is disabled
because there is no `go.sum`. No private keys or other artifacts are uploaded.
Native Go output and JSON are the first reporting formats; JUnit remains
deferred. Local checks do not imply that a remote Actions run has executed.

## Private keys and cleanup

Never commit or upload generated private keys, and **never install this lab CA
into OS trust**. The output directory requests mode `0700` and private keys
`0600`; on Unix these restrict access to the owner (a umask may restrict further).
**Windows does not enforce these Unix mode bits as private ACLs.** Use a
directory whose inherited Windows ACL grants access only to intended users;
this generator does not modify ACLs. Inspect access before storing sensitive
material on shared machines. PEM keys are unencrypted.

For the default output only, inspect the exact directory before removing it:

PowerShell (Windows):

```powershell
Get-ChildItem -LiteralPath .\lab\generated
Remove-Item -LiteralPath .\lab\generated -Recurse
```

Linux/macOS:

```sh
ls -la -- ./lab/generated
rm -r -- ./lab/generated
```

For a custom output, inspect and remove only that specific directory, never
the repository or a broad parent. Regeneration creates new keys and a new root;
old server certificates will not be trusted by the new root.

## Review before M2a

Explain why a CA signature alone does not establish hostname validity, why SAN
and serverAuth EKU matter, and why explicit lab trust must not become global
trust. See [learning notes](../docs/learning-notes.md). Pause at M1; the next
approved exercise would be one verified HTTPS request, not mTLS yet.
