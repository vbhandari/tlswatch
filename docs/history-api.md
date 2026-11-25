# History API and explorer (M9, M20)

The local history API exposes stored endpoint checks without allowing writes.
Start it against an existing database:

```text
go run ./cmd/tlswatch serve-history -db tlswatch.db
```

By default, the server listens on `127.0.0.1:8080`. Use `-listen` to select
another port or the IPv6 loopback address, for example
`[::1]:8080`. The listen host must be a literal loopback IP; hostnames,
wildcards, and non-loopback addresses are rejected. The database must already
exist and use a supported TLS Watch schema (history schema 1 through 4). The
server opens it in SQLite read-only mode and does not create, migrate, or write it.
Records written before M10 lack certificate anatomy fields such as
`spki_sha256`; those fields are simply absent from their observations.
Records written before M11 omit phase timings and `did_resume`, rather than
claiming a fresh handshake when resumption was not recorded.

## Routes

### `GET /api/v1/healthz`

Returns API health status without revealing database paths or other local
configuration:

```json
{"api_version":1,"status":"ok"}
```

### `GET /api/v1/history`

Returns endpoint-check records newest first. Each item contains its check and
run IDs, timestamp, endpoint identity, decision, findings, raw observation,
and optional drift. Local profile file paths are not returned. The response has an `api_version`, an `items`
array, and a `page` object.

Optional query parameters:

| Parameter | Meaning |
| --- | --- |
| `endpoint` | Exact endpoint name |
| `address` | Exact dial address |
| `server_name` | Exact verified server name |
| `limit` | Page size, 1 to 1,000; defaults to 50 |
| `cursor` | `next_cursor` from the preceding response |

The cursor is versioned, filter-bound, and opaque to clients. Reuse it with
the same filters; changing filters invalidates it. Keyset pagination remains
stable when new check records arrive between requests. The cursor is a
navigation token, not an authorization credential.

Example:

```text
curl "http://127.0.0.1:8080/api/v1/history?endpoint=api&limit=10"
```

Invalid parameters (including empty filters) return `400`; unknown resources return `404`; unsupported
methods return `405` with `Allow: GET`; a mismatched `Host` returns `421`; and
database read failures return a generic `503` without leaking SQLite details.
Errors use `application/problem+json`. Responses set `Cache-Control:
no-store`; the API does not enable CORS.

## Security and evolution

M9 is intentionally unauthenticated because the command can bind only to a
literal loopback address. This is a local-user boundary, not a way to expose
the API to a network. The handler is transport-independent, and the API has
its own `/api/v1` contract instead of inheriting the JSON report-file schema.
The separately configured M20 remote listener does not change this boundary.

HTTP request timeouts, header limits, a bounded page size, read-only SQLite
mode, Host validation, and graceful shutdown constrain the service. Ctrl+C
stops accepting requests and allows active requests a bounded shutdown period.

The complete contract is in the [OpenAPI specification](openapi.yaml).

## Remote mTLS and explorer (M20)

`serve-remote` opens an existing database read-only and requires a server
certificate, its private key, an explicit client CA bundle, and the DNS name
or IP clients will use. The name must match the server certificate, which
must be currently valid and explicitly include the serverAuth extended key
usage. The bind
address is a literal IP; it defaults to `127.0.0.1:8443`, so external access
requires an explicit non-loopback or wildcard bind.

```text
tlswatch serve-remote -db tlswatch.db -listen 127.0.0.1:8443 -host localhost -server-cert lab/generated/server-chain.pem -server-key lab/generated/server-key.pem -client-ca lab/generated/ca.pem
curl --cacert lab/generated/ca.pem --cert lab/generated/client-chain.pem --key lab/generated/client-key.pem https://localhost:8443/api/v1/history
```

The server accepts **TLS 1.3 only** and requires a verified client-auth
certificate chaining to the configured client CA. Every client trusted by
that CA has the same read-only access: there is no per-client authorization,
revocation lookup, or certificate hot reload. Use a dedicated CA and protect
the server private key; restart to rotate credentials. Choose firewall and
network access appropriate to the sensitivity of stored history. Host
validation requires the configured `-host` and listener port.

Both listeners serve the self-contained explorer at `/explorer`, using the
same-origin history API with no external assets or services. It filters by
endpoint, paginates older checks, and displays verified chains, expiry
countdowns, findings, and recorded drift/rotations, including replica chains.
For remote browser access, configure the browser to trust the server CA and
present an authorized client certificate. The local listener remains
unauthenticated and loopback-only; do not proxy it to an untrusted network.
