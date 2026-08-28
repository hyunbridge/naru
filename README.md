# Naru

A multi-tenant, TLS-terminating edge. It answers on the public internet,
resolves a host and path to an upstream, and forwards bounded requests.

## Features

- TLS 1.2 and 1.3 with `X25519MLKEM768` preferred. Certificates are selected
  per SNI name and replaced without restarting.
- Automatic ACME certificates over HTTP-01 or TLS-ALPN-01.
- Ordered host and path routing synchronized from Supabase and swapped into
  memory atomically.
- Per-upstream concurrency and timeouts, bounded request bodies, SSRF guards,
  and strict forwarding-header handling.
- Optional HTTP/3 when built with `--features h3` and enabled with
  `NARU_EXPERIMENTAL_H3=true`.

The serving path reads only in-memory routes, certificates, and challenge
answers. Supabase is polled on a timer, so client traffic never triggers a
database request and the last valid table survives a temporary outage.

## Deployment

Naru is deployed as a single binary or container. Runtime integration uses the
configured Supabase URL, publishable key, and machine credentials.

Required production settings:

```text
NARU_SUPABASE_URL=https://example.supabase.co
NARU_SUPABASE_PUBLISHABLE_KEY=...
NARU_AUTH_EMAIL=...
NARU_AUTH_PASSWORD=...
NARU_HTTP_ADDR=0.0.0.0:80
NARU_HTTPS_ADDR=0.0.0.0:443
NARU_ACME_DIRECTORY=https://acme-v02.api.letsencrypt.org/directory
NARU_ACME_CONTACT=mailto:ops@example.com
NARU_ACME_AGREE_TOS=true
```

`NARU_WORKDIR` must be persistent and writable. It holds the HPKE identity and
authenticated Supabase session.

## Routing contract

`naru_edge_routes` returns rows in match order:

```json
[
  {
    "host": "example.com",
    "pattern": "/api/*",
    "upstream": "https://api.example",
    "strip_prefix": true,
    "preserve_host": false,
    "timeout_ms": 30000,
    "max_concurrent": 64,
    "request_headers": {
      "x-origin-key": "public-route-token",
      "x-remove-client": null
    },
    "response_headers": {
      "content-security-policy": "default-src 'self'",
      "strict-transport-security": "max-age=31536000"
    }
  }
]
```

`pattern` accepts an exact canonical path, a terminal prefix such as `/api/*`,
or `/*`. Invalid rows are skipped and counted; they do not remove valid rows.

Upstreams must be HTTP(S) origins with no credentials, query, or fragment.
Private or plaintext origins must also appear in `NARU_INTERNAL_UPSTREAMS`:

```text
NARU_INTERNAL_UPSTREAMS=http://origin:8080,https://10.0.0.5:6081
```

Redirects are never followed. List only names whose DNS the operator controls;
the allow list does not prevent DNS rebinding.

The captured response shapes under `contract/` are compiled into the test
suite. See [SUPABASE.md](SUPABASE.md) for the complete runtime interface.

`request_headers` belongs to a route; `response_headers` belongs to the site and
is applied to its upstream and edge-generated responses. Plaintext HTTP-01 stays
tenant-neutral, while ordinary HTTP redirects receive every configured header
except HSTS. String values add or replace a header and `null` removes it.
Connection, framing, forwarding, redirect, and edge-owned headers remain
protected; invalid names or values are skipped.

## Certificates

ACME account and certificate keys are HPKE-sealed per eligible edge before
being persisted. A fenced lease ensures only one edge issues at a time, while
every assigned edge installs its own decryptable copy independently.

One host maps to one certificate. Unknown SNI names are refused, and a request
whose `Host` differs from the TLS handshake name receives 421.

HTTP-01 is preferred and TLS-ALPN-01 is the fallback. DNS-01 is intentionally
unsupported because it would require tenant DNS credentials on the edge.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `NARU_WORKDIR` | `./data` | identity and auth-session directory |
| `NARU_EDGE_ID` | `edge-1` | edge identity |
| `NARU_HTTP_ADDR` | `0.0.0.0:8080` | plaintext and HTTP-01 listener |
| `NARU_HTTPS_ADDR` | — | TLS listener; required in production |
| `NARU_MGMT_ADDR` | `127.0.0.1:9090` | `/livez`, `/readyz`, and `/metrics` |
| `NARU_INTERNAL_UPSTREAMS` | empty | explicitly trusted private/plaintext origins |
| `NARU_SYNC_INTERVAL_SECS` | `15` | Supabase refresh interval |
| `NARU_LIMIT_CONNECTIONS` | `10000` | concurrent connection ceiling |
| `NARU_LIMIT_BODY_BYTES` | `16777216` | request body ceiling |
| `NARU_DEV_MODE` | `false` | permits startup without Supabase or TLS for transport tests |

ACME settings:

| Variable | Default | Purpose |
|---|---|---|
| `NARU_ACME_DIRECTORY` | — | directory URL; required in production |
| `NARU_ACME_CONTACT` | — | comma-separated contacts |
| `NARU_ACME_AGREE_TOS` | `false` | acknowledgement of advertised terms |
| `NARU_ACME_EAB_KID` / `NARU_ACME_EAB_HMAC_KEY` | — | External Account Binding |
| `NARU_ACME_CA_BUNDLE` | — | additional trust anchors for the ACME service |
| `NARU_IDENTITY_KEY` | `<workdir>/identity.key` | persistent X25519 identity, mode `0600` |
| `NARU_ACME_PROFILE` | — | CA-specific issuance profile |
| `NARU_ACME_RENEWAL_WINDOW_DAYS` | `30` | renewal threshold, 1–75 days |
| `NARU_LEASE_TTL_SECS` | `60` | issuance lease lifetime |

## Container

```bash
docker build -t naru .
docker run --rm --env-file naru.env \
  -p 80:8080 -p 443:8443 \
  -v naru-data:/data \
  --cap-drop ALL --read-only \
  naru
```

The runtime image contains no shell, package manager, or OpenSSL.
`NARU_WORKDIR` is its only writable path and should use a persistent volume.

## Development

```bash
cargo test
cargo clippy --all-targets
```

Building needs cmake and a C compiler for `aws-lc-sys`. ACME changes require a
real-directory staging run in addition to unit tests.
