# Naru

A multi-tenant, TLS-terminating edge. It answers on the public internet,
resolves a host and path to an upstream, and forwards.

A 나루 is a ferry landing — the place where cargo crosses from water to land.
naru stores nothing. It ends one protocol and begins another.

## What it does

```
             TCP 80 / 443
                  │
        ┌─────────▼─────────┐
        │  OCI Network LB   │  L4, TLS pass-through, source IP preserved
        └────┬─────────┬────┘
             │         │
        ┌────▼───┐ ┌───▼────┐
        │ naru   │ │ naru   │  TLS termination, host/path routing
        └────┬───┘ └───┬────┘
             │         │
             └────┬────┘
                  │  HTTPS, bounded per upstream
            ┌─────▼─────┐
            │ upstreams │
            └───────────┘

        control plane: Supabase PostgreSQL + RLS
        (routing table in, nothing out)
```

* **TLS** — 1.2 and 1.3 only, `X25519MLKEM768` preferred for key exchange, ALPN
  `h2` then `http/1.1`, certificates selected per SNI name and replaceable while
  serving. One host, one certificate, checked
  where certificates enter the resolver. There is no catch-all and no bootstrap
  certificate: a handshake naming a host this edge holds nothing for is refused,
  and a request whose `Host` disagrees with the name it was handshaken under
  gets 421. The listener opens before any certificate exists.
* **Certificates** — ACME over HTTP-01 or TLS-ALPN-01, coordinated across the
  fleet. See below.
* **Routing** — host and path to upstream, first match wins, polled from one
  guarded RPC and swapped in atomically.
* **Forwarding** — per-upstream concurrency, per-upstream timeouts, hop-by-hop
  and forwarding headers rewritten, upstream responses bounded.
* **Plaintext** — HTTP-01 challenges, and a 308 to HTTPS for known hosts.

The edge holds no authoritative state. A control-plane outage is survivable:
the last table loaded keeps serving, and only *changes* stall.

## Certificates across an active-active fleet

Every edge terminates TLS for every host, so every edge needs every private
key — while the control plane coordinating them must never hold one in the
clear. Four things follow from that:

**Keys are sealed per edge.** Each edge holds an X25519 identity whose private
half never leaves the machine. Account and certificate keys are HPKE-sealed
once per edge, so PostgreSQL stores only ciphertext that no single party can
open. A compromised database yields no usable key.

**One edge issues.** A fenced lease elects an issuer. Without it, N edges would
order N certificates for the same host and exhaust the CA's duplicate budget.
The fencing generation stops an edge that stalled past its lease from acting on
a stale belief that it still leads.

**Issuance resumes, it does not restart.** Every remote transition is persisted
before the next begins, so a failover mid-order picks it up rather than
spending a fresh one.

**Any edge answers a challenge.** The CA reaches whichever edge the balancer
picks, rarely the one that ordered — so answers live in the control plane and
any edge can serve them, including for a host it does not route.

HTTP-01 is preferred because its answer is fetched during the request, with no
staleness window. TLS-ALPN-01 is the fallback for a network that blocks port
80; a handshake cannot wait on the control plane, so those answers are held in
memory and refreshed by the issuance loop instead. RFC 8555 needs only one
challenge completed per authorization, so naru answers whichever the CA offers
first in that order. DNS-01 is deliberately absent: it needs credentials for
the customer's zone, which an edge has no business holding.

**Activation is unanimous.** A certificate goes live only once every edge
serving that host has decrypted and validated it. Otherwise the fleet would
disagree about which certificate is current and a client would get whichever
node it landed on.

The leader periodically re-seals secrets for the current edge set, which is how
a rebuilt edge starts serving without anything being re-issued.

## Layout

```
src/
  main.rs        wiring: config, listeners, sync loop, ACME loop, drain
  config.rs      environment configuration; production defaults fail closed
  canonical.rs   host and path canonicalization
  request.rs     the transport-independent normalized request
  route.rs       routing table, matchers, per-upstream concurrency
  control.rs     control-plane sync: rows in, compiled table out
  supabase.rs    Auth session + RLS Data API client
  certs.rs       runtime-swappable certificate resolution
  proxy.rs       upstream forwarding and the SSRF guard
  serve.rs       dispatch: normalized request in, response out
  listen.rs      HTTP/1.1 and HTTP/2 acceptance, plaintext and TLS
  mgmt.rs        /livez /readyz /metrics
  acme/
    identity.rs  this edge's X25519 keypair
    hpke.rs      RFC 9180 sealing primitives
    secrets.rs   sealing keys to the edge set, and re-sealing
    lease.rs     the fenced lease that elects one issuer
    store.rs     ACME state in the control plane
    ca.rs        the CA seam over instant-acme, and challenge answers
    cert.rs      CSRs and chain validation
    issue.rs     the resumable issuance state machine
    activate.rs  unanimous activation into the resolver

supabase/migrations/   the control-plane schema
```

`serve.rs` takes `http` types, not hyper types. Adding HTTP/3 means adding a
listener, not a second dispatch path.

## Control-plane contract

One RPC, `naru_edge_routes`, returning rows in match order:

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

Ordering is the control plane's job, because "first match wins" is a policy
decision and it belongs where the policy is edited. Rows that fail validation
are skipped with a warning; one bad row never takes down the rest of the table.

Upstreams must be `https://` origins with no credentials, query, or fragment.

## Response headers

`request_headers` belongs to a route; `response_headers` belongs to the site and
is applied to its upstream and edge-generated responses. Plaintext HTTP-01 stays
tenant-neutral, while ordinary HTTP redirects receive every configured header
except HSTS. String values add or replace a header and `null` removes it.
Connection, framing, forwarding, redirect, and edge-owned headers remain
protected; invalid names or values are skipped.

## Configuration

Production requires a control plane and TLS. `NARU_DEV_MODE=true` is the
explicit opt-out.

| Variable | Default | |
|---|---|---|
| `NARU_EDGE_ID` | `edge-1` | identifies this edge in logs |
| `NARU_HTTP_ADDR` | `0.0.0.0:8080` | plaintext listener; empty disables |
| `NARU_HTTPS_ADDR` | — | TLS listener; required in production |
| `NARU_MGMT_ADDR` | `127.0.0.1:9090` | private; never expose |
| `NARU_SUPABASE_URL` | — | must be `https://` in production |
| `NARU_SUPABASE_PUBLISHABLE_KEY` | — | |
| `NARU_AUTH_EMAIL` / `NARU_AUTH_PASSWORD` | — | machine identity; RLS applies |
| `NARU_SYNC_INTERVAL_SECS` | `15` | routing table refresh |
| `NARU_LIMIT_CONNECTIONS` | `10000` | |
| `NARU_LIMIT_BODY_BYTES` | `16777216` | request body ceiling |

Issuance is off unless a directory is set:

| Variable | Default | |
|---|---|---|
| `NARU_ACME_DIRECTORY` | — | enables issuance; `https://` in production |
| `NARU_ACME_CONTACT` | — | comma-separated, e.g. `mailto:ops@example.com` |
| `NARU_ACME_AGREE_TOS` | `false` | required when the CA advertises terms |
| `NARU_ACME_EAB_KID` / `NARU_ACME_EAB_HMAC_KEY` | — | External Account Binding |
| `NARU_ACME_CA_BUNDLE` | — | extra trust anchors for reaching a CA that is not publicly trusted (an internal service, or a test server). Adds anchors only, and does not affect the certificates naru serves |
| `NARU_IDENTITY_KEY` | `<workdir>/identity.key` | created on first run, `0600` |
| `NARU_LEASE_TTL_SECS` | `60` | issuance lease lifetime |

Production requires a directory: issuance is the only source of certificates,
so there is nothing to serve without one. `NARU_HTTP_ADDR` must be set too —
HTTP-01 is validated over port 80.

`/readyz` reports ready only once a routing table has loaded, so an edge with
nothing to serve stays out of the load-balancer rotation.

## Not here yet

* **HTTP/3.** Blocked on the `h3` crate, which its own maintainers describe as
  experimental. `serve.rs` is already transport-independent, so this is a
  listener and a body adapter, not a rewrite. It also needs UDP/443 through the
  load balancer, a 3-tuple hash on the UDP backend set so NAT rebinding does not
  break connections, and `disable_active_migration` — which is what
  [QUIC-LB](https://quicwg.org/load-balancers/draft-ietf-quic-load-balancers.html)
  prescribes for a server with no connection-ID-aware balancer in front of it.
* **A second edge.** Everything the coordination exists for — the fenced lease,
  keys sealed per edge, unanimous activation, re-sealing for a replacement — is
  covered against the in-memory model and has been driven by *one* real edge.
  Two edges contending through PostgreSQL have never run.
* **A renewal.** No certificate has reached the renewal window yet, so the
  backoff, the resumed order and the second activation are unproven outside
  tests.
* **Wildcard and multi-SAN certificates.** One host, one certificate is enforced
  where certificates enter the resolver, so a site with many subdomains spends
  one order each. Lifting it means the control plane stating which names a
  certificate serves, rather than the resolver guessing by matching.

## Development

```bash
cargo test
cargo clippy --all-targets
```

The migration has been applied to PostgreSQL 15 and its contract checked: who
may call what, lease exclusivity and fencing, the issuance lease guarding every
ACME write, order generations, challenge visibility, and the per-host edge set
that gates activation.

One edge has run the whole path against Let's Encrypt staging on a public
address — account registration, HTTP-01 over port 80, issuance, activation, and
a restart that resumed from the stored order instead of spending a new one —
serving HTTP/2 over a post-quantum key exchange with HSTS and the route's
response headers, refusing a handshake for an unknown name, and answering 421
when the request's host disagreed with the one in the handshake.

One crypto implementation is in the tree. Building needs a C toolchain (cmake
and a C compiler) for `aws-lc-sys`.
