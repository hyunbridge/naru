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
* **HTTP/3** — optional, on the TLS listener's address over UDP, from the same
  certificate resolver. Off unless `NARU_H3=true`, and advertised with `Alt-Svc`
  only when it is on.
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

An edge terminates TLS for the hosts it is assigned, so each of those edges
needs that host's private key — while the control plane coordinating them must
never hold one in the clear, and an edge serving someone else must never be
able to open it. Four things follow from that:

**Keys are sealed per recipient.** Each edge holds an X25519 identity whose
private half never leaves the machine. Account and certificate keys are
HPKE-sealed once per recipient, so PostgreSQL stores only ciphertext that no
single party can open. A compromised database yields no usable key.

Who the recipients are depends on the secret. The ACME account key goes to the
whole fleet, because any edge may end up leading issuance. A certificate key
goes only to the edges assigned to its host: sealing it fleet-wide would mean
one compromised edge holds every tenant's key, which is a strictly larger
blast radius than the routing table it can actually serve.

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

Answers of both kinds are fetched in bulk once per tick and served from memory.
Asking the control plane per request was the alternative, and it put a database
round trip behind a URL anyone can reach with any host and any token — one
request, one query, against the control plane every edge shares. Measured on a
four-core edge: 962 req/s at 98ms, against 33,000 at 2ms for a path that answers
locally. The cost is that an answer another edge just published can take a tick
to appear, and a CA that gets a 404 retries.

HTTP-01 is preferred because port 80 is always listening, while TLS-ALPN-01
needs the CA to reach 443 and negotiate a protocol nothing else asks for — which
a network blocking 80 usually allows, so it is the fallback rather than an
unsupported case. RFC 8555 needs only one challenge completed per authorization,
so naru answers whichever the CA offers first in that order. DNS-01 is deliberately absent: it needs credentials for
the customer's zone, which an edge has no business holding.

**Each edge installs on its own.** An edge decrypts its own sealed copy of the
key, re-validates the chain, and installs it on its next pass. It does not wait
for its peers, so for a few seconds after a renewal two edges may serve two
different certificates for one host — both valid, both covering the host, both
chaining to the same CA. A client is answered correctly whichever it reaches.

That window used to be closed by a vote: every edge recorded that it held the
certificate and none of them installed until all of them had. The property was
cosmetic and the price was not. One lagging edge held up the whole fleet's
renewals, and the quorum compared vote *counts* against serving-edge counts —
so reassigning a host from one edge to another let a certificate go live on an
edge whose replacement had never validated it, which is the exact failure the
vote existed to prevent.

The leader periodically re-seals secrets for the current recipient set, which
is how a rebuilt edge starts serving without anything being re-issued. Where it
cannot — a certificate key it holds no copy of, which is any host it does not
serve itself — it re-issues instead. Nothing else would work: re-sealing needs
a decryptable copy, and every edge holding one is already a recipient. The
alternative was leaving a new edge unable to serve until that certificate
happened to renew — up to the whole renewal window with a node in rotation that
cannot answer for the host.

## The canonicalization contract with the origin

naru decides where a request goes from its canonical path; a static origin like
haein decides which asset it is from the same path. Both canonicalize, each
with its own copy of the rules, so they can only agree by construction if
something checks. `canonical-vectors.json` is that something: byte-identical
here and in haein, compiled into both test suites, with the SHA-256 pinned on
each side so a one-sided edit fails a test rather than drifting.

`proxy.rs` rewrites every `%` in the forwarded path as `%25` so the origin's own
decode pass lands back on the string naru decided on. That only works while a
canonical path is a fixed point of the round trip; when it stops being one, the
re-encoding is no longer a no-op but a rewrite. The suite asserts it over every
vector.

## Layout

```
src/
  main.rs        wiring: config, listeners, sync loop, ACME loop, drain;
                 `now` and `chain`, the two crate-wide three-liners
  config.rs      environment configuration; production defaults fail closed
  canonical.rs   host and path canonicalization
  request.rs     the transport-independent normalized request
  route.rs       routing table, matchers, per-upstream concurrency
  control.rs     control-plane sync: rows in, compiled table out
  supabase.rs    Auth session + RLS Data API client
  certs.rs       runtime-swappable certificate resolution
  proxy.rs       upstream forwarding and the SSRF guard
  serve.rs       dispatch: normalized request in, response out
  metrics.rs     counters; everything writes, only mgmt.rs reads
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
    activate.rs  opening this edge's sealed copy into the resolver

contract/              captured control-plane RPC responses (see below)
web/                   the administrator's console: sites, routes, edges,
                       certificate state. Static, talks to Supabase directly.
```

`serve.rs` takes `http` types, not hyper types. HTTP/3 was the test of that: it
came out as one listener and one body adapter in `listen.rs`, and `serve.rs`,
`route.rs` and `proxy.rs` were not touched. A request over QUIC is normalized by
the same code, checked against the same handshake name, and answered from the
same routing table.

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

Upstreams must be origins with no credentials, query, or fragment, and
`https://` unless the edge's own `NARU_INTERNAL_UPSTREAMS` lists that origin.

## Internal upstreams

An edge often has to reach something over a network its operator controls: a
static worker on its own box, a cache on the same private subnet. Those speak
`http://` on private addresses, which the forwarding guard refuses — plaintext
to a *public* origin would silently downgrade a connection the client believes
is protected end to end, and a public-looking name resolving to
`169.254.169.254` is the SSRF an edge exists on the wrong side of.

`NARU_INTERNAL_UPSTREAMS` names the exceptions, as origins written the way the
control plane writes them:

```
NARU_INTERNAL_UPSTREAMS=http://haein:8080,https://10.0.0.5:6081
```

An upstream whose origin is on that list may be `http://`, may resolve to a
private address, and is connected without the public-address filter. Everything
else keeps the guard. A row naming an unlisted plaintext origin is skipped with
a warning, like any other row the table cannot use.

**It is configuration on the edge, not a column in the control plane.** That is
the whole design, and it is not a matter of taste. The routing table is data an
edge is handed; an edge already trusts it to say which *public* origin a host
resolves to, and a control plane that has been taken over can abuse that to
point a tenant's traffic somewhere else. A flag in the same table would extend
that trust to "reach inside this edge's own network" — one row and a host that
already has a certificate, and `https://example.com/x` reads the instance
metadata service. Keeping the answer in the environment means the compromised
control plane can name `169.254.169.254` all it likes and no edge connects to
it. The cost is that adding an internal route is two places: the console, and
the environment of each edge that should serve it.

Both clients are built once at startup and the guarded one is never modified,
because the filter lives in the connector: there is no way to disarm it for one
request without disarming it for the pool. Redirects are not followed on either
client, so a listed origin cannot bounce naru somewhere it would not connect to
directly. What the list does not solve is rebinding — a name on it may resolve
wherever its operator points it, so list only names you control.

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
| `NARU_WORKDIR` | `./data` | holds the identity key and the auth session |
| `NARU_H3` | `false` | answer HTTP/3 on `NARU_HTTPS_ADDR` over UDP |
| `NARU_INTERNAL_UPSTREAMS` | *empty* | origins reachable over the operator's own network |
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

## Adding and removing an edge

An edge is a machine identity: a GoTrue account, a row in `edges`, and the
sites it is assigned to. People and workers authenticate through the same
GoTrue but never as the same account — the schema refuses an account that is
both, because one that was could name a key it holds as a sealing recipient and
read every certificate key the leader seals to it. Giving worker accounts their
own email domain is a readable convention, not the boundary.

**Adding one:**

1. Create the auth user in the Supabase dashboard, or through the Admin API
   with the secret key. Not from the console: sign-up is off, and an account
   the console could mint is one it could then bind to itself.
2. Create the row — console, Edges, an id and that user's uuid. The id is what
   `NARU_EDGE_ID` must be; `naru_edge_enroll` refuses to enrol under any other
   name. Do this *before* the machine first logs in: the database role is
   decided when the token is issued, so a worker that authenticates before its
   row exists gets a person's role and every call is refused until its token
   refreshes.
3. Assign it to sites, which is what gives it both a routing table and a place
   in the recipient set for those hosts' keys.
4. Set its environment and start it. It generates its own identity, publishes
   the public half, and starts stamping a heartbeat. No key material is handed
   to it, then or ever.
5. Within one re-seal interval the leader either seals each assigned host's
   certificate key to it or re-issues that certificate. The new edge installs
   it on its own next pass.

**Removing one:**

1. Clear `active` in the console. This bites on the edge's next call rather
   than at its next token refresh — `naru_current_edge` reads the column every
   time — and it drops the edge from the recipient set for those hosts' keys.
   There is no token to revoke.
2. Stop the process, and delete the session file and the identity key from the
   machine.
3. Delete the row, then the auth user, in that order: `edges.auth_user_id` is
   `on delete restrict`, which is what stops an account disappearing out from
   under a live edge. Deleting the row cascades its site assignments.

What that does not do is take back the certificate keys the edge already held.
It had them in memory while it ran, and nothing in a control plane can reach
into a machine that has left. Decommissioning a node you consider compromised
means rotating: delete that host's row in `acme_orders` — SQL, since the ACME
tables are not reachable over the API — and the next leader pass issues a fresh
key sealed to the edges that remain. The old certificate keeps serving until
the new one activates.

## Container

```bash
docker build -t naru .
docker run --rm --env-file naru.env \
  -p 80:8080 -p 443:8443 -p 443:8443/udp \
  -v naru-data:/data \
  --cap-drop ALL --read-only \
  naru
```

Debian 13 builds it and a distroless Debian 13 runs it, which is the same suite
on both sides: aws-lc-sys is C against glibc, so a runtime older than the
builder is the way this quietly breaks. The binary needs three libraries — libc,
libm, and the libgcc_s the release profile wants because it unwinds on panic
rather than aborting — so the base is `base-nossl` with libgcc_s copied in
rather than `cc`, which supplies it alongside OpenSSL 3, libstdc++, libgomp,
zlib and zstd that nothing here links. That is 50.2 MB against 67.4 MB on disk,
and 10.6 against 15.5 compressed. What is not in the image is the point: no
shell, no package manager, no OpenSSL.

What `ldd` does not say is what an image like this actually breaks on. Two
things here are reached at runtime and named nowhere in the binary: `getaddrinfo`
resolves every upstream and glibc answers it by dlopening libnss_files and
libnss_dns, and the ACME client verifies the CA against the *system* trust store
rather than the anchors compiled into the binary — the proxy and the control
plane use those, instant-acme does not. Both were tested by running against a
real CA from inside the image.

`static` was measured too, since it also ships the trust store and
`nsswitch.conf`: what it lacks is glibc, and that image plus six copied files
does run — 31.8 MB on disk against 50.2, but 9.23 MB against 10.6 compressed,
which is the number that gets pulled. The remainder is gconv modules that never
execute. It is not worth owning a per-architecture interpreter path for, and a
hand-copied libc has no entry under `/var/lib/dpkg/status.d`, so a scanner that
would have reported a glibc CVE stops seeing glibc at all.

The listeners default to 8080 and 8443 so the container needs no capability at
all. Granting NET_BIND_SERVICE to a process that terminates TLS for other
people's traffic buys nothing that publishing a port does not. `--read-only`
holds because `NARU_WORKDIR` is the only path written, and it is the volume.

That volume is what makes the container the same edge across a restart: it
holds the identity key and the auth session. Losing it is not an outage — the
edge enrols a fresh identity and the leader re-seals or re-issues for it, which
is the rebuilt-edge path above — but it costs a re-seal interval each time, so
it is a volume rather than a `tmpfs`.

`/livez` and `/readyz` are on `NARU_MGMT_ADDR`, which stays on loopback and is
therefore unreachable from outside the container. An orchestrator that probes
over the network needs it moved to `0.0.0.0:9090`, and that port left
unpublished. There is no `HEALTHCHECK` in the image: running one would mean
adding a shell or a copy of curl, which is a larger surface than the check.

## Building for a fleet you know

`cargo build --release` produces a binary that runs anywhere x86-64 runs, which
means it uses none of what the machine it will actually run on has. Two build
options close most of the distance to nginx, and both were measured on the
fleet they were chosen for — an OCI `E2.1.Micro`, AMD EPYC 7551, proxying to an
origin on the next host, against nginx doing the same work on the same box:

```
                              instructions/req
generic x86-64                         127,500
+ target-cpu=znver1                    124,400   -2.4%
+ profile-guided optimization          107,500  -13.5%
nginx, as the distribution ships it    100,300
```

`target-cpu` is the free half. The edges have AVX2, BMI2, ADX and SHA-NI and a
baseline build reaches for none of them:

```
RUSTFLAGS="-C target-cpu=znver1" cargo build --release
```

The binary then requires that machine's instruction set. If the fleet is not
uniform, drop it rather than discovering the mismatch as `SIGILL`.

The image takes the same choice as a build argument, so the portable one stays
the default and the tuned one is asked for by name:

```
docker build -t naru:latest .                                   # x86-64 baseline
docker build --build-arg TARGET_CPU=znver1 -t naru:znver1 .     # the edges
```

The other half is profile-guided optimization, and it is worth the ceremony:
it is the largest single improvement any change to this codebase has produced,
larger than replacing the HTTP client. It reorders the binary around the paths
the traffic actually takes, which is why it costs 7% more instructions than
nginx and still fewer cycles — the work per cycle goes up rather than the work
going down.

```
# 1. an instrumented build
RUSTFLAGS="-C target-cpu=znver1 -Cprofile-generate=/tmp/pgo" \
  cargo build --release

# 2. run it under traffic that looks like the traffic it will serve: proxied
#    requests, some large bodies, some fresh handshakes, some 404s, some
#    plaintext redirects. A profile of one path optimizes one path.

# 3. merge, with the llvm-profdata of the toolchain that built it — a newer
#    one writes a format the compiler rejects, and it only warns
"$(rustc --print sysroot)/lib/rustlib/*/bin/llvm-profdata" \
  merge -o naru.profdata /tmp/pgo

# 4. rebuild
RUSTFLAGS="-C target-cpu=znver1 -Cprofile-use=$PWD/naru.profdata" \
  cargo build --release
```

Check step 3 landed: `-Cprofile-use` with an unreadable profile is a warning,
not an error, and the build that follows is an ordinary one.


## Not here yet

* **Wildcard and multi-SAN certificates.** One host, one certificate is enforced
  where certificates enter the resolver, so a site with many subdomains spends
  one order each. Lifting it means the control plane stating which names a
  certificate serves, rather than the resolver guessing by matching.
* **HTTP/3 in front of a load balancer.** It is served, but UDP/443 has to reach
  the edge, the backend set needs a 3-tuple hash so NAT rebinding does not break
  connections, and a balancer that is not connection-ID aware wants
  `disable_active_migration` — what
  [QUIC-LB](https://quicwg.org/load-balancers/draft-ietf-quic-load-balancers.html)
  prescribes. None of that is configured here, which is why `NARU_H3` is off by
  default.

## Development

```bash
cargo test
cargo clippy --all-targets
```

The migration has been applied to PostgreSQL 15 and its contract checked: who
may call what, lease exclusivity and fencing, the issuance lease guarding every
ACME write, order generations, challenge visibility, and the per-host recipient
set a certificate key is sealed to.

One edge has run the whole path against Let's Encrypt staging on a public
address — account registration, HTTP-01 over port 80, issuance, and installation
— serving HTTP/2 over a post-quantum key exchange with HSTS and the route's
response headers, refusing a handshake for an unknown name, and answering 421
when the request's host disagreed with the one in the handshake.

Resumption was exercised there too, against real orders rather than a test CA.
An order the CA had already finalized was picked up from its stored URL and its
certificate collected without a new order being spent; a stored URL naming an
order that no longer exists was answered with `No order for ID …`, and the edge
ordered again rather than retrying a dead order forever. The third case — an
order the CA has marked invalid — is covered against Pebble only, because
producing one at a real CA means deliberately failing a validation and spending
that account's failed-validation budget to prove a branch the same `match`
already covers.

One crypto implementation is in the tree. Building needs a C toolchain (cmake
and a C compiler) for `aws-lc-sys`.
