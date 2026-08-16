# Working on Naru

Naru is a multi-tenant, TLS-terminating edge. It answers on the public internet,
resolves a host and path to an upstream, and forwards. `README.md` describes
what it does; this file is about how to change it without breaking the parts
that are load-bearing.

## Build and check

```bash
cargo test                      # unit tests, all inline
cargo clippy --all-targets      # kept clean; a warning is a defect
cd web && pnpm build            # the console: tsc -b && vite build
```

Building needs a C toolchain (cmake and a C compiler) for `aws-lc-sys`.

## The two rules that most changes run into

**One crypto implementation.** Everything sits on `aws-lc-rs`: rustls,
rustls-webpki, instant-acme, rcgen, x509-parser. `ring` is not in the tree and
should not come back. A dependency that pulls it in — usually as a default
feature — needs `default-features = false` and the aws-lc variant. This is what
lets the edge offer `X25519MLKEM768`, which `ring` cannot.

**One host, one certificate.** Enforced in `certs.rs::install_for_host`, which
refuses a leaf covering anything but the host it is filed under. Two things rest
on it: the 421 check in `serve.rs` compares the handshake name to the request
host as strings, and no tenant's certificate can be presented for another's. Do
not relax it without changing both.

## Where things live

`serve.rs` takes `http` types, not hyper types, and knows nothing about
transports. HTTP/3 was the test of that and cost one listener plus one body
adapter in `listen.rs`. Keep it that way: a fourth transport should not touch
`serve.rs`, `route.rs` or `proxy.rs`.

`acme/` is the part with the interesting invariants. Read `acme/mod.rs` first —
it explains why issuance is coordinated rather than per-node.

The control plane is one file, `supabase/migrations/0001_init.sql`. It is edited
in place rather than migrated: nothing has shipped. Every table is closed by RLS
and reached only through `security definer` functions that check their own
caller.

## Things that have bitten, and the shape of the lesson

* **A test CA is not a CA.** Pebble accepted a CSR whose subject was rcgen's
  default `CN=rcgen self signed cert`; Let's Encrypt reads the common name as an
  identifier and refused every finalize. Two earlier defects surfaced the same
  way. Changes to `acme/` are not proven until they have run against a real
  directory.
* **A feature you did not ask for can hold your build up.** `verify_signature`
  compiled only because rcgen happened to enable `x509-parser/verify`. Name the
  features you use.
* **The serving path must not be able to reach the control plane.** The
  HTTP-01 answer used to be a per-request query, which any unauthenticated
  client could ask for at any rate: 962 req/s against 33,000 for a path that
  answers locally. Answers are fetched in bulk once per tick and read from
  memory.
* **Liveness and intent are different facts.** `edges.active` is an operator's
  statement that an edge belongs in the fleet; `last_seen_at` is the edge's own
  statement that it is running. Activation waits on the second. Sealing uses
  neither — it goes to every active edge, because an omitted recipient can never
  recover its copy, while a wasted one costs a ciphertext nobody opens.
* **Two sets that look alike may want opposite things.** The above was one
  query for both until a re-seal landing in a three-second gap sealed a secret
  to a dead edge alone.

## Testing

Tests are inline, no fixtures, no framework. The bar is one runnable check for
anything with a branch, a loop, or a security consequence — not a suite per
function. `acme/store.rs` carries an in-memory model of the control-plane
contract so multi-edge coordination can be exercised without a database; what
that model deliberately does not cover is documented on the type.

Some properties only exist in PostgreSQL — the lease guard on ACME writes, the
liveness window, order generations. Those are verified against a real instance,
not modelled twice.

## Prose

Comments say why, not what. If a line explains what the code already says,
delete it. The ones worth writing are the ones that stop someone undoing a
decision on purpose: what was tried, what broke, what the alternative cost.

Commit messages are the same idea at a larger scale. Subject in the imperative,
then the reasoning — including, when it applies, that an earlier commit's
claim turned out to be wrong.
