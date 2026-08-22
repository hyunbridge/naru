# Working on Naru

Naru is a multi-tenant, TLS-terminating edge: it answers on the public
internet, resolves a host and path to an upstream, and forwards. `README.md`
says what it does; this file says how to change it without breaking what is
load-bearing.

## Build and check

```bash
cargo test                      # unit tests, all inline
cargo clippy --all-targets      # kept clean; a warning is a defect
cd web && pnpm build            # the console
```

Building needs cmake and a C compiler, for `aws-lc-sys`.

## Rules

**One crypto implementation.** Everything sits on `aws-lc-rs`. `ring` must not
come back: a dependency that pulls it in needs `default-features = false` and
the aws-lc variant. This is what lets the edge offer `X25519MLKEM768`.

**One host, one certificate.** Enforced in `certs.rs::install_for_host`. The
421 check in `serve.rs` compares the handshake name to the request host as
strings, and no tenant's certificate may be presented for another's. Do not
relax it without changing both.

**Name the features you use.** A feature switched on by someone else's
dependency is not one you have.

**The serving path must not reach the control plane.** Whatever an
unauthenticated client can trigger is answered from memory; the control plane
is polled on a tick.

**A test CA is not a CA.** Pebble accepts what Let's Encrypt refuses. Changes
to `acme/` are not proven until they have run against a real directory.

**A recipient set is not a quorum.** A secret is sealed per edge, so "which
edges hold this" is a real question — but nothing waits on the answer. Each edge
installs what it can open, on its own. The version that did wait counted votes
against serving edges instead of comparing the two sets, and reassigning a host
let a certificate go live that its new edge had never seen. Sealing never
applies the liveness filter either: an omitted recipient can never recover its
copy, because re-sealing needs a decryptable one.

## Where things live

`serve.rs` takes `http` types, not hyper types, and knows nothing about
transports; a fourth transport should not touch `serve.rs`, `route.rs` or
`proxy.rs`. Read `acme/mod.rs` before changing `acme/`.

The control plane is one file, `supabase/migrations/0001_init.sql`, edited in
place rather than migrated: nothing has shipped. Every table is closed by RLS
and reached only through `security definer` functions that check their own
caller.

## Testing

Inline, no fixtures, no framework. One runnable check for anything with a
branch, a loop, or a security consequence — not a suite per function.
`acme/store.rs` models the control-plane contract in memory, and what it does
not cover is documented on the type. Properties that exist only in PostgreSQL —
the lease guard on ACME writes, the liveness window, order generations — are
verified against a real instance, not modelled twice.

## Prose

Comments say why, not what. Delete a line that explains what the code already
says; keep the ones that stop someone undoing a decision on purpose.

Commit subject is `tag: Content` — a Conventional Commits tag, then an
imperative sentence with a capital and no full stop:

    feat: Add generic structured documents
    fix: Bound the HTTP/3 listener's drain
    docs: Record Spin wasm feasibility spike

`feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`. The
body carries the reasoning, including when an earlier commit's claim turned out
to be wrong.
