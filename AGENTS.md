# Working on Naru

Naru is a multi-tenant, TLS-terminating edge: it answers on the public
internet, resolves a host and path to an upstream, and forwards. `README.md`
says what it does; this file says how to change it without breaking what is
load-bearing.

## Build and check

```bash
cargo test                      # unit tests, all inline
cargo clippy --all-targets      # kept clean; a warning is a defect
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

**The serving path must not perform configuration I/O.** Whatever an
unauthenticated client can trigger is answered from memory; route sources are
polled from Supabase on a tick.

**A test CA is not a CA.** Pebble accepts what Let's Encrypt refuses. Changes
to `acme/` are not proven until they have run against a real directory.

**A recipient set is not a quorum.** Each edge installs secrets it can open
without waiting for peers. Sealing uses the complete assigned recipient set,
not a liveness-filtered subset; an omitted edge cannot recover a copy by
re-sealing unless another eligible edge can decrypt it.

**Canonicalization is a forwarding contract.** Haein carries the same rules,
and the edge only forwards safely because its canonical path survives the
origin's decode pass unchanged. `canonical-vectors.json` is byte-identical in
both repositories and compiled into both test suites. Do not relax a rule in
`canonical.rs` — a dot segment, a duplicate slash, an encoded separator —
without updating both copies, both digests, and the round-trip tests.

## Where things live

`serve.rs` takes `http` types, not hyper types, and knows nothing about
transports; a fourth transport should not touch `serve.rs`, `route.rs` or
`proxy.rs`. Read `acme/mod.rs` before changing `acme/`.

`serve.rs` is dispatch and nothing else. Metrics belong in `metrics.rs`,
listener limits in `listen.rs`, and shared helpers in the crate root. Put a new
type with its consumers.

`supabase/` is the complete public, standalone control plane; installing Naru
must never require access to another repository. Its core and Naru migration
modules are release artifacts also consumed by the private integrated control
plane, where an explicit drift check pins their bytes. `contract/` contains RPC
responses captured by `supabase/test.sh`, and `src/contract.rs` deserializes
them into production types. Change something the client reads only together
with those captures and their pinned digest.

## Testing

Inline, no fixtures, no framework. One runnable check for anything with a
branch, a loop, or a security consequence — not a suite per function.
`acme/store.rs` contains Supabase adapter and the in-memory test model.
Persistence branches and security consequences need direct tests. Run
`supabase/test.sh` against PostgreSQL for schema, RLS, seed, and RPC changes.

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
