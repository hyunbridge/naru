# Profile-guided optimization

Release builds use one committed profile per target architecture:

- `naru-x86_64.profdata` for `linux/amd64`
- `naru-aarch64.profdata` for `linux/arm64`

Profiles are not interchangeable. rustc can accept a profile collected for the
wrong architecture without warning, so the Docker build selects the file from
BuildKit's target architecture. `PROFILE=` is the explicit no-PGO escape hatch.

Profiles are committed inputs so the same source and toolchain produce the same
binary. Refresh one when the request path or production traffic mix changes
materially. A stale matching profile loses effectiveness; it does not change
program semantics.

## Collection

Run the `PGO refresh` workflow manually to produce native x86-64 and ARM64
candidate artifacts. It drives the real TLS listener and proxy path with a
fixed request mix, then proves the candidate can build the production source.
The loopback-only training entry point is inert unless the workflow sets
`NARU_PGO_ROLE` to `origin` or `proxy`.
The artifact contains the candidate, raw counters, build logs and provenance;
it does not update the committed release profile. Benchmark the candidate
against both no PGO and the current profile before replacing either file here.

`collect.sh` is the same operation outside Actions and requires `RUNNER_TEMP`,
the pinned Rust toolchain with `llvm-tools-preview`, and `h2load`.

The underlying compiler steps are:

Use the pinned Rust toolchain on the architecture that will consume the profile.
Release artifacts use the generic target CPU, so leave `TARGET_CPU` empty unless
the consuming build deliberately sets the same value.

```bash
PROFILE_ARCH=x86_64 # or aarch64
PGO_RAW="$(mktemp -d)"

rustup component add llvm-tools-preview
RUSTFLAGS="-Cprofile-generate=$PGO_RAW" cargo build --release
```

Run the instrumented binary under a representative mix: proxied requests,
connection churn, body sizes, handshakes, routing misses and plaintext
redirects. Stop it cleanly so raw profiles are flushed, then merge with the
`llvm-profdata` shipped beside the same rustc:

```bash
LLVM_PROFDATA="$(rustc --print sysroot)/lib/rustlib/$(rustc --print host-tuple)/bin/llvm-profdata"
"$LLVM_PROFDATA" merge \
  -o "pgo/naru-$PROFILE_ARCH.profdata" "$PGO_RAW"

RUSTFLAGS="-Cprofile-use=$PWD/pgo/naru-$PROFILE_ARCH.profdata" \
  cargo build --release
```

Commit only the merged `.profdata`. Record its date, CPU and traffic mix below.
When benchmarking, disable ASLR with `setarch -R`, pin the process to a core,
wait for the listener, and interleave variants; address layout has exceeded the
effects being measured on the Ampere A1 host.

## Current profiles

- `naru-x86_64.profdata`: collected 2026-08-24 on AMD Zen 1 from proxied
  requests, 64 KiB bodies, fresh handshakes, routing misses and plaintext
  redirects.
- `naru-aarch64.profdata`: collected 2026-09-04 on Ampere A1 through the real
  TLS listener and proxy path from HTTP/1.1 and HTTP/2 requests, 64 KiB and
  16 KiB POST bodies, fresh handshakes, routing misses and plaintext redirects.

The profile format belongs to the LLVM in the pinned toolchain. After changing
`rust-toolchain.toml`, regenerate both profiles if the build reports them as
unreadable. The Docker build promotes rustc profile warnings to errors.
