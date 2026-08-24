# syntax=docker/dockerfile:1

# Debian 13 on both sides. The binary links glibc through aws-lc-sys, so the
# runtime has to be the same suite as the builder or newer; distroless publishes
# one that matches, which is why the build stage is not a `rust:` image on
# whatever suite that tag happens to track.
FROM debian:trixie-slim AS build

# cmake and a C compiler are for aws-lc-sys, which is not optional here: it is
# the only crypto implementation in the tree. curl is for rustup and nothing
# else — neither reaches the runtime image.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain none

WORKDIR /src
# Its own layer: the toolchain is pinned by this file, so editing a source file
# does not reinstall rustc.
COPY rust-toolchain.toml ./
RUN rustup toolchain install

COPY Cargo.toml Cargo.lock ./
COPY src ./src

# Which machine this binary is allowed to assume it is running on.
#
# Empty is the x86-64 baseline: it runs anywhere, and it reaches for none of
# what a current CPU has. Naming the CPU is worth about 2.4% of the work in a
# proxied request, measured on the edges this was built for — AMD EPYC 7551,
# where the baseline build was leaving AVX2, BMI2, ADX and SHA-NI on the table.
#
# The cost is that the image stops being portable: a binary built for `znver1`
# will not start on a machine without those instructions, it will die on one.
# So the default stays generic and the tuned image is something an operator
# asks for by name, for a fleet they know:
#
#   docker build -t naru:latest .
#   docker build --build-arg TARGET_CPU=znver1 -t naru:znver1 .
#
# The other half of the build tuning — profile-guided optimization, worth an
# order more than this — is deliberately not here. It needs a first binary run
# against real traffic before the second can be compiled, which is a pipeline
# and not a Dockerfile. README.md has the recipe.
ARG TARGET_CPU=

# `--locked` because an image built from a lockfile it resolved itself is not
# the tree anyone tested. The binary is copied out inside the same step: the
# target directory is a cache mount and does not survive it.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    RUSTFLAGS="${TARGET_CPU:+-C target-cpu=$TARGET_CPU}" \
    cargo build --release --locked \
    && cp target/release/naru /naru

# Made here because the runtime has no shell to make it, and owned by the uid
# the process runs as: naru writes its identity key and its session file into
# NARU_WORKDIR, both 0600, and creates the directory only if it can.
RUN install -d -o 65532 -g 65532 -m 700 /data

# `base-nossl`, not `cc`. The binary needs exactly libc, libm and libgcc_s —
# aws-lc-sys is C against glibc, and the release profile unwinds on panic on
# purpose, which is what wants the unwinder. `cc` supplies libgcc_s but arrives
# carrying OpenSSL 3, libstdc++, libgomp, zlib and zstd, none of which this
# binary links: rustls is the only TLS here and its trust anchors are compiled
# in — for its own traffic; see below for the one client that is not. Measured,
# 67.4 MB against 50.2 MB on disk and 15.5 against 10.6 compressed.
#
# So the one library that is wanted is copied instead. The glob covers both
# multiarch triplets, and /usr/lib is a default search directory, so it resolves
# without an ld.so.cache entry — verified in /proc/<pid>/maps, which shows the
# process mapping /usr/lib/libgcc_s.so.1 and nothing else beyond libc and libm.
# If it were ever missing the binary would not start at all, loudly, rather than
# aborting later on the first panic.
#
# Two runtime dependencies no ELF header mentions, both checked by running the
# real thing in this image rather than reasoned about: glibc answers
# `getaddrinfo` — which is how proxy.rs resolves every upstream — by dlopening
# libnss_files and libnss_dns, and instant-acme builds its client with
# `try_with_platform_verifier()`, which on Linux reads the *system* trust store
# off disk. base-nossl carries both, plus the nsswitch.conf and hosts file that
# resolution wants. Hiding the trust store with SSL_CERT_FILE turns the ACME
# client into "No CA certificates were loaded from the system" while the proxy
# client still answers 200 — a latent failure, where a missing unwinder is an
# immediate one. Anything built further down has to answer for that.
#
# `static` was measured, not assumed. It ships the trust store and nsswitch.conf
# as well; what it lacks is glibc. That image plus six copied files — the
# interpreter, libc, libm, libgcc_s, libnss_files, libnss_dns — runs naru,
# resolves, and reaches a real CA, at 31.8 MB on disk against 50.2. Compressed,
# which is what anyone actually pulls, 9.23 MB against 10.6: the rest is 258
# gconv modules that never execute. Not taken, for two reasons. The interpreter
# is found at /lib/ld-linux-<arch>.so.1 and nowhere else, so getting it wrong
# fails as `exec: no such file or directory` — a per-architecture path to own.
# And a hand-copied libc has no entry under /var/lib/dpkg/status.d, so every
# scanner that would have reported a glibc CVE stops seeing glibc at all.
FROM gcr.io/distroless/base-nossl-debian13:nonroot

COPY --from=build /naru /usr/local/bin/naru
COPY --from=build /usr/lib/*-linux-gnu/libgcc_s.so.1 /usr/lib/
COPY --from=build --chown=65532:65532 /data /data

# Above 1024 so the container needs no capability at all: publish 443:8443 and
# 80:8080 rather than granting NET_BIND_SERVICE to a process that terminates
# TLS for other people's traffic. Everything else is required configuration and
# is deliberately absent — see the table in README.md.
ENV NARU_WORKDIR=/data \
    NARU_HTTP_ADDR=0.0.0.0:8080 \
    NARU_HTTPS_ADDR=0.0.0.0:8443
EXPOSE 8080/tcp 8443/tcp 8443/udp
VOLUME ["/data"]

# No HEALTHCHECK: running one needs a shell or a copy of curl in the image, and
# both are a larger surface than the check is worth. /livez and /readyz are
# served on NARU_MGMT_ADDR, which stays on loopback unless an operator moves it,
# for an orchestrator to probe instead.
USER nonroot
ENTRYPOINT ["/usr/local/bin/naru"]
