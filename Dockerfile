# syntax=docker/dockerfile:1

# Rust's official image is Debian 13-based, keeping the builder and runtime
# libc family aligned while pinning the compiler image by digest.
FROM rust:1.98-trixie@sha256:271849e998ffce5776454bbf98c5dc21baafc854ff8e566197908d3aca9a81e8 AS build
SHELL ["/bin/bash", "-c"]

# aws-lc-sys requires cmake; the official image already provides the C toolchain.
RUN apt-get update && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY rust-toolchain.toml ./
RUN rustup toolchain install

COPY Cargo.toml Cargo.lock ./
COPY src ./src

# Empty keeps the image portable; a named CPU is an explicit fleet constraint.
ARG TARGET_CPU=

# `auto` selects the reviewed profile for the BuildKit architecture. An empty
# value disables PGO for profile collection; see pgo/README.md.
ARG TARGETARCH
ARG TARGETPLATFORM
ARG PROFILE=auto

# HTTP/3 remains opt-in at build and runtime.
ARG FEATURES=
COPY pgo ./pgo

# Fail when rustc silently declines a requested profile.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    set -o pipefail \
    && case "$PROFILE" in \
         "") profile="" ;; \
         auto) \
           case "$TARGETARCH" in \
             amd64) profile=pgo/naru-x86_64.profdata ;; \
             arm64) profile=pgo/naru-aarch64.profdata ;; \
             *) \
               echo "no automatic PGO profile is defined for target architecture '$TARGETARCH' ($TARGETPLATFORM)" >&2 \
               && exit 1 ;; \
           esac ;; \
         *) profile="$PROFILE" ;; \
       esac \
    && case "$profile" in \
         "") profile_path="" ;; \
         /*) profile_path="$profile" ;; \
         *) profile_path="/src/$profile" ;; \
       esac \
    && if [ -n "$profile_path" ] && [ ! -f "$profile_path" ]; then \
         echo "PGO profile '$profile_path' is missing for target architecture '$TARGETARCH' ($TARGETPLATFORM)" >&2 \
         && exit 1; \
       fi \
    && RUSTFLAGS="${TARGET_CPU:+-C target-cpu=$TARGET_CPU} ${profile_path:+-Cprofile-use=$profile_path}" \
       cargo build --release --locked ${FEATURES:+--features "$FEATURES"} 2>&1 | tee /tmp/build.log \
    && if [ -n "$profile_path" ] \
       && grep -qE "warning:.*(instrumentation profile|profile.*not found|profile data)" /tmp/build.log; then \
         echo "asked for a profile and did not get one:" >&2 \
         && grep -E "warning:.*profile" /tmp/build.log >&2 && exit 1; \
       fi \
    && cp target/release/naru /naru

RUN install -d -o 65532 -g 65532 -m 700 /data

# base-nossl supplies glibc, resolver data, and CA roots without OpenSSL. The
# Rust panic strategy additionally needs libgcc_s from the matching builder.
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:5cab74e7f8a5e7c5f1c8a9e6268b1f352f053c36c656f493308340bcecbc636c

COPY --from=build /naru /usr/local/bin/naru
COPY --from=build /usr/lib/*-linux-gnu/libgcc_s.so.1 /usr/lib/
COPY --from=build --chown=65532:65532 /data /data

# Publish privileged host ports to these unprivileged container ports.
ENV NARU_WORKDIR=/data \
    NARU_HTTP_ADDR=0.0.0.0:8080 \
    NARU_HTTPS_ADDR=0.0.0.0:8443
EXPOSE 8080/tcp 8443/tcp 8443/udp
VOLUME ["/data"]

# The orchestrator probes /livez and /readyz on the management listener.
USER nonroot
ENTRYPOINT ["/usr/local/bin/naru"]
