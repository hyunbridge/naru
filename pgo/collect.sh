#!/usr/bin/env bash
set -euo pipefail

case "${1:-}" in
  naru-x86_64.profdata|naru-aarch64.profdata) profile=$1 ;;
  *) echo "usage: $0 naru-{x86_64,aarch64}.profdata" >&2; exit 2 ;;
esac
: "${RUNNER_TEMP:?RUNNER_TEMP must name the CI temporary directory}"

root=$(git rev-parse --show-toplevel)
raw=$(mktemp -d "$RUNNER_TEMP/naru-pgo-raw.XXXXXX")
out="$RUNNER_TEMP/pgo-output"
target=$(rustc -vV | sed -n 's/^host: //p')
instrumented="$RUNNER_TEMP/naru-pgo-instrumented"
optimized="$RUNNER_TEMP/naru-pgo-optimized"
origin_pid=
proxy_pid=

cleanup() {
  for pid in "$proxy_pid" "$origin_pid"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid"
      wait "$pid" || true
    fi
  done
}
trap cleanup EXIT

cd "$root"
case "$profile:$target" in
  naru-x86_64.profdata:x86_64-unknown-linux-gnu|naru-aarch64.profdata:aarch64-unknown-linux-gnu) ;;
  *) echo "$profile does not belong to $target" >&2; exit 2 ;;
esac
mkdir -p "$out/raw"

RUSTFLAGS="-Cprofile-generate=$raw" \
  CARGO_TARGET_DIR="$instrumented" \
  cargo build --release --locked --target "$target" 2>&1 | tee "$out/instrumented-build.log"
binary="$instrumented/$target/release/naru"

LLVM_PROFILE_FILE=/dev/null NARU_PGO_ROLE=origin \
  "$binary" >/dev/null 2>"$out/origin.log" &
origin_pid=$!
LLVM_PROFILE_FILE="$raw/naru-%p-%m.profraw" NARU_PGO_ROLE=proxy \
  "$binary" >/dev/null 2>"$out/proxy.log" &
proxy_pid=$!
for _ in {1..200}; do
  if grep -q PGO_READY "$out/origin.log" && grep -q PGO_READY "$out/proxy.log"; then break; fi
  if ! kill -0 "$origin_pid" 2>/dev/null || ! kill -0 "$proxy_pid" 2>/dev/null; then
    cat "$out/origin.log" "$out/proxy.log" >&2
    exit 1
  fi
  sleep 0.05
done
grep -q PGO_READY "$out/origin.log"
grep -q PGO_READY "$out/proxy.log"

payload="$RUNNER_TEMP/naru-pgo-body"
dd if=/dev/zero of="$payload" bs=16384 count=1 status=none
load() {
  local name=$1
  shift
  h2load "$@" | tee "$out/$name.log"
  grep -Eq 'requests: [0-9]+ total, [0-9]+ started, [0-9]+ done, [0-9]+ succeeded, 0 failed, 0 errored, 0 timeout' "$out/$name.log"
}
load h1 --h1 -n 4000 -c 32 'https://localhost:19443/api/users/123?x=1'
load h2 -n 4000 -c 8 -m 16 'https://localhost:19443/api/users/123?x=1'
load large --h1 -n 500 -c 16 'https://localhost:19443/64k'
load post --h1 -n 500 -c 16 -d "$payload" 'https://localhost:19443/post'
load fresh-tls --h1 -n 200 -c 200 'https://localhost:19443/api/fresh'
for _ in {1..50}; do
  [[ $(curl -ksS --resolve localhost:19443:127.0.0.1 -o /dev/null -w '%{http_code}' https://localhost:19443/miss) == 404 ]]
  [[ $(curl -sS --resolve localhost:19080:127.0.0.1 -o /dev/null -w '%{http_code}' http://localhost:19080/api/users) == 308 ]]
done

kill -TERM "$proxy_pid"
wait "$proxy_pid"
proxy_pid=
kill -TERM "$origin_pid"
wait "$origin_pid"
origin_pid=
grep -q 'PGO_END requests=9300 status2xx=9200 status3xx=50 status4xx=50 status5xx=0 dropped_logs=0' "$out/proxy.log"

llvm_profdata="$(rustc --print sysroot)/lib/rustlib/$target/bin/llvm-profdata"
"$llvm_profdata" merge -o "$out/$profile" "$raw"
"$llvm_profdata" show "$out/$profile" | tee "$out/profile-summary.txt"
cp "$raw"/*.profraw "$out/raw/"

RUSTFLAGS="-Dwarnings -Cprofile-use=$out/$profile" \
  CARGO_TARGET_DIR="$optimized" \
  cargo build --release --locked --target "$target" 2>&1 | tee "$out/profile-use-build.log"
if grep -qE 'warning:.*(instrumentation profile|profile.*not found|profile data|hash mismatch)' "$out/profile-use-build.log"; then
  echo "the candidate was not fully accepted by rustc" >&2
  exit 1
fi

{
  git rev-parse HEAD
  rustc -Vv
  printf 'profile=%s\ntarget=%s\n' "$profile" "$target"
  printf 'workload=h1:4000,h2:4000,large:500,post16k:500,fresh_tls:200,miss:50,redirect:50\n'
  sha256sum "$out/$profile"
} >"$out/metadata.txt"
