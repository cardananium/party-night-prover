#!/bin/bash
# Build every arm of the comparison benchmark, each part one step under the machine lock:
#
#   bench/build.sh [upstream] [native] [wasm] [bundle]     (no argument: all four)
#
#   upstream  bench/upstream (Midnight's in-process prover, its own Cargo.lock, no [patch])
#             -> $BENCH_WORK/target-upstream/release/upstream-prove
#   native    this library's C ABI driver (pnp-ffi's bench_tx example) and the
#             pnp-proof-server shim and pnp-selfcheck (the large-k proxy) -> $BENCH_WORK/target/release/
#   wasm      the browser modules and the GPU agent (scripts/build-wasm.sh host threads gpu)
#             -> web/out/, target dirs under $BENCH_WORK
#   upstream-android  the same crate for aarch64-linux-android (a phone), with the NDK
#             -> $BENCH_WORK/target-upstream-android/aarch64-linux-android/release/upstream-prove
#   bundle    the packages (npm ci, npm run build) laid out with pnp-copy-assets for the
#             page and the extension arms -> $BENCH_WORK/bundle/pnp; and `npm ci` in bench/web
#             (Midnight's published ledger-v9, zkir-v3, zkir-v2 for the Midnight browser arm)
set -euo pipefail
source "$(dirname "$0")/lib.sh"
# Each part is one step under the machine lock: this script runs itself with --step <part>.
if [ "${1:-}" != --step ]; then
  bench_awake
  what=("$@"); [ ${#what[@]} -eq 0 ] && what=(upstream native wasm bundle)
  for w in "${what[@]}"; do
    start=$(date +%s)
    bench_locked "bench build $w" bash "$0" --step "$w"
    echo "== $w built in $(( $(date +%s) - start )) s"
  done
  exit 0
fi
w="$2"
echo "== build $w at $(date '+%F %T'); load $(load1)"
case "$w" in
  upstream)
    CARGO_TARGET_DIR="$BENCH_WORK/target-upstream" cargo build --release --locked \
      --manifest-path "$BENCH_ROOT/upstream/Cargo.toml" ;;
  native)
    (cd "$REPO_ROOT/rust" && CARGO_TARGET_DIR="$BENCH_WORK/target" cargo build --release --locked \
      -p pnp-ffi --example bench_tx -p pnp-proof-server -p pnp-selfcheck) ;;
  wasm)
    export PNP_WASM_TARGET_DIR="$BENCH_WORK/target-wasm"
    export PNP_WASM_THREADS_TARGET_DIR="$BENCH_WORK/target-wasm-threads"
    for v in host threads gpu; do bash "$REPO_ROOT/scripts/build-wasm.sh" "$v"; done ;;
  bundle)
    (cd "$REPO_ROOT/packages" && npm ci --no-audit --no-fund && npm run build)
    rm -rf "$BENCH_WORK/bundle"
    node "$REPO_ROOT/packages/chrome/bin/pnp-copy-assets.mjs" "$BENCH_WORK/bundle/pnp" --wasm "$REPO_ROOT/web/out" --quiet
    # The agent and the ring protocol from the package sources, as the packages ship them.
    cp "$REPO_ROOT/packages/web/src/gpu-agent.js" "$BENCH_WORK/bundle/pnp/assets/gpu-agent.js"
    cp "$REPO_ROOT/packages/core/src/pnp-ring.mjs" "$BENCH_WORK/bundle/pnp/assets/pnp-ring.mjs"
    cp "$REPO_ROOT/packages/core/src/pnp-ring.mjs" "$BENCH_WORK/bundle/pnp/core/pnp-ring.mjs"
    (cd "$BENCH_ROOT/web" && npm ci --no-audit --no-fund) ;;
  upstream-android)
    # The same crate and lock for a phone (aarch64-linux-android), as a command-line binary;
    # the NDK environment is the one the repository's Android builds use.
    eval "$(bash "$REPO_ROOT/rust/crates/gpu/pnp-vulkan/android-build.sh" --env aarch64-linux-android)"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
    CARGO_TARGET_DIR="$BENCH_WORK/target-upstream-android" cargo build --release --locked -j "${BENCH_JOBS:-4}" \
      --target aarch64-linux-android --manifest-path "$BENCH_ROOT/upstream/Cargo.toml" ;;
  *) echo "unknown part: $w" >&2; exit 2 ;;
esac
