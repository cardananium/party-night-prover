#!/usr/bin/env bash
# Generate the Rust API reference (rustdoc) of the public crates into
# website/static/api/rust, where the site serves it next to the guide.
#
#   website/scripts/rustdoc.sh [OUT_DIR]
#
# Environment:
#   CARGO_TARGET_DIR   where cargo builds (default: the workspace's own target directory)
#   PNP_CARGO_FLAGS    extra cargo flags, e.g. "--locked" in CI or "--offline" without a network
#   PNP_JOBS           cargo's -j (default: cargo's own)
#
# The list below is the documented surface: the transaction API and the artefact
# layer an application calls, the prover layers beneath them, the plan and seam
# crates, and the host crates. Of the Rust surface only pnp_tx::Prover (with
# pnp_tx_v9::Prover) is covered by semantic versioning (see the API overview
# page); the rest is documented because it is public, not because it is stable.
# Research, measurement and test crates are not listed.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${1:-$here/../static/api/rust}

crates=(
  pnp-tx pnp-tx-v9 pnp-tx-host pnp-artefacts pnp-zk-params pnp-proof-server
  pnp-prover pnp-keygen pnp-domain pnp-ir pnp-lower pnp-store pnp-budget
  pnp-zkir-vm pnp-zkir-v3-vm
  pnp-accel pnp-accel-core
  pnp-caps pnp-policy pnp-admit
  pnp-gpu-native pnp-metal pnp-vulkan pnp-webgpu
  pnp-ffi pnp-alloc pnp-metrics
  pnp-wasm pnp-web pnp-gpu-agent
)

args=()
for c in "${crates[@]}"; do args+=(-p "$c"); done
jobs=()
if [ -n "${PNP_JOBS:-}" ]; then jobs=(-j "$PNP_JOBS"); fi

cd "$root/rust"
target=${CARGO_TARGET_DIR:-$root/rust/target}

# --lib: a package that also has binaries of the same name (the proof server) would
# collide in the output; the binaries' options are documented in their README.
# shellcheck disable=SC2086
RUSTDOCFLAGS="${RUSTDOCFLAGS:-} --cfg docsrs" \
  cargo doc --no-deps --lib ${jobs[@]+"${jobs[@]}"} ${PNP_CARGO_FLAGS:-} "${args[@]}"

rm -rf "$out"
mkdir -p "$out"
cp -R "$target/doc/." "$out/"

# cargo writes one directory per crate and no index of the crates; write one.
# shellcheck disable=SC2086
node "$here/rustdoc-index.mjs" "$out" "$root/rust/Cargo.toml" ${PNP_CARGO_FLAGS:-} -- "${crates[@]}"
echo "rustdoc: $(du -sh "$out" | cut -f1) in $out"
