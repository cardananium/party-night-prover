#!/usr/bin/env bash
# The build gate for the platform this crate exists for.
#
# `cargo test` cannot run in a browser, so the wasm evidence is of a different
# kind and is stated as such: the crate **builds and links** for
# `wasm32-unknown-unknown`, which is all this proves. It has NOT been run in a
# browser in this form.
#
# The three checks are separate because they fail for different reasons:
#   1. the library, which is the trait-less async API;
#   2. `--release`, because a size-optimised build inlines the whole unrolled
#      field module and that is where a shader-text blow-up would show;
#   3. the wasm-specific cfg, which is the ONE place the crate has two bodies
#      (`WebgpuBackend::read`), so a typo there is invisible natively.
set -euo pipefail
cd "$(dirname "$0")/../../.."   # the workspace root (rust/); the cargo calls below are bare

echo "== wasm32-unknown-unknown, debug =="
cargo check -p pnp-webgpu --target wasm32-unknown-unknown

echo "== wasm32-unknown-unknown, release =="
cargo build -p pnp-webgpu --target wasm32-unknown-unknown --release

echo "== the blocking bridge must NOT reach the wasm graph =="
# `cargo tree` exits 0 whether or not it printed anything, so the test is on the
# OUTPUT and not on the status. That distinction is the whole check: pollster
# blocks the calling thread, and blocking the browser agent that owns the
# GPUDevice is not slow, it is a deadlock — so a build that quietly picked it up
# would be broken in a way nothing native can reproduce.
if grep -q "^pollster" < <(cargo tree -p pnp-webgpu --target wasm32-unknown-unknown -e normal -i pollster 2>&1); then
  echo "FAIL: pollster is a normal dependency on wasm32."
  exit 1
fi
echo "ok: pollster is native-only"

echo
echo "All three passed. This is a BUILD gate and not a run: nothing here has"
echo "been executed by a browser. See src/bridge.rs for what is missing."
