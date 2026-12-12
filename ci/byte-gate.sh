#!/usr/bin/env bash
#
# The one byte gate: the exit of every change
# that touches rust/crates/prover/*, rust/crates/seam/* or a GPU backend.
#
#   both prover lines, both quotient paths, the committed goldens unmoved:
#     cargo test --release -p pnp-conformance -p pnp-prover -p pnp-keygen
#                          -p pnp-domain -p pnp-dual -p pnp-lower -p pnp-wasm
#                          --features pnp-wasm/stand
#     git diff --stat HEAD -- crates/test/pnp-conformance/goldens -> nothing
#
# Exit 0 only when both hold. Prints the test summary lines and the diff.
# PNP_ALLOW_NO_GPU / PNP_ALLOW_NO_ARTEFACTS pass through; a run that skipped
# a deployed gate says so in the test output, which this script keeps.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../rust"

# pnp-wasm's native unit tests (`--lib`, off-target: the index header, the
# tx host over the in-memory pool, the export chain against the goldens)
# are part of the gate: a header test once broke with the class forms and
# nothing ran it.
# --quick: the goldens (pnp-conformance) and the deployed gates only, not the
# other prover crates' tests, which the workspace test runs already cover; for
# a machine where the full gate takes too long (a CI runner). A release and a
# change to the prover pass the full gate.
quick=0
if [ "${1:-}" = "--quick" ]; then quick=1; shift; fi
if [ "$quick" = 1 ]; then
  crates=(pnp-conformance)
else
  crates=(pnp-conformance pnp-prover pnp-keygen pnp-domain pnp-dual pnp-lower pnp-wasm)
fi
args=()
for c in "${crates[@]}"; do args+=(-p "$c"); done
# pnp-wasm's golden and export-chain tests prove the conformance circuits, which
# only its `stand` feature links; the module the packages ship leaves them out.
[ "$quick" = 1 ] || args+=(--features pnp-wasm/stand)

log=$(mktemp)
trap 'rm -f "$log"' EXIT

# Cargo's exit status is the verdict. Filtering is presentation only: a
# signal can leave no test summary, and a passing command can print no match.
run_tests() {
  local pattern="$1"
  shift
  if cargo test --release "$@" > "$log" 2>&1; then
    grep -E "$pattern" "$log" || true
  else
    local status=$?
    cat "$log"
    echo "byte gate: cargo failed (exit $status)"
    exit "$status"
  fi
}

echo "== byte gate: cargo test --release ${args[*]}"
run_tests '^test result|SKIPP|skipped by' "${args[@]}"

# The deployed gates skip by name when the artefacts are absent; a passing
# test's stderr is captured by the harness, so they are listed here, uncaptured.
echo "== deployed gates (by name)"
run_tests 'skipped by|SKIPPING|not in the zk-params|^test .*(deployed|shipped)|^test result' \
  -p pnp-keygen --test keys -p pnp-zkir-vm --test real -- --nocapture
# The deployed circuits against their dated goldens.
run_tests 'skipped by|== golden|^test .*ok$|^test result' \
  -p pnp-conformance --features deployed --test deployed -- --nocapture

echo "== goldens"
if git diff --exit-code --stat HEAD -- crates/test/pnp-conformance/goldens; then
  echo "(unchanged)"
else
  echo "byte gate: the committed goldens MOVED"
  exit 1
fi
if [ "$quick" = 1 ]; then echo "byte gate (quick): ok"; else echo "byte gate: ok"; fi
