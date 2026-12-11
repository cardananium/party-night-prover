#!/usr/bin/env bash
#
# A proof under a HARD memory ceiling: pnp-selfcheck cross-built for
# aarch64-unknown-linux-musl, run in Docker under a cgroup v2 memory limit.
# Exit 137 is the ceiling (the kernel's OOM kill), not a guess from an
# allocator counter.
#
#   ci/linux-ceiling.sh --memory-mib 1024 --budget-mib 768 --deployed midnight/zswap/spend --runs 5
#   ci/linux-ceiling.sh --memory-mib 1024 --budget-mib 768 --synthetic-k 18 --runs 3
#   ci/linux-ceiling.sh ... --resident            # the resident prover under the same ceiling (the control)
#   ci/linux-ceiling.sh --check                   # build once, run `--help` in the container, stop
#   ci/linux-ceiling.sh ... -- --sealed           # what follows `--` goes to pnp-selfcheck as it is
#
# Every run is a fresh container (`docker run --rm`), so its peak is its own.
# One JSON line per run goes to --results (default: ci/out/linux-ceiling.jsonl),
# carrying the container's exit code and the PNP_RUN line pnp-selfcheck printed
# (peak RSS, cgroup memory.peak, store high-water / reserved / io, walls,
# sha256, golden verdict); killed runs carry exit 137 and whatever partial
# output there was. A synthetic key (`--synthetic-k`) is made once, natively,
# outside the ceiling, by `pnp-selfcheck --write-key`, and reused by every run.
#
# Facts this script relies on (verified):
#   * Docker Desktop 29.x, aarch64 VM, cgroup v2, --memory + --memory-swap
#     equal => no swap, kill at the limit (700 MB alloc in --memory=512m -> 137).
#   * The musl target's C closure is blst (fork) + ring; Homebrew clang has no
#     musl sysroot, so blst needs -ffreestanding (skips <stdlib.h>); ring builds.
#   * Scratch is a bind mount, NEVER --tmpfs (tmpfs pages are charged to the
#     cgroup and would be counted as the prover's memory).
#   * Page cache from the store's own I/O IS charged to the cgroup but is
#     reclaimable, so memory.max is stricter than the allocator high-water:
#     size --budget-mib about 25 % under --memory-mib.
#   * MIDNIGHT_PP is honoured by pnp_zk_params::cache_dir (keys + SRS, read-only).
#   * pnp-caps' dlopen probes return NULL in a static musl binary: "no GPU".

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# PNP_RUST_DIR: build from another checkout of the workspace (a shadow tree).
RUST="${PNP_RUST_DIR:-$ROOT/rust}"
TARGET=aarch64-unknown-linux-musl

memory_mib=1024
budget_mib=768
what=()
runs=1
results=""
scratch="${PNP_CEILING_SCRATCH:-$ROOT/ci/out/ceiling-scratch}"
zk="${MIDNIGHT_PP:-$HOME/.cache/midnight/zk-params}"
# Default: 8, or the machine's own count when it has fewer (docker refuses
# --cpus above it; GitHub's arm runner has 4).
host_cpus="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 8)"
cpus="${PNP_CEILING_CPUS:-$(( host_cpus < 8 ? host_cpus : 8 ))}"
threads=""
image="${PNP_CEILING_IMAGE:-alpine:3.20}"
mode=paged
check_only=0
no_build=0
extra=()

while [ $# -gt 0 ]; do
  case "$1" in
    --memory-mib) memory_mib="$2"; shift 2 ;;
    --budget-mib) budget_mib="$2"; shift 2 ;;
    --deployed) what=(--deployed "$2"); shift 2 ;;
    --synthetic-k) what=(--synthetic-k "$2"); shift 2 ;;
    --runs) runs="$2"; shift 2 ;;
    --results) results="$2"; shift 2 ;;
    --scratch) scratch="$2"; shift 2 ;;
    --threads) threads="$2"; shift 2 ;;
    --cpus) cpus="$2"; shift 2 ;;
    --resident) mode=resident; shift ;;
    --paged) mode=paged; shift ;;
    --check) check_only=1; shift ;;
    --no-build) no_build=1; shift ;;
    --) shift; extra=("$@"); break ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

# ---------------------------------------------------------------------------
# 1. the binary: cross-build once

BIN="$RUST/target/$TARGET/release/pnp-selfcheck"
[ -n "${CARGO_TARGET_DIR:-}" ] && BIN="$CARGO_TARGET_DIR/$TARGET/release/pnp-selfcheck"

build() {
  if grep -q 'linux-musl' "$ROOT/ci/cross-build.sh" 2>/dev/null; then
    # The recipe in cross-build.sh, when it is there: one place, not two.
    echo "==> ci/cross-build.sh linux-musl"
    "$ROOT/ci/cross-build.sh" linux-musl
    return
  fi
  local clang=/opt/homebrew/opt/llvm/bin/clang ar=/opt/homebrew/opt/llvm/bin/llvm-ar
  [ -x "$clang" ] || { echo "error: $clang not found (brew install llvm)" >&2; exit 1; }
  grep -q "^$TARGET\$" < <(rustup target list --installed) || { echo "error: rustup target add $TARGET" >&2; exit 1; }
  echo "==> cargo build --release --target $TARGET -p pnp-selfcheck (blst with -ffreestanding, static, rust-lld)"
  local t0; t0=$(date +%s)
  (
    cd "$RUST"
    export CC_aarch64_unknown_linux_musl="$clang"
    export AR_aarch64_unknown_linux_musl="$ar"
    export CFLAGS_aarch64_unknown_linux_musl="--target=$TARGET -ffreestanding"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
    # --cfg chacha20_force_neon: the sealed scratch's cipher on its NEON
    # backend (chacha20 0.9 keeps it behind this cfg); same keystream, the
    # ladder's k >= 18 sealed walls are what it changes.
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=yes -C target-feature=+crt-static --cfg chacha20_force_neon"
    cargo build --release --target "$TARGET" -p pnp-selfcheck --bin pnp-selfcheck
  )
  echo "==> built in $(( $(date +%s) - t0 )) s: $BIN ($(stat -f %z "$BIN" 2>/dev/null || stat -c %s "$BIN") bytes)"
}

[ "$no_build" = 1 ] || build
[ -x "$BIN" ] || { echo "error: no binary at $BIN" >&2; exit 1; }

docker_common=(--rm --cpus="$cpus"
  -v "$BIN:/pnp-selfcheck:ro"
  -v "$zk:/zk:ro" -e MIDNIGHT_PP=/zk
  -v "$scratch:/scratch")

# ---------------------------------------------------------------------------
# 2. the container works at all

mkdir -p "$scratch"
echo "==> docker run $image /pnp-selfcheck --help (toolchain + image check)"
t0=$(date +%s%N)
set +e
help_out=$(docker run "${docker_common[@]}" "$image" /pnp-selfcheck --help 2>&1)
rc=$?
set -e
if [ "$rc" != 0 ]; then
  echo "error: /pnp-selfcheck --help exited $rc in $image (126/127 = cannot execute):" >&2
  printf '%s\n' "$help_out" | tail -5 >&2
  exit 1
fi
printf '%s\n' "$help_out" | head -1
echo "    ok ($(( ($(date +%s%N) - t0) / 1000000 )) ms); cgroup: $(docker run --rm --memory="${memory_mib}m" --memory-swap="${memory_mib}m" "$image" sh -c 'echo memory.max=$(cat /sys/fs/cgroup/memory.max) swap.max=$(cat /sys/fs/cgroup/memory.swap.max)')"
[ "$check_only" = 1 ] && exit 0
[ ${#what[@]} -gt 0 ] || { echo "error: --deployed <loc> | --synthetic-k K" >&2; exit 2; }

# ---------------------------------------------------------------------------
# 3. the runs

[ -n "$results" ] || { mkdir -p "$ROOT/ci/out"; results="$ROOT/ci/out/linux-ceiling.jsonl"; }
mkdir -p "$(dirname "$results")"
args=("${what[@]}" --json --budget-mib "$budget_mib" --scratch-dir /scratch --key-index-dir /scratch/key-index --key-dir /scratch/keys)
[ "$mode" = paged ] && args+=(--paged)
[ -n "$threads" ] && args+=(--threads "$threads")
[ ${#extra[@]} -gt 0 ] && args+=("${extra[@]}")

# A synthetic key is generated natively, outside the ceiling, into the
# scratch mount the container reads (keygen is resident and not the thing
# being measured; the container never generates a key). It is made against the
# published SRS of the parameter cache, and the file is named for its k.
if [ "${what[0]}" = --synthetic-k ]; then
  k="${what[1]}"
  if [ ! -f "$scratch/keys/selfcheck-k$k.key" ]; then
    native="$RUST/target/release/pnp-selfcheck"
    [ -n "${CARGO_TARGET_DIR:-}" ] && native="$CARGO_TARGET_DIR/release/pnp-selfcheck"
    [ -x "$native" ] || (cd "$RUST" && cargo build --release -p pnp-selfcheck --bin pnp-selfcheck)
    echo "==> synthetic key k=$k (native, outside the ceiling)"
    mkdir -p "$scratch/keys"
    MIDNIGHT_PP="$zk" "$native" --synthetic-k "$k" --write-key --key-dir "$scratch/keys"
  fi
fi

echo "==> $runs x $mode ${what[*]} under --memory=${memory_mib}m --memory-swap=${memory_mib}m, budget $budget_mib MiB, $cpus cpus"
echo "    results -> $results"
hits=0
for i in $(seq 1 "$runs"); do
  t0=$(date +%s%N)
  set +e
  out=$(docker run "${docker_common[@]}" --memory="${memory_mib}m" --memory-swap="${memory_mib}m" \
        "$image" /pnp-selfcheck "${args[@]}" 2>"$scratch/stderr.$i")
  rc=$?
  set -e
  wall=$(( ($(date +%s%N) - t0) / 1000000 ))
  # A killed container prints no PNP_RUN line; grep's 1 must not end the
  # script under `set -e -o pipefail`.
  line=$( (printf '%s\n' "$out" | grep '^PNP_RUN ' || true) | tail -1 | sed 's/^PNP_RUN //')
  [ -n "$line" ] || line='{}'
  # Wrap: the container's exit code and wall around whatever the child said.
  rec=$(python3 - "$rc" "$wall" "$memory_mib" "$budget_mib" "$mode" "$i" "$line" "$scratch/stderr.$i" <<'PY'
import sys, json
rc, wall, mem, bud, mode, i, line, errp = sys.argv[1:]
try: d = json.loads(line)
except Exception: d = {}
d.update({"run": int(i), "exit": int(rc), "ceiling_hit": int(rc) == 137, "container_wall_ms": int(wall),
          "memory_mib": int(mem), "budget_mib": int(bud), "mode": mode})
if int(rc) != 0:
    try: d["stderr_tail"] = open(errp, errors="replace").read().splitlines()[-3:]
    except Exception: pass
print(json.dumps(d))
PY
)
  printf '%s\n' "$rec" >> "$results"
  [ "$rc" = 137 ] && hits=$((hits + 1))
  python3 - "$rec" <<'PY'
import sys, json
d = json.loads(sys.argv[1])
tag = "CEILING HIT (137)" if d.get("ceiling_hit") else f"exit {d['exit']}"
f = lambda k: (f"{d[k]:.1f}" if isinstance(d.get(k), (int, float)) else "?")
print(f"    run {d['run']}: {tag}  wall {d['container_wall_ms']} ms  peak rss {f('peak_rss_mib')} MiB  anon peak {f('rss_anon_peak_mib')} MiB  cgroup peak {f('cgroup_peak_mib')} MiB  prove {f('prove_ms')} ms  {d.get('golden','-')}  sha256 {str(d.get('sha256','-'))[:16]}")
PY
done
echo "==> done: $hits of $runs runs hit the ceiling; $results"
