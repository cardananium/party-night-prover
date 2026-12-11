#!/usr/bin/env bash
#
# The size pass: an OPTIONAL wasm-opt run over a built browser module.
#
#   ./scripts/wasm-opt.sh                       web/out/pnp_wasm.wasm, arms -Oz and -O3
#   ./scripts/wasm-opt.sh path/to/module.wasm   another module
#   ./scripts/wasm-opt.sh --gate                ...and run the byte gate on every output
#   ./scripts/wasm-opt.sh --arms Oz             one arm only
#
# Off by default; scripts/build-wasm.sh runs the -Oz arm in place when
# PNP_WASM_OPT=1 is set. The build's own levers
# (debug = false, strip = true) touch no code or data section, so the proof
# bytes cannot move and the gate is a formality after them. This pass is the
# opposite kind of lever: it rewrites every function body, so it changes the
# code the goldens are recorded through. The rule for that kind of lever is the
# same as for every native one — measured, gated, recorded, and only then
# adopted. This script does the first two and prints what the third needs.
#
# What it does:
#   * keeps the input untouched;
#   * writes one output per arm beside it —
#         -Oz  ->  <stem>.opt.wasm         (size)
#         -O3  ->  <stem>.opt-O3.wasm      (speed, the second arm)
#     any other arm X  ->  <stem>.opt-X.wasm;
#   * prints bytes before / after per arm, and a per-section breakdown of
#     what actually changed, because "3.6 -> 3.1 MiB" says nothing about
#     WHETHER the saving came from code (goldens at risk) or from a custom
#     section (they are not);
#   * with --gate, runs e2e/node/gate.mjs on each output under /usr/bin/time,
#     so the verdict and the wall seconds land in the same terminal as the
#     sizes.
#
# Where wasm-opt comes from, in order — never Homebrew:
#   1. $PNP_WASM_OPT                       an explicit binary
#   2. web/node_modules/.bin/wasm-opt      a local `npm install binaryen` under web/
#   3. npx --yes --package=binaryen@$PNP_BINARYEN wasm-opt  (default: latest)
#                                          — downloads once, then runs from the npx cache
# The npm `binaryen` package's wasm-opt is binaryen compiled to wasm and run by
# node, so it is slower than a native build; its wall time is printed per arm
# and is a cost of the TOOL, not of the module.
#
# Features: `strip = true` in the build removes the `target_features` custom
# section, so wasm-opt cannot read from the module which proposals it uses and
# would reject e.g. the first `memory.copy` it meets. The set below is what
# rustc enables by default for wasm32-unknown-unknown since 1.82, which is the
# set this module was compiled with (no RUSTFLAGS target-feature anywhere in
# the tree). Override with PNP_WASM_OPT_FEATURES if that ever changes.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

MODULE=""
ARMS="${PNP_WASM_OPT_ARMS:-Oz O3}"
GATE=0
FEATURES="${PNP_WASM_OPT_FEATURES:---enable-bulk-memory --enable-mutable-globals --enable-nontrapping-float-to-int --enable-sign-ext --enable-reference-types --enable-multivalue}"
EXTRA="${PNP_WASM_OPT_EXTRA:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --gate)  GATE=1 ;;
        --arms)  shift; ARMS="$1" ;;
        --arms=*) ARMS="${1#--arms=}" ;;
        -h|--help)
            sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        -*) echo "error: unknown option $1" >&2; exit 2 ;;
        *)  MODULE="$1" ;;
    esac
    shift
done
MODULE="${MODULE:-$ROOT/web/out/pnp_wasm.wasm}"
[ -f "$MODULE" ] || {
    echo "error: $MODULE does not exist — build it with ./scripts/build-wasm.sh" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Find wasm-opt
# ---------------------------------------------------------------------------

if [ -n "${PNP_WASM_OPT:-}" ]; then
    WASM_OPT=("$PNP_WASM_OPT")
    HOW="\$PNP_WASM_OPT"
elif [ -x "$ROOT/web/node_modules/.bin/wasm-opt" ]; then
    WASM_OPT=("$ROOT/web/node_modules/.bin/wasm-opt")
    HOW="web/node_modules (local npm install)"
else
    command -v npx >/dev/null || { echo "error: neither \$PNP_WASM_OPT, web/node_modules/.bin/wasm-opt nor npx found" >&2; exit 1; }
    WASM_OPT=(npx --yes --package="binaryen@${PNP_BINARYEN:-latest}" wasm-opt)
    HOW="npx --yes --package=binaryen@${PNP_BINARYEN:-latest} wasm-opt"
fi

echo "wasm-opt   $HOW"
echo "           $("${WASM_OPT[@]}" --version 2>&1 | tail -1)"
echo "features   $FEATURES"
[ -n "$EXTRA" ] && echo "extra      $EXTRA"
echo "module     $MODULE  ($(wc -c < "$MODULE" | tr -d ' ') bytes)"
echo

# ---------------------------------------------------------------------------
# Run each arm, timed. /usr/bin/time rather than bash's `time` so the format is
# the same one the gate is timed with below.
# ---------------------------------------------------------------------------

DIR="$(dirname "$MODULE")"
STEM="$(basename "$MODULE" .wasm)"
OUTPUTS=()
LABELS=()

out_for() {
    case "$1" in
        Oz) echo "$DIR/$STEM.opt.wasm" ;;
        *)  echo "$DIR/$STEM.opt-$1.wasm" ;;
    esac
}

for arm in $ARMS; do
    out="$(out_for "$arm")"
    echo "==> -$arm  ->  $(basename "$out")"
    # shellcheck disable=SC2086
    /usr/bin/time -p "${WASM_OPT[@]}" "-$arm" $FEATURES $EXTRA "$MODULE" -o "$out" \
        2> >(sed 's/^/    /' >&2)
    [ -f "$out" ] || { echo "error: $out was not written" >&2; exit 1; }
    OUTPUTS+=("$out")
    LABELS+=("-$arm")
    echo
done

# ---------------------------------------------------------------------------
# Sizes and the section breakdown. A wasm binary is a magic, a version, then
# sections of (id, LEB128 size, payload); a custom section (id 0) carries its
# name first. That is all the parsing this needs, so it is done here in ~40
# lines of node rather than by a wasm-objdump the box may not have.
# ---------------------------------------------------------------------------

node - "$MODULE" "${OUTPUTS[@]}" <<'EOF'
const { readFileSync } = require("node:fs");
const { basename } = require("node:path");

const NAMES = ["custom","type","import","function","table","memory","global",
               "export","start","element","code","data","datacount","tag"];

function sections(buf) {
  let p = 8; // magic + version
  const out = new Map();
  const leb = () => { let r = 0, s = 0, b; do { b = buf[p++]; r |= (b & 127) << s; s += 7; } while (b & 128); return r >>> 0; };
  while (p < buf.length) {
    const start = p;
    const id = buf[p++];
    const size = leb();
    const body = p;
    let name = NAMES[id] ?? `id${id}`;
    if (id === 0) {
      const n = leb();
      name = "custom:" + buf.subarray(p, p + n).toString("utf8");
    }
    let count = null;
    if (id >= 1 && id <= 12 && id !== 8) { const q = p; p = body; count = leb(); p = q; }
    p = body + size;
    // whole-section bytes: header + size varint + payload
    out.set(name, { bytes: p - start, count });
  }
  return out;
}

const files = process.argv.slice(2);
const parsed = files.map((f) => ({ f, buf: readFileSync(f) }));
const tables = parsed.map(({ buf }) => sections(buf));

const rows = [];
for (const t of tables) for (const k of t.keys()) if (!rows.includes(k)) rows.push(k);

const fmt = (n) => n.toLocaleString("en-US");
const pct = (a, b) => (b === 0 ? "" : ((a - b) / b * 100).toFixed(1) + "%");

const W = 30;
let head = "section".padEnd(W) + "input".padStart(12);
for (let i = 1; i < parsed.length; i++) head += basename(parsed[i].f).replace(/^.*\.opt/, "opt").replace(/\.wasm$/, "").padStart(16) + "delta".padStart(18);
console.log("size breakdown (bytes; every section, header included)");
console.log(head);
for (const k of rows) {
  const base = tables[0].get(k)?.bytes ?? 0;
  let line = k.padEnd(W) + fmt(base).padStart(12);
  for (let i = 1; i < tables.length; i++) {
    const b = tables[i].get(k)?.bytes ?? 0;
    const d = b - base;
    line += fmt(b).padStart(16) + ((d === 0 ? "=" : (d > 0 ? "+" : "-") + fmt(Math.abs(d)) + " " + pct(b, base))).padStart(18);
  }
  const c = tables[0].get(k)?.count;
  if (c != null) {
    const cs = tables.map((t) => t.get(k)?.count ?? 0);
    if (cs.some((x) => x !== c)) line += `   (count ${cs.join(" -> ")})`;
    else line += `   (count ${c})`;
  }
  console.log(line);
}
console.log();
let tot = "TOTAL".padEnd(W) + fmt(parsed[0].buf.length).padStart(12);
for (let i = 1; i < parsed.length; i++) {
  const b = parsed[i].buf.length, base = parsed[0].buf.length, d = b - base;
  tot += fmt(b).padStart(16) + ((d > 0 ? "+" : "-") + fmt(Math.abs(d)) + " " + pct(b, base)).padStart(18);
}
console.log(tot);
console.log();
for (const { f, buf } of parsed)
  console.log(`  ${fmt(buf.length).padStart(12)} bytes  ${(buf.length / 1048576).toFixed(3).padStart(7)} MiB  ${f}`);
EOF

# ---------------------------------------------------------------------------
# The gate, optionally, on every output. One run each; it is a single-threaded
# k=13 proof pair, so the wall time is the module's proving time plus a few
# seconds of load, and the verdict line is the one that matters.
# ---------------------------------------------------------------------------

if [ "$GATE" = 1 ]; then
    echo
    echo "==> the gate, once per output (node e2e/node/gate.mjs <module>)"
    status=0
    for i in "${!OUTPUTS[@]}"; do
        out="${OUTPUTS[$i]}"
        echo
        echo "--- ${LABELS[$i]}  $(basename "$out")"
        if /usr/bin/time -p node "$ROOT/e2e/node/gate.mjs" "$out" 2> >(sed 's/^/    /' >&2) \
              | grep -E '^(witness|         wasm|         golden|  FAIL|GATE)'; then
            :
        else
            status=1
        fi
    done
    echo
    if [ "$status" = 0 ]; then
        echo "every arm reproduced the goldens. Adopting one is still a decision —"
        echo "record the numbers above, and the wasm-opt version, before it is taken."
    else
        echo "AT LEAST ONE ARM FAILED THE GATE: its output is NOT the module the"
        echo "goldens were recorded through. Do not ship it."
        exit 1
    fi
fi
