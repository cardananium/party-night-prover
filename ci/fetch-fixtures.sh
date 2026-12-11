#!/usr/bin/env bash
#
# Make the Midnight-derived test fixtures in their cache and check them
# against the pins this repository keeps. The repository carries no Midnight
# bytes: the ledger's transactions and preimages, the keys made over the
# network's SRS and the proof server's exchanges are generated here, from
# public inputs, into a cache outside the tree, and every file is checked
# against its pinned size and SHA-256 before the set gets its name.
#
#   ci/fetch-fixtures.sh [--check] [--strict] [--no-inputs] [SET...]
#
# SET (default: all five, in this order):
#   conformance/tx          ledger 8 transactions + the count key's IR and verifier key
#                           (pnp-conformance's `fixtures` example; the ledger 8 builders)
#   conformance/deployed    the deployed circuits' preimages (the same example; the
#                           ledger's own recipes)
#   ledger9                 ledger 9 transactions + the count ZKIR 3 key triple
#                           (pnp-ledger9-fixtures' `generate` example)
#   conformance/wire        proof-server 8.1.0's exchanges: `pin-wire` against
#                           midnightntwrk/proof-server:8.1.0 in docker (pinned below
#                           by its digest)
#   conformance/wire-9.0.2  proof-server 9.0.2's exchanges: `pin-wire --ledger 9`
#                           against midnightntwrk/proof-server:9.0.2 in docker
# The pins: pnp-conformance/fixtures/{tx,deployed}/manifest.txt (path bytes sha256),
# pnp-conformance/fixtures/{wire,wire-9.0.2}/manifest.txt (pin-wire's table; a
# /prove or /prove-tx 200 body and the /health and /ready bodies are one sample of
# the server's randomness, so only their presence and a proof's length are checked)
# and pnp-ledger9-fixtures/fixtures/manifest.json.
#
#   --check      make nothing: report which sets are complete in the cache
#   --strict     exit 1 when a requested set is not complete (PNP_REQUIRE_FIXTURES=1
#                implies it); without it the exit is 0 and the tests skip by name
#   --no-inputs  do not fetch the generators' inputs (SRS and keys) first
#
# The cache: PNP_FIXTURES, else $XDG_CACHE_HOME/party-night/fixtures, else
# ~/.cache/party-night/fixtures; a set lives under <cache>/<set>/. The inputs come
# from the zk-params cache (MIDNIGHT_PP, ...): ci/fetch-artefacts.sh fills the ledger
# 8 side, `pnp-artefacts --example fetch --network ledger-9` the ledger 9 side. A set
# whose files already match their pins is left alone. PNP_PROOF_SERVER_8 and
# PNP_PROOF_SERVER_9 name other container images, PNP_FIXTURES_PORT the host port
# the container listens on (default: a free one).
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
conf="$root/rust/crates/test/pnp-conformance/fixtures"

check=0
strict=0
inputs=1
want=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) check=1 ;;
    --strict) strict=1 ;;
    --no-inputs) inputs=0 ;;
    -h|--help) sed -n '2,/^set -uo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    conformance/tx|conformance/deployed|ledger9|conformance/wire|conformance/wire-9.0.2) want+=("$1") ;;
    *) echo "fetch-fixtures: unknown argument $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done
[[ "${PNP_REQUIRE_FIXTURES:-}" != "" && "${PNP_REQUIRE_FIXTURES:-}" != "0" ]] && strict=1
[[ ${#want[@]} -eq 0 ]] && want=(conformance/tx conformance/deployed ledger9 conformance/wire conformance/wire-9.0.2)

if [[ -n "${PNP_FIXTURES:-}" ]]; then cache="$PNP_FIXTURES"
elif [[ -n "${XDG_CACHE_HOME:-}" ]]; then cache="$XDG_CACHE_HOME/party-night/fixtures"
else cache="$HOME/.cache/party-night/fixtures"; fi
if [[ -n "${MIDNIGHT_PP:-}" ]]; then pp="$MIDNIGHT_PP"
elif [[ -n "${XDG_CACHE_HOME:-}" ]]; then pp="$XDG_CACHE_HOME/midnight/zk-params"
else pp="$HOME/.cache/midnight/zk-params"; fi
mkdir -p "$cache/conformance"
cache="$(cd "$cache" && pwd)"

pins_of() {
  case "$1" in
    conformance/tx) echo "$conf/tx/manifest.txt" ;;
    conformance/deployed) echo "$conf/deployed/manifest.txt" ;;
    conformance/wire) echo "$conf/wire/manifest.txt" ;;
    conformance/wire-9.0.2) echo "$conf/wire-9.0.2/manifest.txt" ;;
    ledger9) echo "$root/rust/crates/test/pnp-ledger9-fixtures/fixtures/manifest.json" ;;
  esac
}

# verify SET DIR: every pinned file of SET in DIR, by size and SHA-256 (the wire
# sets' samples by presence, a proof's by length); prints one summary line and the
# files that fail; exit 0 only when all are there and match.
verify() {
  python3 -I - "$1" "$(pins_of "$1")" "$2" <<'PY'
import hashlib, json, os, sys
st, pins, d = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(pins, encoding="utf-8").read()
want = {}  # path -> (bytes or None, sha256 or None)
wire = {}  # stem -> (route, method, status, content-type)
if st == "ledger9":
    m = json.loads(text)
    for r in m["transactions"]:
        want[r["path"]] = (r["bytes"], r["sha256"])
    for c in m["externalCircuits"]:
        for r in c["files"]:
            want[r["path"]] = (r["bytes"], r["sha256"])
else:
    for line in text.splitlines():
        f = line.split()
        if not f or f[0].startswith("#"):
            continue
        if st.startswith("conformance/wire"):
            stem, route, method, status, ct, qn, rn, qh, rh = f
            status, qn, rn = int(status), int(qn), int(rn)
            wire[stem] = (route, method, status, ct)
            if qn > 0:
                want[stem + ".req"] = (qn, qh)
            sample = route in ("/health", "/", "/ready") or (status == 200 and route in ("/prove", "/prove-tx"))
            proof = route in ("/prove", "/prove-tx")
            want[stem + ".resp"] = (rn if (not sample or proof) else None, None if sample else rh)
        else:
            p, n, h = f
            want[p] = (int(n), h)
bad, samples = [], 0
for p, (n, h) in sorted(want.items()):
    path = os.path.join(d, p)
    if not os.path.isfile(path):
        bad.append(f"{p}: missing"); continue
    b = open(path, "rb").read()
    if n is not None and len(b) != n:
        bad.append(f"{p}: {len(b)} bytes, pinned {n}"); continue
    if h is None:
        samples += 1; continue
    got = hashlib.sha256(b).hexdigest()
    if got != h:
        bad.append(f"{p}: sha256 {got}, pinned {h}")
if wire:
    # pin-wire's own table of the run: the route, method, status and content type
    # of every exchange are the pinned ones (a sample's status included).
    mpath = os.path.join(d, "manifest.txt")
    have = {}
    if os.path.isfile(mpath):
        for line in open(mpath, encoding="utf-8"):
            f = line.split()
            if len(f) == 9 and not f[0].startswith("#"):
                have[f[0]] = (f[1], f[2], int(f[3]), f[4])
    for stem, cols in sorted(wire.items()):
        if stem not in have:
            bad.append(f"{stem}: not in the run's manifest.txt")
        elif have[stem] != cols:
            bad.append(f"{stem}: {have[stem]} answered, pinned {cols}")
pinned = len(want) - samples
if bad:
    print(f"{st}: {len(bad)} difference(s) from the pins of {len(want)} file(s)")
    for b in bad[:20]:
        print("  " + b)
    if len(bad) > 20:
        print(f"  ... {len(bad) - 20} more")
    sys.exit(1)
print(f"{st}: {len(want)} file(s) as pinned ({pinned} by SHA-256, {samples} server sample(s) by presence)")
PY
}

cargo_run() {
  ( cd "$root/rust" && MIDNIGHT_PP="$pp" cargo run --release --locked -q "$@" )
}

# The generators' inputs: the SRS and the built-in keys of both ledgers.
need_inputs() {
  [[ "$inputs" == 1 ]] || return 0
  local f missing8=0 missing9=0
  for f in bls_midnight_2p11 bls_midnight_2p12 bls_midnight_2p13 bls_midnight_2p14 bls_midnight_2p15 \
           zswap/9/spend.prover zswap/9/output.prover dust/9/spend.prover; do
    [[ -s "$pp/$f" ]] || missing8=1
  done
  for f in zswap/10/spend.prover zswap/10/output.prover dust/10/spend.prover; do
    [[ -s "$pp/$f" ]] || missing9=1
  done
  if [[ "$missing8" == 1 ]]; then
    echo "fixtures: fetching the ledger 8 inputs (ci/fetch-artefacts.sh)"
    MIDNIGHT_PP="$pp" "$here/fetch-artefacts.sh" | sed 's/^/  /'
  fi
  if [[ "$missing8" == 1 || "$missing9" == 1 ]]; then
    echo "fixtures: fetching the ledger 9 inputs (pnp-artefacts, network ledger-9, k 11..15 and the keys)"
    cargo_run -p pnp-artefacts --example fetch -- --network ledger-9 --keys --k 11,12,13,14,15 --cache "$pp" 2>&1 | tail -n 3 | sed 's/^/  /'
  fi
}

# The proof-server images the wire sets were recorded from, by the digest of their
# multi-arch index (linux/amd64 and linux/arm64), so a re-pushed tag cannot change
# what is recorded.
IMAGE_8="midnightntwrk/proof-server:8.1.0@sha256:801bbc0340e9e96f16735f77b523f23c7459e3359842f7c79c2c53f4e994d531"
IMAGE_9="midnightntwrk/proof-server:9.0.2@sha256:787ef99db4b4706eb14d94ad389ca45f1c09bcdf740afecb01899bfbda63dc64"

# A container of the proof server for the wire sets, on PNP_FIXTURES_PORT if set,
# else on a free port docker picks.
port="${PNP_FIXTURES_PORT:-}"
container=""
params=""
stop_server() {
  [[ -n "$container" ]] && docker rm -f "$container" >/dev/null 2>&1
  container=""
  [[ -n "$params" ]] && rm -rf "$params" 2>/dev/null
  params=""
}
trap stop_server EXIT
start_server() { # IMAGE
  stop_server
  command -v docker >/dev/null 2>&1 || { echo "  docker is not installed: the wire sets are recorded from the proof server's container"; return 1; }
  docker image inspect "$1" >/dev/null 2>&1 || docker pull -q "$1" >/dev/null || { echo "  cannot pull $1"; return 1; }
  # The server wants its parameter directory writable (it writes nothing when
  # every file is there), so it gets a copy of what it reads: the SRS up to
  # k = 16 and both ledgers' built-in keys, never the zk-params cache itself.
  params=$(mktemp -d "${TMPDIR:-/tmp}/pnp-fixtures-params.XXXXXX") || return 1
  local f g k
  for f in "$pp"/bls_midnight_2p*; do
    k=${f##*_2p}
    case "$k" in ''|*[!0-9]*) continue ;; esac
    [[ "$k" -le 16 ]] && cp "$f" "$params/"
  done
  for g in zswap/9 dust/9 zswap/10 dust/10; do
    [[ -d "$pp/$g" ]] || continue
    mkdir -p "$params/$g" && find "$pp/$g" -maxdepth 1 -type f -exec cp {} "$params/$g/" \;
  done
  container=$(docker run -d --rm -p "127.0.0.1:${PNP_FIXTURES_PORT:-}:6300" -e MIDNIGHT_PP=/zk-params \
    -v "$params:/zk-params" "$1") || { echo "  docker run $1 failed"; container=""; return 1; }
  port=$(docker port "$container" 6300/tcp | sed -n 's/^127\.0\.0\.1:\([0-9]*\)$/\1/p' | head -n 1)
  [[ -n "$port" ]] || { echo "  no host port for $1"; return 1; }
  for _ in $(seq 1 120); do
    curl -fsS "http://127.0.0.1:$port/version" >/dev/null 2>&1 && { echo "  $1 answers on :$port"; return 0; }
    sleep 1
  done
  echo "  $1 did not answer on :$port in 120 s"; docker logs "$container" 2>&1 | tail -n 5 | sed 's/^/    /'
  return 1
}

# make SET TMP: generate SET into TMP (a fresh directory beside its final place).
make_set() {
  case "$1" in
    conformance/tx) cargo_run -p pnp-conformance --features tx --example fixtures -- --tx "$2" ;;
    conformance/deployed) cargo_run -p pnp-conformance --features tx --example fixtures -- --deployed "$2" ;;
    ledger9) cargo_run -p pnp-ledger9-fixtures --example generate -- "$2" ;;
    conformance/wire)
      start_server "${PNP_PROOF_SERVER_8:-$IMAGE_8}" || return 1
      # pin-wire reads the per-proof and transaction fixtures from the cache's
      # conformance/{deployed,tx} (the directory above its --out); into a directory
      # without a manifest.txt it records against the repository's pins and exits 1
      # on any drift (no --regen: that would overwrite without failing).
      cargo_run -p pnp-proof-server --bin pin-wire -- --server "http://127.0.0.1:$port" --out "$2"
      local rc=$?; stop_server; return $rc ;;
    conformance/wire-9.0.2)
      start_server "${PNP_PROOF_SERVER_9:-$IMAGE_9}" || return 1
      cargo_run -p pnp-proof-server --bin pin-wire -- --server "http://127.0.0.1:$port" --ledger 9 --out "$2"
      local rc=$?; stop_server; return $rc ;;
  esac
}

# What each set needs in the cache before it can be made.
deps_of() {
  case "$1" in
    conformance/wire) echo "conformance/tx conformance/deployed" ;;
    conformance/wire-9.0.2) echo "conformance/tx conformance/wire" ;;
    *) echo "" ;;
  esac
}

complete=0
incomplete=()
inputs_done=0
for s in "${want[@]}"; do
  dir="$cache/$s"
  if [[ -d "$dir" ]] && out=$(verify "$s" "$dir"); then
    echo "$out"; complete=$((complete + 1)); continue
  fi
  if [[ "$check" == 1 ]]; then
    if [[ -d "$dir" ]]; then verify "$s" "$dir"; else echo "$s: not in the cache"; fi
    incomplete+=("$s"); continue
  fi
  blocked=""
  for d in $(deps_of "$s"); do
    verify "$d" "$cache/$d" >/dev/null 2>&1 || blocked="$blocked $d"
  done
  if [[ -n "$blocked" ]]; then
    echo "$s: needs$blocked in the cache first; not made"
    incomplete+=("$s"); continue
  fi
  if [[ "$inputs_done" == 0 ]]; then need_inputs; inputs_done=1; fi
  echo "$s: making it in $dir"
  tmp="$(dirname "$dir")/.$(basename "$dir").tmp.$$"
  rm -rf "$tmp"; mkdir -p "$tmp"
  if make_set "$s" "$tmp" > "$tmp.log" 2>&1 && out=$(verify "$s" "$tmp"); then
    rm -rf "$dir"; mv "$tmp" "$dir"; rm -f "$tmp.log"
    echo "$out"; complete=$((complete + 1))
  else
    echo "$s: not made; the generator's last lines and the check:"
    tail -n 15 "$tmp.log" | sed 's/^/    /'
    verify "$s" "$tmp" | sed 's/^/  /'
    rm -rf "$tmp" "$tmp.log"
    incomplete+=("$s")
  fi
done

if [[ ${#incomplete[@]} -eq 0 ]]; then
  echo "fixtures: complete in $cache ($complete set(s))"
  exit 0
fi
echo "fixtures: ${#incomplete[@]} set(s) not complete in $cache: ${incomplete[*]}; the tests that need them skip by name (PNP_REQUIRE_FIXTURES=1 fails them)"
[[ "$strict" == 1 ]] && exit 1
exit 0
