#!/usr/bin/env bash
#
# Populate the proof server's parameter cache with what the byte-identity
# gates need: the network's SRS at k=13..15 and the three deployed circuits'
# key bundles. Same bucket the proof server's own fetch script uses;
# MIDNIGHT_PARAM_SOURCE overrides it, MIDNIGHT_PP overrides the cache
# directory.
#
# The library owns this: `pnp-artefacts`
# (rust/crates/tx/pnp-artefacts) carries the manifest with the SHA-256 pinned
# per file, fetches with `Range` resume and verifies before a file gets its
# name. This script is the CI caller. With PNP_FETCH_VIA=crate it runs the
# crate's example (`cargo run --release -p pnp-artefacts --example fetch`);
# otherwise it keeps its curl loop — no Rust build on the CI path that
# populates the cache before the build — and then VERIFIES every file it is
# responsible for against the crate's manifest (`manifests/testnet-02.json`,
# read with node or python3, whichever is there). A file that does not hash
# to its pin is reported by name and removed, so the gates that need it
# skip by name rather than fail on a confusing decode error; the next run
# fetches it again. (The library itself never removes a mismatched file — it
# refuses it by name and leaves the decision to the app; a CI cache has no
# app to ask.)
#
# Exit 0 always: a bucket that cannot be reached is reported, the files that
# are missing are named, and the gates that need them skip BY NAME under
# PNP_ALLOW_NO_ARTEFACTS. The run's log says which happened.
#
#   bls_midnight_2p12  0.8 MB     the count contract of the contract-call tx fixture
#   bls_midnight_2p13  1.6 MB     zswap/9/{spend,output,sign}.{prover,verifier,bzkir}
#   bls_midnight_2p14  3.1 MB     dust/9/spend.{prover,verifier,bzkir}
#   bls_midnight_2p15  6.3 MB     (~22 MB of keys)
#   bls_midnight_2p16 12.6 MB     pnp-keygen's paged key generation at k = 13 to 17
#   bls_midnight_2p17 25.2 MB
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
manifest="$root/rust/crates/tx/pnp-artefacts/manifests/testnet-02.json"

src="${MIDNIGHT_PARAM_SOURCE:-https://midnight-s3-fileshare-dev-eu-west-1.s3.eu-west-1.amazonaws.com}"
# MIDNIGHT_PP names the parameter directory itself (the proof server's
# convention, and pnp_zk_params::cache_dir's); the XDG/HOME forms append
# midnight/zk-params.
if [[ -n "${MIDNIGHT_PP:-}" ]]; then dir="$MIDNIGHT_PP"
elif [[ -n "${XDG_CACHE_HOME:-}" ]]; then dir="$XDG_CACHE_HOME/midnight/zk-params"
else dir="$HOME/.cache/midnight/zk-params"; fi
mkdir -p "$dir/zswap/9" "$dir/dust/9"

files=(bls_midnight_2p12 bls_midnight_2p13 bls_midnight_2p14 bls_midnight_2p15 bls_midnight_2p16
       bls_midnight_2p17
       zswap/9/spend.prover zswap/9/spend.verifier zswap/9/spend.bzkir
       zswap/9/output.prover zswap/9/output.verifier zswap/9/output.bzkir
       zswap/9/sign.prover zswap/9/sign.verifier zswap/9/sign.bzkir
       dust/9/spend.prover dust/9/spend.verifier dust/9/spend.bzkir)

# The library path: the crate fetches (with resume) and verifies; `--keys`
# adds zswap/sign, which the curl loop below has always fetched too.
if [[ "${PNP_FETCH_VIA:-}" == "crate" ]]; then
  ( cd "$root/rust" && MIDNIGHT_PP="$dir" MIDNIGHT_PARAM_SOURCE="$src" \
      cargo run --release -p pnp-artefacts --example fetch -- --network testnet-02 --k 13,14,15 --keys )
  echo "artefacts: pnp-artefacts example exit $? in $dir"
  exit 0
fi

missing=0
for f in "${files[@]}"; do
  if [[ -s "$dir/$f" ]]; then continue; fi
  echo "fetching $f"
  if ! curl -fsSL --retry 3 --retry-delay 2 -o "$dir/$f.part" "$src/$f"; then
    echo "  could not fetch $src/$f"
    rm -f "$dir/$f.part"; missing=$((missing + 1)); continue
  fi
  mv "$dir/$f.part" "$dir/$f"
done

# The SRS file format is 4 + 2*2^k*96 + 384 bytes;
# a truncated download would fail the gates with a confusing error.
for k in 12 13 14 15 16 17; do
  f="$dir/bls_midnight_2p$k"
  [[ -s "$f" ]] || continue
  want=$((4 + 2 * (1 << k) * 96 + 384))
  have=$(wc -c < "$f" | tr -d ' ')
  if [[ "$have" != "$want" ]]; then
    echo "  $f is $have bytes, expected $want: removing"
    rm -f "$f"; missing=$((missing + 1))
  fi
done

# The pins: every file above against the crate's manifest. `path sha256`
# lines out of the JSON, by whichever of node / python3 the box has.
pins=""
if [[ -f "$manifest" ]]; then
  if command -v node >/dev/null 2>&1; then
    pins=$(node -e '
      const m = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
      for (const s of m.srs) if (s.sha256) console.log(s.path, s.sha256);
      for (const k of m.keys) for (const f of Object.values(k.files)) if (f.sha256) console.log(f.path, f.sha256);
    ' "$manifest")
  elif command -v python3 >/dev/null 2>&1; then
    pins=$(python3 -c '
import json, sys
m = json.load(open(sys.argv[1]))
for s in m["srs"]:
    if s.get("sha256"): print(s["path"], s["sha256"])
for k in m["keys"]:
    for f in k["files"].values():
        if f.get("sha256"): print(f["path"], f["sha256"])
    ' "$manifest")
  fi
fi
if [[ -z "$pins" ]]; then
  echo "artefacts: no pin check (manifest or node/python3 unavailable)"
else
  if command -v sha256sum >/dev/null 2>&1; then sum() { sha256sum "$1" | cut -d' ' -f1; }
  else sum() { shasum -a 256 "$1" | cut -d' ' -f1; }; fi
  verified=0; bad=0
  for f in "${files[@]}"; do
    [[ -s "$dir/$f" ]] || continue
    want=$(printf '%s\n' "$pins" | awk -v p="$f" '$1 == p { print $2 }')
    if [[ -z "$want" ]]; then echo "  $f: not pinned in the manifest; left as is"; continue; fi
    have=$(sum "$dir/$f")
    if [[ "$have" == "$want" ]]; then verified=$((verified + 1))
    else
      echo "  $f: sha256 $have, pinned $want — NOT the network's file; removing (the gate skips it by name)"
      rm -f "$dir/$f"; bad=$((bad + 1)); missing=$((missing + 1))
    fi
  done
  echo "artefacts: $verified file(s) verified against the manifest, $bad refused"
fi

# Ledger 9's set (generation 10: zswap/10, dust/10, and the SRS from k = 11)
# for the ledger 9 tests, through the crate's fetcher, which verifies every
# file against the ledger 9 manifest. PNP_FETCH_LEDGER9=0 leaves it out.
if [[ "${PNP_FETCH_LEDGER9:-1}" != "0" ]]; then
  # The crate's own source for ledger 9 (the curl loop's $src serves ledger 8's).
  if ( cd "$root/rust" && MIDNIGHT_PP="$dir" \
         cargo run --release --locked -q -p pnp-artefacts --example fetch -- \
           --network ledger-9 --keys --k 11,12,13,14,15 ); then
    echo "artefacts: ledger 9's set fetched and verified in $dir"
  else
    echo "artefacts: ledger 9's set could not be fetched; its tests skip by name under PNP_ALLOW_NO_ARTEFACTS"
    missing=$((missing + 1))
  fi
fi

if [[ "$missing" == "0" ]]; then
  echo "artefacts: complete in $dir"
else
  echo "artefacts: $missing file(s) missing in $dir; the deployed gates will skip by name under PNP_ALLOW_NO_ARTEFACTS"
fi
exit 0
