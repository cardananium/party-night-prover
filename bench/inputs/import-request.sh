#!/bin/bash
# Copy a captured "pnp-unproven-tx/1" request directory (the external-prover hook's
# output: request.json, tx.unproven.bin, keys/ as symlinks) into the inputs as a
# self-contained directory, the keys dereferenced, under a name of its own.
#
#   bench/inputs/import-request.sh <request dir> <name>      -> $BENCH_WORK/inputs/<name>/
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
src="$1"; name="$2"
dst="$BENCH_WORK/inputs/$name"
rm -rf "$dst"; mkdir -p "$dst"
cp "$src/request.json" "$src/tx.unproven.bin" "$dst/"
[ -d "$src/keys" ] && cp -RL "$src/keys" "$dst/keys"
node -e '
const fs = require("fs"), path = require("path"), crypto = require("crypto");
const [dir, name] = process.argv.slice(1);
const m = JSON.parse(fs.readFileSync(path.join(dir, "request.json"), "utf8"));
m.label = name;
for (const c of m.calls ?? []) for (const part of ["proverKey", "verifierKey", "ir"]) {
  const f = path.join(dir, c[part].file);
  const sha = crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
  if (sha !== c[part].sha256) throw new Error(`${f}: sha256 differs from the request`);
}
fs.writeFileSync(path.join(dir, "request.json"), JSON.stringify(m, null, 2) + "\n");
console.log(`${dir}: ${m.calls?.map((c) => `${c.circuitId} k=${c.k}`).join(", ") || "built-ins only"}`);
' "$dst" "$name"
