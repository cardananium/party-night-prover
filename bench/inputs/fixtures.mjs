#!/usr/bin/env node
// Lay the repository's ledger 9 fixture transactions out as benchmark inputs:
// one "pnp-unproven-tx/1" directory each (request.json, tx.unproven.bin, keys/),
// the format every arm reads (bench/README.md).
//
//   node bench/inputs/fixtures.mjs <out dir> [name ...]     (default: shielded-transfer contract-call)
//
// The fixtures are rust/crates/test/pnp-ledger9-fixtures/fixtures: synthetic, deterministic
// ledger 9 transactions over the built-in circuits (zswap spend / output, dust spend: k = 13..15)
// and, for contract-call, the `count` ZKIR 3 circuit (k = 11) with its keys.
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const SRC = path.join(ROOT, "rust", "crates", "test", "pnp-ledger9-fixtures", "fixtures");
const [out, ...names] = process.argv.slice(2);
if (!out) { console.error("usage: fixtures.mjs <out dir> [name ...]"); process.exit(2); }
const manifest = JSON.parse(readFileSync(path.join(SRC, "manifest.json"), "utf8"));
const sha = (f) => createHash("sha256").update(readFileSync(f)).digest("hex");
const entry = (dir, file) => { const p = path.join(dir, file); const b = readFileSync(p); return { file, bytes: b.length, sha256: sha(p) }; };
for (const name of names.length ? names : ["shielded-transfer", "contract-call"]) {
  const t = manifest.transactions.find((x) => x.name === name);
  if (!t) throw new Error(`no fixture ${name}`);
  const dir = path.join(path.resolve(out), `fx-${name}`);
  mkdirSync(path.join(dir, "keys"), { recursive: true });
  copyFileSync(path.join(SRC, t.path), path.join(dir, "tx.unproven.bin"));
  const calls = [];
  const params = new Set();
  if (name === "contract-call") {
    for (const c of manifest.externalCircuits) {
      const files = {};
      for (const f of c.files) {
        const base = path.basename(f.path);
        copyFileSync(path.join(SRC, f.path), path.join(dir, "keys", base));
        files[path.extname(base).slice(1)] = entry(dir, path.join("keys", base));
      }
      calls.push({ keyLocation: c.location, circuitId: c.location, k: c.k, proverKey: files.prover, verifierKey: files.verifier, ir: files.bzkir });
      params.add(c.k);
    }
  }
  const request = {
    format: "pnp-unproven-tx/1", era: "v9", label: `fx-${name}`,
    source: `pnp-ledger9-fixtures ${name} (builder seed ${t.builderSeed}; synthetic test data)`,
    ledger: { package: "@midnightntwrk/ledger-v9", version: "1.0.2" },
    tx: entry(dir, "tx.unproven.bin"), calls, builtins: "midnight/zswap/*, midnight/dust/* from the parameter cache (generation 10)",
    params: [...params].map((k) => ({ k, file: `bls_midnight_2p${k}` })),
  };
  writeFileSync(path.join(dir, "request.json"), JSON.stringify(request, null, 2) + "\n");
  console.log(`${dir}: ${t.bytes} B transaction, ${calls.length} supplied key(s)`);
}
