#!/usr/bin/env node
// Build the example extension in place:
//
//   node example/build.mjs [--wasm DIR] [--source URL] [--fixture NAME] [--seed N]
//
// 1. `pnp-copy-assets example/pnp` — the packages, the wasm (from `--wasm`,
//    `PNP_WASM_DIR` or `../../web/out`) and the GPU agent if built;
// 2. the transaction fixtures and their goldens from `pnp-conformance` into
//    `example/fixtures/` (the page proves one and compares the digest);
// 3. `manifest.json` = `manifest.base.json` merged with the package's
//    `manifest.fragment.json` (arrays concatenated, objects merged, the
//    fragment's `//` comments dropped);
// 4. `config.json` (`{source, network, fixture, seed, maxPages, threads, gpu,
//    auto}`) with the defaults unless one exists — the harness overwrites it
//    before loading the extension (`e2e/browser/run-ext.mjs`, tx mode).
//
// Everything it writes is gitignored (`packages/.gitignore`): the example
// is loadable after this script, never before.
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { fixtureDir } from "../../core/test/support/fixtures.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..", "..");
const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i === -1 ? fallback : args[i + 1];
};
const wasm = opt("--wasm", process.env.PNP_WASM_DIR ?? join(ROOT, "web", "out"));

// 1. the packages and the wasm
const copier = spawnSync(process.execPath, [join(HERE, "..", "bin", "pnp-copy-assets.mjs"), join(HERE, "pnp"), "--wasm", wasm], { stdio: "inherit" });
if (copier.status !== 0) process.exit(copier.status ?? 1);

// 2. the fixtures: the transactions from the fixture cache (they are
// Midnight-derived; ci/fetch-fixtures.sh makes them), the walks from the tree
const FIXTURES = fixtureDir("conformance/tx");
const WALKS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "fixtures", "tx");
const GOLDENS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "goldens", "tx.txt");
const out = join(HERE, "fixtures");
mkdirSync(out, { recursive: true });
let n = 0;
for (const [dir, ext] of [[FIXTURES, ".unproven"], [WALKS, ".walk"]]) {
  if (!existsSync(dir)) continue;
  for (const f of readdirSync(dir)) {
    if (!f.endsWith(ext)) continue;
    copyFileSync(join(dir, f), join(out, f));
    n++;
  }
}
if (!existsSync(FIXTURES)) console.log(`fixtures: no ${FIXTURES} (ci/fetch-fixtures.sh); the page's transactions are missing`);
if (existsSync(GOLDENS)) copyFileSync(GOLDENS, join(out, "goldens.txt"));
console.log(`fixtures: ${n} files + goldens.txt -> example/fixtures/`);

// 3. the manifest
const base = JSON.parse(readFileSync(join(HERE, "manifest.base.json"), "utf8"));
const fragment = JSON.parse(readFileSync(join(HERE, "..", "manifest.fragment.json"), "utf8"));
const merged = {};
const strip = (o) =>
  Array.isArray(o) ? o.map(strip) : o && typeof o === "object" ? Object.fromEntries(Object.entries(o).filter(([k]) => !k.startsWith("//")).map(([k, v]) => [k, strip(v)])) : o;
for (const src of [strip(base), strip(fragment)]) {
  for (const [k, v] of Object.entries(src)) {
    if (Array.isArray(v) && Array.isArray(merged[k])) merged[k] = [...new Set([...merged[k], ...v])];
    else if (v && typeof v === "object" && !Array.isArray(v) && merged[k] && typeof merged[k] === "object") merged[k] = { ...merged[k], ...strip(v) };
    else merged[k] = v;
  }
}
writeFileSync(join(HERE, "manifest.json"), JSON.stringify(merged, null, 2) + "\n");
console.log(`manifest.json: ${Object.keys(merged).length} keys (base + fragment)`);

// 4. the config. While the transaction prover is a separate build
// (`pnp_wasm_tx.wasm`) and the host module lacks `pnpw_prove_tx`, the
// config names the tx module; once the tx exports are in `pnp_wasm.wasm`
// nothing is named.
const hasTx = (file) => existsSync(file) && WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(file))).some((e) => e.name === "pnpw_prove_tx");
const assets = join(HERE, "pnp", "assets");
const txModule = hasTx(join(assets, "pnp_wasm.wasm")) ? null : hasTx(join(assets, "pnp_wasm_tx.wasm")) ? "pnp/assets/pnp_wasm_tx.wasm" : null;
if (!hasTx(join(assets, "pnp_wasm.wasm")) && !txModule) console.log("note: neither pnp_wasm.wasm nor pnp_wasm_tx.wasm carries the transaction prover; the page's transaction calls will fail by name");
const cfg = join(HERE, "config.json");
const wanted = {
  ...(txModule ? { wasm: txModule, wasmThreads: txModule } : {}),
  source: opt("--source", null),
  network: "testnet-02",
  fixture: opt("--fixture", "shielded-transfer"),
  seed: Number(opt("--seed", 42)),
  maxPages: 16384,
  threads: 0,
  gpu: false,
  auto: true,
};
if (!existsSync(cfg) || args.includes("--source") || args.includes("--fixture")) {
  writeFileSync(cfg, JSON.stringify(wanted, null, 2) + "\n");
  console.log(`config.json: ${JSON.stringify(wanted)}`);
} else {
  console.log(`config.json: kept (${readFileSync(cfg, "utf8").trim()})`);
}
console.log(`\nload ${HERE} unpacked (Chrome 151+: Extensions.loadUnpacked over CDP, see e2e/browser/run-ext.mjs)`);
