#!/usr/bin/env node
//
// Copy the build outputs the packages need out of web/ and ios/ into each
// package's gitignored assets/ directory.
//
//   node packages/scripts/sync-artefacts.mjs           copy
//   node packages/scripts/sync-artefacts.mjs --check   report, copy nothing
//
// WHY THIS EXISTS
//
// npm cannot build a wasm32 module and cargo cannot publish to npm, so every
// package here depends on an artefact produced by a script somewhere else in
// the repository. Left to a README step, that is a stale 3 MiB blob nobody
// notices — the packaged module drifts from the crate it was built from, and
// the goldens gate keeps passing because it is testing the OTHER copy.
//
// So freshness is checked, not assumed: an artefact older than the sources it
// was built from is an error, and the error names the command that fixes it.
// Same reason `scripts/build-wasm.sh` locates goldens/proofs.txt with `find`
// instead of hard-coding it — a copy that silently fails after the build has
// already printed its success line is easy to miss, and it did go unnoticed.

import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PKGS = join(ROOT, "packages");
const CHECK = process.argv.includes("--check");
const WASM_SOURCES = [
  "rust/crates/web/pnp-wasm/src", "rust/crates/prover",
  "rust/crates/tx/pnp-tx/src", "rust/crates/tx/pnp-tx-v9/src",
];

// The packages ship the PRODUCT modules (`pnp_wasm*.wasm`). The `stand` builds
// (`pnp_wasm_stand*.wasm`, `pnp_wasm_threads_stand*.wasm`) beside them carry the
// golden and synthetic circuits, the seeded transaction entry point and the A/B
// switches — what the conformance gates need and a wallet must not load. A module
// that exports any of these is refused here, whatever file it was built into.
const STAND_EXPORTS = ["pnpw_prove", "pnpw_synthetic_prove", "pnpw_prove_tx_seeded", "pnpw_golden_key_write"];
function standExports(file) {
  const names = WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(file))).map((e) => e.name);
  return STAND_EXPORTS.filter((n) => names.includes(n));
}

// One row per artefact. `built_by` is printed verbatim when the artefact is
// missing or stale, because "run the build" is not an actionable message and
// `scripts/build-wasm.sh threads` is not guessable.
const ARTEFACTS = [
  {
    from: "web/out/pnp_wasm.wasm",
    to: ["web/assets/pnp_wasm.wasm", "chrome/assets/pnp_wasm.wasm"],
    sources: WASM_SOURCES,
    built_by: "./scripts/build-wasm.sh host",
    required: true,
  },
  {
    from: "web/out/pnp_wasm_threads.wasm",
    to: ["web/assets/pnp_wasm_threads.wasm", "chrome/assets/pnp_wasm_threads.wasm"],
    sources: WASM_SOURCES,
    built_by: "./scripts/build-wasm.sh threads",
    // Optional: a package with no threaded module still proves, on one thread.
    // Nothing about the proof bytes changes, so this must not block a build.
    required: false,
  },
  // The SIMD variants of the two modules (`scripts/build-wasm.sh` builds each
  // module twice; `PNP_SEAL_SIMD=0` leaves these out). Optional: the packages
  // load one where the engine validates WebAssembly SIMD and the file is
  // served (`pickModule`), the plain module otherwise.
  {
    from: "web/out/pnp_wasm_simd.wasm",
    to: ["web/assets/pnp_wasm_simd.wasm", "chrome/assets/pnp_wasm_simd.wasm"],
    sources: WASM_SOURCES,
    built_by: "./scripts/build-wasm.sh host",
    required: false,
  },
  {
    from: "web/out/pnp_wasm_threads_simd.wasm",
    to: ["web/assets/pnp_wasm_threads_simd.wasm", "chrome/assets/pnp_wasm_threads_simd.wasm"],
    sources: WASM_SOURCES,
    built_by: "./scripts/build-wasm.sh threads",
    required: false,
  },
  {
    from: "web/out/pnp_gpu_agent.js",
    to: ["web/assets/pnp_gpu_agent.js", "chrome/assets/pnp_gpu_agent.js"],
    sources: ["rust/crates/web/pnp-gpu-agent/src"],
    built_by: "./scripts/build-wasm.sh gpu",
    required: false,
  },
  {
    from: "web/out/pnp_gpu_agent_bg.wasm",
    to: ["web/assets/pnp_gpu_agent_bg.wasm", "chrome/assets/pnp_gpu_agent_bg.wasm"],
    sources: ["rust/crates/web/pnp-gpu-agent/src"],
    built_by: "./scripts/build-wasm.sh gpu",
    required: false,
  },
  {
    // The worker script is a source file of @cardananium/prover-web, not a build output;
    // it runs beside the glue and the module above and imports ./pnp-ring.mjs.
    from: "packages/web/src/gpu-agent.js",
    to: ["web/assets/gpu-agent.js", "chrome/assets/gpu-agent.js"],
    sources: [],
    built_by: "git checkout packages/web/src/gpu-agent.js",
    required: false,
  },
  {
    // The ring protocol the worker script imports (`./pnp-ring.mjs`): core's own
    // source file. Without it beside gpu-agent.js the agent's worker fails at its
    // import and `gpu: "auto"` proves on the CPU. The Chrome package's asset copier
    // puts core's copy beside the agent itself, so only the web package's assets
    // need it here.
    from: "packages/core/src/pnp-ring.mjs",
    to: ["web/assets/pnp-ring.mjs"],
    sources: [],
    built_by: "git checkout packages/core/src/pnp-ring.mjs",
    required: false,
  },
  {
    from: "web/out/snippets",
    to: ["web/assets/snippets", "chrome/assets/snippets"],
    sources: [],
    built_by: "./scripts/build-wasm.sh gpu",
    required: false,
  },
];

// The newest mtime anywhere under a path. A directory that does not exist
// contributes nothing rather than throwing: `sources` names crate directories,
// and a shallow checkout is a legitimate way to run --check.
function newest(path) {
  const abs = join(ROOT, path);
  if (!existsSync(abs)) return 0;
  const st = statSync(abs);
  if (!st.isDirectory()) return st.mtimeMs;
  let max = st.mtimeMs;
  for (const entry of readdirSync(abs, { withFileTypes: true, recursive: true })) {
    if (entry.isDirectory()) continue;
    const m = statSync(join(entry.parentPath ?? entry.path, entry.name)).mtimeMs;
    if (m > max) max = m;
  }
  return max;
}

function size(path) {
  const abs = join(ROOT, path);
  const st = statSync(abs);
  if (!st.isDirectory()) return st.size;
  let total = 0;
  for (const entry of readdirSync(abs, { withFileTypes: true, recursive: true })) {
    if (!entry.isDirectory()) total += statSync(join(entry.parentPath ?? entry.path, entry.name)).size;
  }
  return total;
}

let missing = 0;
let stale = 0;
let copied = 0;

for (const a of ARTEFACTS) {
  const src = join(ROOT, a.from);
  if (!existsSync(src)) {
    const level = a.required ? "error" : "note ";
    console.log(`${level} ${a.from} is absent — build it with: ${a.built_by}`);
    if (a.required) missing++;
    continue;
  }
  if (a.from.endsWith(".wasm")) {
    const stand = standExports(src);
    if (stand.length) {
      console.log(`error ${a.from} exports ${stand.join(", ")}: it is a stand build, and the packages ship the product module — rebuild with: ${a.built_by}`);
      missing++;
      continue;
    }
  }
  const built = newest(a.from);
  const newestSource = Math.max(0, ...a.sources.map(newest));
  const isStale = newestSource > built;
  if (isStale) {
    stale++;
    console.log(
      `stale ${a.from} predates its sources by ` +
        `${((newestSource - built) / 1000 / 60).toFixed(0)} min — rebuild with: ${a.built_by}`
    );
  }
  const mib = (size(a.from) / 1048576).toFixed(2);
  if (CHECK) {
    if (!isStale) console.log(`ok    ${a.from.padEnd(38)} ${mib.padStart(8)} MiB`);
    continue;
  }
  for (const dest of a.to) {
    const abs = join(PKGS, dest);
    mkdirSync(dirname(abs), { recursive: true });
    cpSync(src, abs, { recursive: true });
    copied++;
    console.log(`copy  ${a.from.padEnd(38)} -> packages/${dest}`);
  }
}

if (missing || stale) {
  console.error(
    `\n${missing} required artefact(s) missing, ${stale} stale. ` +
      `Nothing here can be published from this tree.`
  );
  process.exit(1);
}
console.log(CHECK ? "\nall present and no older than their sources" : `\n${copied} file(s) copied`);
