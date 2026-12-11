#!/usr/bin/env node
// pnp-copy-assets — put the prover into an MV3 extension directory.
//
//   npx pnp-copy-assets <extension-dir>/pnp [--wasm DIR] [--force] [--check] [--quiet]
//
// MV3 forbids an extension reaching outside its own directory (no import
// from node_modules, no fetch of a file that is not in the bundle), and a
// module worker resolves no bare specifier, so the three packages are COPIED
// in, laid out as they are published and joined by relative paths:
//
//   <target>/assets/   pnp_wasm.wasm, pnp_wasm_threads.wasm (if built), their
//                      `_simd` variants (if built), the
//                      GPU agent (gpu-agent.js, pnp_gpu_agent.js,
//                      pnp_gpu_agent_bg.wasm, snippets/, if built) and the
//                      ring protocol the agent imports beside it
//   <target>/core/     @cardananium/prover-core: pnp-loader.mjs, pnp-ring.mjs, unstable.mjs, index.js (the façade), paged.js, tx.js
//   <target>/web/      @cardananium/prover-web:  index.js, core.js, messages.js, prover-worker.js, ring-canary.js, paged.js, tx.js
//   <target>/chrome/   @cardananium/prover-chrome: index.js, client.js, offscreen.js, protocol.js, tx.js, paged.js, offscreen.html
//
// Every `from "@cardananium/prover-<pkg>[/<entry>]"` in the copied JavaScript is
// rewritten to the relative path of that file in this layout — the one edit
// a bundler would make, made visibly, so `@cardananium/prover-web`'s
// `new URL("./prover-worker.js", import.meta.url)` and
// `new URL("../assets/pnp_wasm.wasm", import.meta.url)` resolve inside the
// bundle with no configuration. Nothing else in the files changes; MV3
// reviews every byte, and every byte is the published one.
//
// Idempotent: a file whose size and content already match is left alone
// and reported as `same`; `--force` rewrites everything; `--check` copies
// nothing and exits 1 when a required file is missing or stale. The wasm
// comes from `@cardananium/prover-web/assets` (what `packages/scripts/sync-artefacts.mjs`
// fills, and what the tarball carries when it was packed after a sync) or
// `--wasm DIR` / `PNP_WASM_DIR` (a `web/out` directory). The host module is
// required; the threads build and the GPU agent are optional and reported.
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";

const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const opt = (name) => {
  const i = args.indexOf(name);
  return i === -1 ? null : args[i + 1];
};
const target = args.find((a) => !a.startsWith("--") && args[args.indexOf(a) - 1] !== "--wasm");
if (!target || flag("--help")) {
  console.error("usage: pnp-copy-assets <target-dir> [--wasm DIR] [--force] [--check] [--quiet]");
  process.exit(target ? 0 : 2);
}
const FORCE = flag("--force");
const CHECK = flag("--check");
const QUIET = flag("--quiet");
const OUT = resolve(target);

const require = createRequire(import.meta.url);
function packageRoot(name) {
  try {
    return dirname(require.resolve(`${name}/package.json`));
  } catch (err) {
    console.error(`error: ${name} is not installed beside @cardananium/prover-chrome (${err.message})`);
    process.exit(2);
  }
}
const CORE = packageRoot("@cardananium/prover-core");
const WEB = packageRoot("@cardananium/prover-web");
const CHROME = resolve(dirname(new URL(import.meta.url).pathname), "..");
const WASM_DIR = opt("--wasm") ?? process.env.PNP_WASM_DIR ?? join(WEB, "assets");

// -- the specifier rewrite ---------------------------------------------------
const ENTRY = {
  core: { "": "pnp-loader.mjs", loader: "pnp-loader.mjs", ring: "pnp-ring.mjs", sha256: "sha256.mjs", manifest: "manifests.mjs", unstable: "unstable.mjs" },
  web: { "": "index.js", worker: "prover-worker.js", canary: "ring-canary.js" },
  chrome: { "": "index.js" },
};
function rewrite(source, fromDir) {
  return source.replace(/(\bfrom\s*|\bimport\s*\(\s*)(["'])@cardananium\/prover-([a-z]+)(?:\/([a-z0-9-]+))?\2/g, (all, lead, q, pkg, entry) => {
    const table = ENTRY[pkg];
    if (!table) return all;
    const file = table[entry ?? ""] ?? `${entry}.js`;
    const rel = relative(fromDir, join(pkg, file)).split("\\").join("/");
    return `${lead}${q}${rel.startsWith(".") ? rel : `./${rel}`}${q}`;
  });
}

// -- the plan -----------------------------------------------------------------
const plan = [];
const add = (from, to, { required = true, transform = null, what = "" } = {}) => plan.push({ from, to, required, transform, what });
const js = (dir, exts) => (existsSync(dir) ? readdirSync(dir).filter((f) => exts.some((e) => f.endsWith(e)) && !f.endsWith(".map")) : []);

for (const f of ["pnp-loader.mjs", "pnp-ring.mjs", "sha256.mjs", "manifests.mjs", "unstable.mjs"]) add(join(CORE, "src", f), join("core", f), { what: "@cardananium/prover-core" });
for (const f of js(join(CORE, "dist"), [".js"])) add(join(CORE, "dist", f), join("core", f), { what: "@cardananium/prover-core", transform: (s) => rewrite(s, "core") });
for (const f of js(join(WEB, "dist"), [".js"])) add(join(WEB, "dist", f), join("web", f), { what: "@cardananium/prover-web", transform: (s) => rewrite(s, "web") });
for (const f of js(join(CHROME, "dist"), [".js"])) add(join(CHROME, "dist", f), join("chrome", f), { what: "@cardananium/prover-chrome", transform: (s) => rewrite(s, "chrome") });
add(join(CHROME, "offscreen.html"), join("chrome", "offscreen.html"), { what: "@cardananium/prover-chrome" });
add(join(WASM_DIR, "pnp_wasm.wasm"), join("assets", "pnp_wasm.wasm"), { what: "the host module (./scripts/build-wasm.sh host)" });
add(join(WASM_DIR, "pnp_wasm_threads.wasm"), join("assets", "pnp_wasm_threads.wasm"), { required: false, what: "the threads build (./scripts/build-wasm.sh threads)" });
// The SIMD variants, loaded where the engine validates WebAssembly SIMD
// (`pickModule` in @cardananium/prover-core); a bundle without them loads the plain modules.
add(join(WASM_DIR, "pnp_wasm_simd.wasm"), join("assets", "pnp_wasm_simd.wasm"), { required: false, what: "the host module with WebAssembly SIMD (./scripts/build-wasm.sh host)" });
add(join(WASM_DIR, "pnp_wasm_threads_simd.wasm"), join("assets", "pnp_wasm_threads_simd.wasm"), { required: false, what: "the threads build with WebAssembly SIMD (./scripts/build-wasm.sh threads)" });
add(join(WASM_DIR, "pnp_wasm_tx.wasm"), join("assets", "pnp_wasm_tx.wasm"), { required: false, what: "the transaction module, while it is a separate build (./scripts/build-wasm.sh tx)" });
for (const f of ["gpu-agent.js", "pnp_gpu_agent.js", "pnp_gpu_agent_bg.wasm"]) add(join(WASM_DIR, f), join("assets", f), { required: false, what: "the GPU agent (./scripts/build-wasm.sh gpu)" });
const snippets = join(WASM_DIR, "snippets");
if (existsSync(snippets)) {
  for (const entry of readdirSync(snippets, { withFileTypes: true, recursive: true })) {
    if (entry.isDirectory()) continue;
    const abs = join(entry.parentPath ?? entry.path, entry.name);
    add(abs, join("assets", "snippets", relative(snippets, abs)), { required: false, what: "the GPU agent's snippets" });
  }
}
// The agent imports "./pnp-ring.mjs" beside itself (scripts/build-wasm.sh does the same for web/ext).
add(join(CORE, "src", "pnp-ring.mjs"), join("assets", "pnp-ring.mjs"), { required: false, what: "the ring protocol beside the agent" });

// -- run -----------------------------------------------------------------------
const sha = (b) => createHash("sha256").update(b).digest("hex").slice(0, 12);
let missing = 0, stale = 0, copied = 0, same = 0;
const rows = [];
for (const p of plan) {
  const dest = join(OUT, p.to);
  if (!existsSync(p.from)) {
    if (p.required) missing++;
    rows.push([p.required ? "MISSING" : "absent ", p.to, `<- ${p.what}`]);
    continue;
  }
  let bytes = readFileSync(p.from);
  if (p.transform) bytes = Buffer.from(p.transform(bytes.toString("utf8")), "utf8");
  const have = existsSync(dest) ? readFileSync(dest) : null;
  const equal = have && have.length === bytes.length && sha(have) === sha(bytes);
  if (equal && !FORCE) {
    same++;
    rows.push(["same   ", p.to, `${(bytes.length / 1024).toFixed(1)} KiB`]);
    continue;
  }
  if (CHECK) {
    stale++;
    rows.push([have ? "stale  " : "needed ", p.to, `${(bytes.length / 1024).toFixed(1)} KiB`]);
    continue;
  }
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, bytes);
  copied++;
  rows.push([have ? "updated" : "copied ", p.to, `${(bytes.length / 1024).toFixed(1)} KiB`]);
}
if (!QUIET) {
  for (const [state, to, note] of rows) console.log(`${state}  ${to.padEnd(40)} ${note}`);
  console.log(`\n${CHECK ? "check" : "copy"}: ${copied} copied, ${same} unchanged, ${stale} ${CHECK ? "to copy" : "stale"}, ${missing} required missing -> ${OUT}`);
  if (!missing && !CHECK) {
    console.log(`\nmanifest: merge ${relative(process.cwd(), join(CHROME, "manifest.fragment.json"))}; the offscreen page is ${relative(dirname(OUT), join(OUT, "chrome", "offscreen.html"))} (pass it as PnpClient's offscreenUrl if your target is not <extension>/pnp)`);
  }
}
process.exit(missing || (CHECK && stale) ? 1 : 0);
