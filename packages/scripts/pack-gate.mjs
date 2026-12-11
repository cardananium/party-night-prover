#!/usr/bin/env node
// Gate 4: the packages as someone else installs them.
//
//   node packages/scripts/pack-gate.mjs [--keep] [--wasm DIR]
//
// 1. `npm pack` of @cardananium/prover-core, web and chrome into a fresh temp dir
//    (their sizes are the report's);
// 2. `npm install` of the three tarballs there — a consumer's node_modules,
//    the workspace links out of the picture — and no path of the build
//    machine in any installed file (check-no-home-paths.mjs);
// 3. a copy of the wasm into the installed web package's `assets/` (what a
//    tarball packed after `sync-artefacts` carries; here it is copied so the
//    gate does not depend on when the pack happened);
// 4. the page gate — `packages/web/test/prover.test.mjs`, copied beside the
//    install so `@cardananium/prover-web` resolves to the TARBALL, with `PNP_ROOT`
//    naming the repository for the fixtures, the goldens and the Node blob
//    store, and `PNP_WASM` the installed module — under `maxPages`;
// 5. `pnp-copy-assets` from the installed chrome package's bin into an
//    extension directory there, twice (the second run copies nothing);
// 6. `tsc` over a consumer file that imports the three packages' types from
//    the tarballs (the published `.d.ts`, not the workspace's `src/`).
//
// Exit 0 when every step passed. `--keep` leaves the directory for a look.
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkNoHomePaths } from "./check-no-home-paths.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PKGS = join(ROOT, "packages");
const KEEP = process.argv.includes("--keep");
const wasmArg = process.argv.indexOf("--wasm");
const WASM_DIR = wasmArg === -1 ? join(ROOT, "web", "out") : resolve(process.argv[wasmArg + 1]);
const dir = mkdtempSync(join(tmpdir(), "pnp-pack-gate-"));
const t0 = Date.now();
const say = (s) => console.log(`[+${((Date.now() - t0) / 1000).toFixed(1)}s] ${s}`);
const run = (cmd, args, opts = {}) => {
  const r = spawnSync(cmd, args, { encoding: "utf8", ...opts });
  if (r.status !== 0) {
    console.error(`${cmd} ${args.join(" ")} -> exit ${r.status}\n${r.stdout}\n${r.stderr}`);
    process.exit(1);
  }
  return r;
};
let failures = 0;
const ok = (cond, msg) => {
  console.log(`  ${cond ? "ok  " : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

say(`fresh directory ${dir}`);

// 1. pack
const tarballs = {};
for (const name of ["core", "web", "chrome"]) {
  const r = run("npm", ["pack", "--json", "--pack-destination", dir, "-w", `@cardananium/prover-${name}`], { cwd: PKGS });
  const [info] = JSON.parse(r.stdout);
  tarballs[name] = { file: join(dir, info.filename), size: info.size, unpacked: info.unpackedSize, files: info.entryCount, names: info.files.map((f) => f.path) };
  say(`npm pack @cardananium/prover-${name}: ${info.filename} ${(info.size / 1024).toFixed(1)} KiB packed, ${(info.unpackedSize / 1024).toFixed(1)} KiB unpacked, ${info.entryCount} files`);
}
ok(tarballs.core.names.includes("src/pnp-loader.mjs") && tarballs.core.names.includes("dist/pnp-loader.d.mts"), "core ships src/pnp-loader.mjs (the reviewed file) and its JSDoc-derived .d.mts");
ok(tarballs.core.names.includes("src/unstable.mjs") && tarballs.core.names.includes("dist/unstable.d.mts"), "core ships the unstable subpath (src/unstable.mjs and its .d.mts)");
ok(!tarballs.core.names.some((f) => /\.(wasm|txt)$/.test(f)), "core carries no wasm and no goldens");
ok(tarballs.web.names.includes("dist/prover-worker.js") && tarballs.web.names.includes("dist/index.js") && tarballs.web.names.includes("dist/ring-canary.js"), "web ships the worker, the ring's canary and the Prover");
ok(tarballs.web.names.includes("dist/unstable.js") && tarballs.web.names.includes("dist/unstable.d.ts"), "web ships the unstable subpath (the tuning options and the stand's seed, typed)");
ok(tarballs.chrome.names.includes("dist/unstable.js") && tarballs.chrome.names.includes("dist/unstable.d.ts"), "chrome ships the unstable subpath");
ok(tarballs.chrome.names.includes("bin/pnp-copy-assets.mjs") && tarballs.chrome.names.includes("manifest.fragment.json") && tarballs.chrome.names.includes("offscreen.html"), "chrome ships the copier, the manifest fragment and the offscreen page");
ok(!Object.values(tarballs).some((t) => t.names.some((f) => /goldens|\.unproven$/.test(f))), "no tarball carries a golden or a fixture");

// 2. install
writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "pnp-pack-gate", private: true, type: "module" }, null, 2));
const install = run("npm", ["install", "--no-audit", "--no-fund", "--loglevel=error", tarballs.core.file, tarballs.web.file, tarballs.chrome.file], { cwd: dir });
say(`npm install: ${install.stdout.trim().split("\n").pop()}`);
const installed = (name) => join(dir, "node_modules", "@cardananium", `prover-${name}`);
ok(existsSync(join(installed("core"), "src", "pnp-loader.mjs")), "@cardananium/prover-core installed from the tarball");
ok(existsSync(join(installed("web"), "dist", "prover-worker.js")), "@cardananium/prover-web installed from the tarball");
ok(existsSync(join(installed("chrome"), "bin", "pnp-copy-assets.mjs")), "@cardananium/prover-chrome installed from the tarball");
{
  // The tarballs' wasm, glue and JavaScript carry no path of the build machine
  // (panic locations; scripts/path-remap.sh): a /Users/ or /home/ string would
  // publish the builder's user name and directory layout.
  const bad = checkNoHomePaths(["core", "web", "chrome"].map(installed));
  for (const { file, strings } of bad) console.log(`        ${file}: ${strings.length} home path(s), e.g. ${JSON.stringify(strings[0].slice(0, 100))}`);
  ok(bad.length === 0, "no tarball carries a path of the build machine (/Users/, /home/)");
}
const corePkg = JSON.parse(readFileSync(join(installed("core"), "package.json"), "utf8"));
ok(!existsSync(join(installed("core"), "src", "paged.ts")) && corePkg.files.includes("dist"), "no .ts source in the core tarball");

// 3. the wasm
const assets = join(installed("web"), "assets");
mkdirSync(assets, { recursive: true });
// The packages ship the product modules (`pnp_wasm*.wasm`), which carry none of
// the stand's exports — the golden, synthetic and production-shaped circuits and
// the seeded transaction entry point. The page gate below proves at the goldens'
// seeds, which only the stand build (`pnp_wasm_stand.wasm`) can; it is copied in
// under the host module's file name for the gate, and the product modules are
// checked for the absence instead.
const exportsOf = (file) => WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(file))).map((e) => e.name);
const STAND_ONLY = ["pnpw_prove", "pnpw_synthetic_prove", "pnpw_prove_tx_seeded", "pnpw_golden_key_write"];
for (const f of ["pnp_wasm.wasm", "pnp_wasm_threads.wasm"]) {
  const src = join(WASM_DIR, f);
  if (!existsSync(src)) continue;
  const names = exportsOf(src);
  ok(STAND_ONLY.every((n) => !names.includes(n)), `${f}, the product module, has none of ${STAND_ONLY.join(", ")}`);
}
const stand = join(WASM_DIR, "pnp_wasm_stand.wasm");
let wasmCopied = 0;
if (existsSync(stand)) {
  cpSync(stand, join(assets, "pnp_wasm.wasm"));
  wasmCopied++;
}
say(`wasm: ${wasmCopied} module(s) copied from ${WASM_DIR} into ${assets}`);
ok(existsSync(join(assets, "pnp_wasm.wasm")), "the host module is beside the installed package");
const hasTx = (file) => existsSync(file) && WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(file))).some((e) => e.name === "pnpw_prove_tx");
const txModule = hasTx(join(assets, "pnp_wasm.wasm")) ? join(assets, "pnp_wasm.wasm") : hasTx(join(assets, "pnp_wasm_tx.wasm")) ? join(assets, "pnp_wasm_tx.wasm") : null;

// 4. the page gate from the installed package
// Laid out as in packages/: the tests import the fixture helpers of core's tests
// by the relative path ../../core/test/support/.
const testDir = join(dir, "web", "test");
mkdirSync(testDir, { recursive: true });
for (const f of readdirSync(join(PKGS, "web", "test"))) cpSync(join(PKGS, "web", "test", f), join(testDir, f));
cpSync(join(PKGS, "core", "test", "support"), join(dir, "core", "test", "support"), { recursive: true });
say(`page gate: ledger8 and ledger9 SDK from ${dir} (PNP_ROOT=${ROOT}, PNP_WASM=${txModule ?? "none"})`);
const gate = spawnSync(process.execPath, ["--test", "web/test/prover.test.mjs", "web/test/ledger9.test.mjs"], {
  cwd: dir, encoding: "utf8", env: { ...process.env, PNP_ROOT: ROOT, ...(txModule ? { PNP_WASM: txModule } : {}) },
});
process.stdout.write(gate.stdout.split("\n").filter((l) => /^(✔|✖|ℹ (tests|pass|fail|create|claim|cancel|respawn|PENDING|second|shielded))/.test(l)).map((l) => `    ${l}`).join("\n") + "\n");
ok(gate.status === 0, `the page gate passed from the installed package (exit ${gate.status})`);
ok(/ℹ pass 4/.test(gate.stdout) && /ℹ fail 0/.test(gate.stdout), "4 tests, 0 failed (including ledger9)");
ok(!/ℹ skipped [1-9]/.test(gate.stdout), "nothing skipped (the module and the artefacts were found)");
const resolved = spawnSync(process.execPath, ["--input-type=module", "-e", 'import("@cardananium/prover-web").then(() => console.log(import.meta.resolve("@cardananium/prover-web")))'], { cwd: dir, encoding: "utf8" });
ok(resolved.stdout.includes(join(dir, "node_modules")), `@cardananium/prover-web resolved from ${join(dir, "node_modules")} (${resolved.stdout.trim()})`);

// 5. the copier, installed
const ext = join(dir, "ext", "pnp");
const bin = join(dir, "node_modules", ".bin", "pnp-copy-assets");
const copy1 = run(bin, [ext, "--wasm", assets], { cwd: dir });
const copy2 = run(bin, [ext, "--wasm", assets], { cwd: dir });
const line = (out) => out.stdout.split("\n").find((l) => l.startsWith("copy:")) ?? "";
say(`pnp-copy-assets: ${line(copy1)} | again: ${line(copy2)}`);
ok(/(\d+) copied, 0 unchanged/.test(line(copy1)), "the first copy copied everything");
ok(/^copy: 0 copied, (\d+) unchanged, 0 stale, 0 required missing/.test(line(copy2)), "the second copy copied nothing (idempotent)");
const check = spawnSync(bin, [ext, "--wasm", assets, "--check", "--quiet"], { cwd: dir, encoding: "utf8" });
ok(check.status === 0, "--check exits 0 on a current copy");
const bare = [];
for (const sub of ["core", "web", "chrome"]) {
  for (const f of readdirSync(join(ext, sub))) {
    if (!/\.(m?js)$/.test(f)) continue;
    const src = readFileSync(join(ext, sub, f), "utf8");
    if (/(\bfrom\s*|\bimport\s*\(\s*)["']@cardananium\/prover-/.test(src)) bare.push(`${sub}/${f}`);
  }
}
ok(bare.length === 0, `no bare @cardananium/prover-* import survives in the copied bundle${bare.length ? ` (${bare.join(", ")})` : ""}`);
const flat = spawnSync(process.execPath, ["--input-type=module", "-e", 'Promise.all([import("./ext/pnp/web/index.js"), import("./ext/pnp/chrome/client.js")]).then(([w, c]) => console.log(typeof w.Prover, typeof c.PnpClient))'], { cwd: dir, encoding: "utf8" });
ok(flat.stdout.trim() === "function function", `the copied bundle's modules load (${flat.stdout.trim() || flat.stderr.trim().split("\n")[0]})`);

// 6. a consumer's tsc over the tarballs' types
writeFileSync(join(dir, "consumer.ts"), `
import { load, pagedMaxPages, manifestFor, txBlobIds } from "@cardananium/prover-core";
import { gpuNttFloor, gpuProbe } from "@cardananium/prover-core/unstable";
import type { NttFloor } from "@cardananium/prover-core/unstable";
import type { PagedProver, StandPagedProver, BlobStore } from "@cardananium/prover-core/paged";
import type { StandPnp } from "@cardananium/prover-core";
import { proveTransactionSeeded } from "@cardananium/prover-core/unstable";
import type { TransactionProver, TxEstimate } from "@cardananium/prover-core/tx";
import { Prover, resolveAssets } from "@cardananium/prover-web";
import type { ProverCaps, WorkerMessage } from "@cardananium/prover-web";
import type { UnstableProverOptions, UnstableProveTransactionOptions } from "@cardananium/prover-web/unstable";
import type { UnstableProverConfig, UnstableProveOptions } from "@cardananium/prover-chrome/unstable";
import { PnpClient, installRelay, OFFSCREEN_TARGET } from "@cardananium/prover-chrome";
import type { OffscreenRequest } from "@cardananium/prover-chrome/protocol";
export const pages: number = pagedMaxPages({ budgetBytes: 1 << 30, threads: 4 });
export const ids = txBlobIds(manifestFor("testnet-02"));
export const assets = resolveAssets("https://cdn.example/pnp/");
const tuning: UnstableProverOptions = { gpuNttMany: false, txProverKind: "paged", gpuNttMinLogN: "auto" };
const seeded: UnstableProveTransactionOptions = { seed: 42 };
export async function page(): Promise<ProverCaps> { const p = await Prover.create({ threads: 0, unstable: tuning }); await p.proveTransaction(new Uint8Array(1), { unstable: seeded }); return p.caps; }
export function ext(): PnpClient { installRelay(); const config: UnstableProverConfig = { gpuSplit: true }; const stand: UnstableProveOptions = { seed: 7 }; void stand; return new PnpClient({ prover: { totalBytes: 1 << 29, unstable: config } }); }
export type T = [PagedProver, StandPagedProver, StandPnp, BlobStore, TransactionProver, TxEstimate, WorkerMessage, OffscreenRequest, typeof OFFSCREEN_TARGET, Awaited<ReturnType<typeof load>>, typeof proveTransactionSeeded];
// What the main entries do not promise: the stand's paged prover, the moved tuning options, the stand's seed.
export function stand(p: Awaited<ReturnType<typeof load>>, s: StandPnp): unknown {
  // @ts-expect-error provePaged is served by a stand module only (StandPnp)
  p.provePaged;
  return s.provePaged;
}
// @ts-expect-error a tuning option is an unstable option now
export const moved = (): Promise<Prover> => Prover.create({ gpuNttMany: false });
export const seedless = (p: Prover): Promise<unknown> => p.proveTransaction(new Uint8Array(1), {
  // @ts-expect-error the seed is the stand's, under unstable
  seed: 1,
});
export async function knobs(): Promise<NttFloor> { const p = await load(new Uint8Array(0)); gpuProbe(p, 13); return gpuNttFloor(p, [13, 14]); }
`);
writeFileSync(join(dir, "tsconfig.json"), JSON.stringify({
  compilerOptions: { target: "ES2022", module: "ES2022", moduleResolution: "bundler", lib: ["ES2022", "DOM", "DOM.Iterable", "WebWorker"], strict: true, noEmit: true, skipLibCheck: true, types: ["chrome"], typeRoots: [join(PKGS, "node_modules", "@types")] },
  files: ["consumer.ts"],
}, null, 2));
const tsc = spawnSync(join(PKGS, "node_modules", ".bin", "tsc"), ["-p", "tsconfig.json"], { cwd: dir, encoding: "utf8" });
ok(tsc.status === 0, `a consumer typechecks against the tarballs' .d.ts (${tsc.status === 0 ? "clean" : tsc.stdout.trim().split("\n").slice(0, 3).join(" | ")})`);

// the report
console.log();
console.log("| package | packed | unpacked | files |");
console.log("| --- | ---: | ---: | ---: |");
for (const [name, t] of Object.entries(tarballs)) console.log(`| @cardananium/prover-${name} | ${(t.size / 1024).toFixed(1)} KiB | ${(t.unpacked / 1024).toFixed(1)} KiB | ${t.files} |`);
console.log();
console.log(failures === 0 ? "PACK GATE PASSED" : `PACK GATE FAILED (${failures})`);
if (!KEEP) rmSync(dir, { recursive: true, force: true });
else say(`kept ${dir}`);
process.exit(failures === 0 ? 0 : 1);
