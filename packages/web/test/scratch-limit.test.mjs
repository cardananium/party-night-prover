// `@cardananium/prover-web`'s scratch ceiling, end to end in Node through the
// worker a browser runs: `Prover.create({scratchLimitBytes})` and a call's own
// reach the module; a transaction whose scratch does not fit rejects with
// `PnpScratchLimitError` (code -30, the module's text in `detail`) — from the
// estimate and from the prove, before any proof — and the prover is the same
// worker afterwards (an ordinary failure, nothing condemned or respawned);
// a scratch ceiling that holds proves; a call's `0` lifts the create's. The fixture is
// `empty-offer` (one `dust/spend`, k=13), at the least memory budget that keeps
// part of its scratch off the RAM tier. The module is `PNP_WASM`, else
// `web/out/pnp_wasm.wasm` (the product module), else the stand module.
import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Prover, PnpScratchLimitError } from "@cardananium/prover-web";
import { manifestFor, deployedSet } from "@cardananium/prover-core";
import { nodeWorkerFactory } from "./node-worker.mjs";
import { fixtureServer } from "./fixture-server.mjs";
import { fixtureDir, missingFixture } from "../../core/test/support/fixtures.mjs";

const ROOT = process.env.PNP_ROOT ?? fileURLToPath(new URL("../../../", import.meta.url));
// The ledger 8 transaction is Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh).
const FIXTURE = join(fixtureDir("conformance/tx"), "empty-offer.unproven");
const MAX_PAGES = Number(process.env.PNP_TX_MAX_PAGES ?? 16384);
const MIB = 1 << 20;
const cacheDir = () =>
  process.env.MIDNIGHT_PP ??
  (process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "midnight", "zk-params") : join(homedir(), ".cache", "midnight", "zk-params"));

function findModule() {
  if (process.env.PNP_WASM) return process.env.PNP_WASM;
  for (const name of ["pnp_wasm.wasm", "pnp_wasm_stand.wasm"]) {
    const file = join(ROOT, "web", "out", name);
    if (!existsSync(file)) continue;
    const exports = WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(file)));
    if (exports.some((e) => e.name === "pnpw_tx_scratch_limit")) return file;
  }
  return null;
}

const MODULE = findModule();
const manifest = manifestFor("testnet-02");
const paths = deployedSet(manifest);
const missing = paths.filter((p) => !existsSync(join(cacheDir(), p)));
const why = !MODULE
  ? "no module with pnpw_tx_scratch_limit under web/out (./scripts/build-wasm.sh host)"
  : missingFixture("conformance/tx", "empty-offer.unproven") || (missing.length ? `run ./ci/fetch-artefacts.sh (${missing.join(", ")} not in ${cacheDir()})` : false);

test("Prover in Node: a scratch ceiling is refused with PnpScratchLimitError before any proof, the worker lives on, a scratch ceiling that holds proves", { skip: why, timeout: 900_000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-web-scratch-limit-"));
  const server = await fixtureServer(cacheDir());
  const lines = [];
  const common = {
    assets: { wasm: pathToFileURL(MODULE) },
    network: "testnet-02",
    source: server.base,
    maxPages: MAX_PAGES,
    threads: 1,
    store: { kind: "module", url: new URL("./file-store.mjs", import.meta.url).href, args: { dir } },
    worker: nodeWorkerFactory(),
    log: (s) => lines.push(s),
  };
  const tx = new Uint8Array(readFileSync(FIXTURE));
  let prover = null;
  try {
    prover = await Prover.create(common);
    // The memory budget at which part of the k=13 scratch is on the device.
    let found = null;
    for (const mib of [24, 32, 40, 48, 64, 96, 128]) {
      let est;
      try {
        est = await prover.estimateTransaction(tx, { totalBytes: mib * MIB });
      } catch (e) {
        if (/failed with -27/.test(String(e?.message))) continue; // below the floor: the memory's refusal
        throw e;
      }
      assert.equal(est.scratchLimitBytes, 0, "no scratch ceiling set");
      if (est.scratchBytes > 0) { found = { mib, need: est.scratchBytes }; break; }
    }
    if (!found) {
      t.diagnostic("SKIP: the k=13 scratch stays in the RAM tier at every memory budget that fits");
      return;
    }
    const { mib, need } = found;
    t.diagnostic(`empty-offer at ${mib} MiB: ${(need / 1024).toFixed(0)} KiB on the scratch slot`);
    prover.close();
    await new Promise((r) => setTimeout(r, 200));

    // A prover created with the memory budget and a scratch ceiling the transaction does not fit.
    prover = await Prover.create({ ...common, totalBytes: mib * MIB, scratchLimitBytes: Math.floor(need / 2) });
    const refusal = (e) => e instanceof PnpScratchLimitError && e.name === "PnpScratchLimitError" && e.code === -30 && /ceiling/.test(e.detail) && /midnight\/dust\/spend/.test(e.detail);
    await assert.rejects(prover.estimateTransaction(tx, { totalBytes: mib * MIB }), refusal, "the create's scratch ceiling applies to the estimate");
    const events = [];
    await assert.rejects(prover.proveTransaction(tx, { onEvent: (e) => events.push(e) }), refusal, "and to the prove, before any proof");
    assert.deepEqual(events.filter((e) => e.kind === 9 && e.a > 0), [], "no proof completed");
    assert.ok(!lines.some((l) => /fresh worker/.test(l)), "an ordinary failure: no respawn");

    // A call's own scratch ceiling wins over the create's: one that holds, then none.
    const limit = need + 4 * MIB;
    const held = await prover.estimateTransaction(tx, { totalBytes: mib * MIB, scratchLimitBytes: limit });
    assert.deepEqual([held.scratchLimitBytes, held.scratchBytes], [limit, need]);
    const proved = await prover.proveTransaction(tx, { scratchLimitBytes: limit });
    assert.ok(proved.len > tx.length);
    assert.ok(proved.proofStats?.some((p) => p.diskWritten > 0), `the proof really used the scratch file: ${JSON.stringify(proved.proofStats)}`);
    const lifted = await prover.proveTransaction(tx, { scratchLimitBytes: 0 });
    assert.equal(lifted.len, proved.len);
    // And the refusal again, on the same worker: nothing was left in its way.
    await assert.rejects(prover.proveTransaction(tx), refusal);
    assert.ok(!lines.some((l) => /fresh worker/.test(l)), "still the first worker");
    assert.equal(prover.busy, false);
  } finally {
    prover?.close();
    server.close();
    await new Promise((r) => setTimeout(r, 200));
    rmSync(dir, { recursive: true, force: true });
  }
});
