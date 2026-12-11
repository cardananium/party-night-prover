// `@cardananium/prover-core` as a package: the runtime entry is the
// loader file itself, the typed façade (`dist/index.js`, the same surface for
// a host that prefers it) exports every name the loader does, and the two
// formulas every host computes (`pagedMaxPages`, `txBlobIds`) answer as
// documented.
import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import * as core from "@cardananium/prover-core";
import * as ring from "@cardananium/prover-core/ring";
import { PHASE_COUNT } from "@cardananium/prover-core/paged";

test("the runtime entry is src/pnp-loader.mjs, and the loader's self-URL (the thread worker) points at it", () => {
  const url = import.meta.resolve("@cardananium/prover-core");
  assert.ok(url.endsWith("/packages/core/src/pnp-loader.mjs"), url);
  assert.equal(typeof core.load, "function");
  assert.equal(typeof core.spawnThreadWorker, "function");
  // The scratch sealing option is on the instance, beside the stores.
  assert.equal(typeof core.Pnp.prototype.scratchSealing, "function");
  assert.equal(typeof core.Pnp.prototype.storeOpenWith, "function");
  assert.equal(typeof ring.makeRing, "function");
  assert.equal(PHASE_COUNT, core.PHASE_NAMES.length, "the typed module's PHASE_COUNT is the loader's PHASE_NAMES.length");
});

test("the typed façade exports every name the loader does, and narrows the ones it names", async () => {
  const facadeUrl = new URL("../dist/index.js", import.meta.url);
  if (!existsSync(fileURLToPath(facadeUrl))) return; // needs `npm run build -w @cardananium/prover-core`
  const facade = await import(facadeUrl);
  for (const name of Object.keys(core)) assert.ok(name in facade, `façade lacks ${name}`);
  assert.equal(facade.load, core.load);
  assert.equal(facade.pagedMaxPages, core.pagedMaxPages);
  assert.equal(facade.PnpCancelledError, core.PnpCancelledError);
});

test("pagedMaxPages is the paged ring's formula: ceil((3 MiB + 10 MiB + (2 MiB + 64 KiB)·(T−1) + budget·1.25) / 64 KiB)", () => {
  const MiB = 1048576;
  const pages = (budget, T) => Math.ceil((3 * MiB + 10 * MiB + (2 * MiB + 65536) * (T - 1) + budget * 1.25) / 65536);
  for (const [budget, T] of [[256 * MiB, 1], [256 * MiB, 4], [1024 * MiB, 8], [0, 1]]) {
    assert.equal(core.pagedMaxPages({ budgetBytes: budget, threads: T }), Math.max(1, pages(budget, T)));
  }
  assert.throws(() => core.pagedMaxPages({ budgetBytes: -1 }), RangeError);
});

test("the default network is ledger-9: manifestFor, fetchArtefacts and resolveKeys; testnet-02 (ledger 8) is named", async () => {
  assert.equal(core.manifestFor(), core.manifestFor("ledger-9"));
  assert.equal(core.manifestFor().ledger, "9");
  assert.equal(core.manifestFor().generation, 10);
  assert.match(core.manifestFor("testnet-02").ledger, /^8\./, "ledger 8 stays reachable by its name");
  // No network: the ledger 9 deployed set from the ledger 9 bucket (the first path is the smallest SRS).
  const asked = [];
  const fetchImpl = async (url) => { asked.push(url); return new Response(null, { status: 404 }); };
  const store = { size: () => 0, truncate() {} };
  await assert.rejects(core.fetchArtefacts({ store, ids: () => 16, fetchImpl }), (e) => e.kind === "http" && e.status === 404);
  const l9 = core.manifestFor("ledger-9");
  assert.deepEqual(asked, [`${l9.bucket}/${core.deployedSet(l9)[0]}`]);
  assert.ok(core.deployedSet(l9).some((p) => p.startsWith("dust/10/")), "generation 10's Dust bundle");
  await assert.rejects(core.fetchArtefacts({ network: "testnet-02", store, ids: () => 16, fetchImpl }), (e) => e.kind === "http");
  assert.equal(asked.at(-1), `${core.manifestFor("testnet-02").bucket}/${core.deployedSet(core.manifestFor("testnet-02"))[0]}`);
  assert.equal((await core.resolveKeys()).manifest, l9);
  assert.equal((await core.resolveKeys({ network: "testnet-02" })).manifest, core.manifestFor("testnet-02"));
});

test("txBlobIds names one blob per deployed artefact from TX_POOL_BASE = 16 for testnet-02", () => {
  const manifest = core.manifestFor("testnet-02");
  const b = core.txBlobIds(manifest);
  const paths = core.deployedSet(manifest);
  assert.equal(paths.length, 12);
  assert.equal(Object.keys(b.ids).length, 12);
  assert.equal(Math.min(...Object.values(b.ids)), core.TX_POOL_BASE);
  assert.deepEqual(Object.keys(b.keys).sort(), ["midnight/dust/spend", "midnight/zswap/output", "midnight/zswap/spend"]);
  assert.deepEqual(Object.keys(b.srs).map(Number).sort((x, y) => x - y), [13, 14, 15]);
  assert.throws(() => core.manifestFor("nowhere"), /nowhere/);
});

test("ledger9 selects the epoch the transaction entry points are called with, before attaching generation10 keys", () => {
  const manifest = core.manifestFor("ledger-9");
  assert.equal(manifest.ledger, "9");
  assert.equal(core.deployedSet(manifest).length, 12);
  assert.ok(core.deployedSet(manifest).some(path => path.startsWith("dust/10/")));
  // One export per call, the ledger epoch its first argument: a module that
  // records what it was given.
  const memory = new WebAssembly.Memory({ initial: 1 });
  const seen = [];
  const answer = new TextEncoder().encode('{"proofs":0,"kMax":0,"kMin":0,"external":0,"bytesIn":1,"walk":[]}');
  const exports = {
    memory,
    pnpw_abi_version: () => 7,
    pnpw_input_ptr: () => 0,
    pnpw_result_ptr: () => 100,
    pnpw_check_tx: (ledger) => { seen.push(["check", ledger]); new Uint8Array(memory.buffer).set(answer, 100); return answer.length; },
    pnpw_estimate_tx: (ledger) => { seen.push(["estimate", ledger]); new Uint8Array(memory.buffer).set(answer, 100); return answer.length; },
    pnpw_prove_tx: () => -1,
  };
  const pnp = new core.Pnp({ exports }, null);
  const tx = new Uint8Array([1]);
  assert.equal(pnp.txLedgerVersion, 9, "ledger 9 until a host says 8");
  pnp.checkTransaction({ tx });
  // Ledger 8 (legacy, for local networks) is reached by naming it.
  assert.equal(pnp.setLedgerVersion(8), 8);
  pnp.checkTransaction({ tx });
  pnp.estimateTransaction({ tx, totalBytes: 1 << 28 });
  assert.equal(pnp.setLedgerVersion(8), 8, "selecting the epoch in force again is nothing");
  assert.deepEqual(seen, [["check", 9], ["check", 8], ["estimate", 8]]);
  assert.equal(pnp.e, exports, "the module's exports are not replaced by a per-epoch table");
  pnp.txBound = { count: {} };
  assert.throws(() => pnp.setLedgerVersion(9), /detach/);
  pnp.txBound = {};
  assert.equal(pnp.setLedgerVersion(), 9, "9 is the default argument");
  pnp.checkTransaction({ tx });
  assert.deepEqual(seen.at(-1), ["check", 9]);
  assert.throws(() => pnp.setLedgerVersion(10), RangeError);
  // A module with no transaction prover has no ledger 9 either: it starts on 8 and refuses 9.
  const bare = new core.Pnp({ exports: { memory, pnpw_abi_version: () => 7 } }, null);
  assert.equal(bare.txLedgerVersion, 8);
  assert.equal(bare.setLedgerVersion(8), 8);
  assert.throws(() => bare.setLedgerVersion(9), /no transaction prover/);
  assert.throws(() => bare.setLedgerVersion(), /no transaction prover/);
  // The loader speaks ABI 7 only: a module with the older entry points would be read as a different call.
  assert.throws(() => new core.Pnp({ exports: { memory, pnpw_abi_version: () => 6 } }, null), /module ABI 6, loader supports 7/);
});

test("a seed is refused by name on a module that has no seeded entry point, and is reached through the unstable subpath", async () => {
  const { proveTransactionSeeded } = await import("@cardananium/prover-core/unstable");
  const memory = new WebAssembly.Memory({ initial: 1 });
  const pnp = new core.Pnp({ exports: { memory, pnpw_abi_version: () => 7, pnpw_input_ptr: () => 0, pnpw_prove_tx: () => -1 } }, null);
  assert.throws(() => proveTransactionSeeded(pnp, { tx: new Uint8Array([1]) }, 42), /pnpw_prove_tx_seeded.*stand module/);
  for (const bad of [-1, 1.5, NaN, "42", 2 ** 60]) assert.throws(() => proveTransactionSeeded(pnp, { tx: new Uint8Array([1]) }, bad), RangeError, String(bad));
  // The seed reaches the module's seeded entry point, the ledger epoch first, and nothing else changes.
  const seen = [];
  const seeded = new core.Pnp({
    exports: {
      memory, pnpw_abi_version: () => 7, pnpw_input_ptr: () => 0, pnpw_result_ptr: () => 0, pnpw_proof_ptr: () => 0, pnpw_digest_hex_ptr: () => 0,
      pnpw_prove_tx: (ledger) => { seen.push([ledger, null]); return 0; },
      pnpw_prove_tx_seeded: (ledger, n, seed) => { seen.push([ledger, seed]); return 0; },
    },
  }, null);
  seeded.proveTransaction({ tx: new Uint8Array([1]) });
  proveTransactionSeeded(seeded, { tx: new Uint8Array([1]) }, 42);
  assert.deepEqual(seen, [[9, null], [9, 42]], "an unseeded call is the entry point without a seed; the seeded one carries it (on the default epoch, 9)");
});

test("the tuning knobs and the stand's seed are on the unstable subpath, and the main entry has none of them", async () => {
  const unstable = await import("@cardananium/prover-core/unstable");
  const knobs = ["gpuSplit", "gpuProbe", "gpuProbeNtt", "gpuProbeNttMany", "gpuNttFloor", "gpuNttListFloor", "gpuNttListFrom", "gpuNttMany", "gpuWindowLeave", "productStreams", "windowPrime", "keyIndexForms", "txProverKind", "proveTransactionSeeded"];
  assert.deepEqual(Object.keys(unstable).sort(), [...knobs].sort(), "the subpath is the knobs and the seeded entry, and nothing else");
  for (const name of knobs) {
    assert.equal(typeof unstable[name], "function", name);
    assert.equal(name in core, false, `${name} is not on the main entry`);
    assert.equal(name in core.Pnp.prototype, false, `${name} is not a method of Pnp`);
  }
  // On a module without the export each answers its "none" and touches nothing.
  const bare = { e: {}, text: () => "" };
  assert.equal(unstable.gpuSplit(bare), false);
  assert.equal(unstable.gpuNttMany(bare, true), false);
  assert.equal(unstable.productStreams(bare, true), false);
  assert.equal(unstable.gpuProbeNtt(bare, 13), null);
  assert.deepEqual(unstable.gpuProbe(bare), { n: 0, gpuMs: 0, cpuMs: 0, answered: false, agrees: false });
  unstable.txProverKind(bare, "auto");
  assert.throws(() => unstable.txProverKind(bare, "paged"), /no transaction prover-kind option/);
});
