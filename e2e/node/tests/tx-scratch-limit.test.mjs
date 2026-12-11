// The transaction's scratch ceiling through the loader and the PRODUCT module
// (`web/out/pnp_wasm.wasm`, `./web/build-wasm.sh host`): `scratchLimitBytes`
// on `proveTransaction` / `estimateTransaction` (and as `attachTxKeys`'s
// default) reaches the module's `pnpw_tx_scratch_limit`; the estimate reports
// what the proof would put on the pool's scratch slot (`scratchBytes`) and the
// scratch ceiling it was planned under; a scratch ceiling below it is refused with
// `PnpScratchLimitError` (code -30, not the memory budget's refusal) before
// any proof and with the slot untouched; one that holds proves, and the slot is
// empty after the proof; a call that names none does not inherit the last
// call's. No seed: a wallet's module has no seeded entry point, and nothing
// here needs one. The fixture is `empty-offer` (one `dust/spend`, k=13), at the
// least memory budget that keeps part of its scratch off the RAM tier.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";
import { POOL, Pnp, PnpScratchLimitError, deployedSet, load, manifestFor, txBlobIds } from "../../../packages/core/src/pnp-loader.mjs";
import { fixtureDir, missingFixture } from "../../../packages/core/test/support/fixtures.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");
const MODULE = join(ROOT, "web", "out", "pnp_wasm.wasm");
// The ledger 8 transaction is Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh).
const FIXTURE = join(fixtureDir("conformance/tx"), "empty-offer.unproven");
const cacheDir = () =>
  process.env.MIDNIGHT_PP ??
  (process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "midnight", "zk-params") : join(homedir(), ".cache", "midnight", "zk-params"));

const manifest = manifestFor("testnet-02");
const paths = deployedSet(manifest);
const missing = paths.filter((p) => !existsSync(join(cacheDir(), p)));
const why = !existsSync(MODULE)
  ? `no ${MODULE} (./web/build-wasm.sh host)`
  : missingFixture("conformance/tx", "empty-offer.unproven") || (missing.length ? `run ./ci/fetch-artefacts.sh (${missing.join(", ")} not in ${cacheDir()})` : false);

const MIB = 1 << 20;

test("a module without pnpw_tx_scratch_limit refuses a scratch ceiling by name and takes none silently", () => {
  const calls = [];
  const exports = {
    memory: new WebAssembly.Memory({ initial: 1 }),
    pnpw_input_ptr: () => 0,
    pnpw_abi_version: () => 7,
    pnpw_prove_tx: (...a) => (calls.push(["prove", ...a]), -1),
    pnpw_estimate_tx: (...a) => (calls.push(["estimate", ...a]), -1),
    pnpw_tx_error: () => 0,
    pnpw_result_ptr: () => 0,
  };
  const pnp = new Pnp({ exports }, null);
  const tx = new Uint8Array([1, 2, 3]);
  assert.throws(() => pnp.proveTransaction({ tx, scratchLimitBytes: 1 << 20 }), /cannot hold a scratch ceiling/);
  assert.throws(() => pnp.estimateTransaction({ tx, totalBytes: 1 << 28, scratchLimitBytes: 1 }), /cannot hold a scratch ceiling/);
  assert.deepEqual(calls, [], "refused before the module");
  // No scratch ceiling (absent, null or 0) is no refusal: the module has nothing to keep.
  for (const scratchLimitBytes of [undefined, null, 0]) {
    assert.throws(() => pnp.proveTransaction({ tx, scratchLimitBytes }), /failed with -1/);
  }
  assert.throws(() => new Pnp({ exports: { ...exports, pnpw_tx_attach: () => 0 } }, null).attachTxKeys({ scratchLimitBytes: -1 }), RangeError);
});

test("a module that keeps the scratch ceiling is handed the call's, else the attach's, else none, every call", () => {
  const given = [];
  const exports = {
    memory: new WebAssembly.Memory({ initial: 1 }),
    pnpw_input_ptr: () => 0,
    pnpw_abi_version: () => 7,
    pnpw_prove_tx: () => -1,
    pnpw_estimate_tx: () => -1,
    pnpw_tx_error: () => 0,
    pnpw_result_ptr: () => 0,
    pnpw_tx_attach: () => 0,
    pnpw_tx_scratch_limit: (bytes) => (given.push(bytes), 0),
  };
  const pnp = new Pnp({ exports }, null);
  const tx = new Uint8Array([1, 2, 3]);
  const prove = (o = {}) => assert.throws(() => pnp.proveTransaction({ tx, ...o }), /failed with -1/);
  prove();
  prove({ scratchLimitBytes: 5 });
  pnp.attachTxKeys({ scratchLimitBytes: 7 });
  prove();
  prove({ scratchLimitBytes: 0 });
  prove({ scratchLimitBytes: null });
  pnp.attachTxKeys({ scratchLimitBytes: null });
  prove();
  assert.deepEqual(given, [0, 5, 7, 0, 7, 0], "never the previous call's");
  for (const bad of [-1, Number.NaN, Infinity]) {
    assert.throws(() => pnp.proveTransaction({ tx, scratchLimitBytes: bad }), RangeError, String(bad));
  }
});

test("the module's -30 is a PnpScratchLimitError with the module's text, and any other code is a plain error", () => {
  const memory = new WebAssembly.Memory({ initial: 1 });
  new Uint8Array(memory.buffer, 100, 11).set(new TextEncoder().encode("k=13 needs "));
  let code = -30;
  const exports = {
    memory,
    pnpw_input_ptr: () => 0,
    pnpw_abi_version: () => 7,
    pnpw_estimate_tx: () => code,
    pnpw_tx_error: () => 11,
    pnpw_result_ptr: () => 100,
    pnpw_tx_scratch_limit: () => 0,
  };
  const pnp = new Pnp({ exports }, null);
  const tx = new Uint8Array([1, 2, 3]);
  assert.throws(
    () => pnp.estimateTransaction({ tx, totalBytes: 1 << 28, scratchLimitBytes: 1 }),
    (e) => e instanceof PnpScratchLimitError && e.name === "PnpScratchLimitError" && e.code === -30 && e.detail === "k=13 needs " && /failed with -30: k=13 needs /.test(e.message),
  );
  code = -27;
  assert.throws(
    () => pnp.estimateTransaction({ tx, totalBytes: 1 << 28 }),
    (e) => !(e instanceof PnpScratchLimitError) && /failed with -27/.test(e.message),
    "the memory budget's refusal is not the scratch ceiling's",
  );
});

function fixtureServer(dir) {
  const server = createServer((req, res) => {
    const file = join(dir, decodeURIComponent(req.url.replace(/^\/+/, "")));
    if (req.method !== "GET" || !existsSync(file)) {
      res.writeHead(404, { "content-length": 0, connection: "close" });
      res.end();
      return;
    }
    const data = readFileSync(file);
    const m = /^bytes=(\d+)-/.exec(req.headers.range ?? "");
    const from = m ? Number(m[1]) : 0;
    if (m) res.writeHead(206, { "content-range": `bytes ${from}-${data.length - 1}/${data.length}`, "content-length": data.length - from, connection: "close" });
    else res.writeHead(200, { "content-length": data.length, connection: "close" });
    res.end(data.subarray(from));
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ base: `http://127.0.0.1:${server.address().port}`, close: () => server.close() })));
}

test("the scratch ceiling is planned, refused before any proof, held while the proof runs, and carried per call", { skip: why, timeout: 600_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-tx-scratch-limit-"));
  const store = fileStore(dir);
  const server = await fixtureServer(cacheDir());
  try {
    const pnp = await load(new Uint8Array(readFileSync(MODULE)), store, null, { maxPages: 16384 });
    assert.equal(typeof pnp.e.pnpw_tx_scratch_limit, "function", "the product module has the export");
    assert.equal(typeof pnp.e.pnpw_prove_tx_seeded, "undefined", "and is the product module: no seeded entry");
    pnp.setLedgerVersion(8); // the fixture is ledger 8's (testnet-02)
    const blobs = txBlobIds(manifest);
    await pnp.fetchArtefacts({ network: "testnet-02", source: server.base, ids: blobs.ids, paths });
    pnp.attachTxKeys({ keys: blobs.keys, srs: blobs.srs, indexes: blobs.indexes, threads: 1 });
    const tx = new Uint8Array(readFileSync(FIXTURE));

    // No scratch ceiling: the estimate predicts what the slot would hold, and says there is none.
    let found = null;
    for (const mib of [24, 32, 40, 48, 64, 96, 128]) {
      let est;
      try {
        est = pnp.estimateTransaction({ tx, totalBytes: mib * MIB, threads: 1 });
      } catch (e) {
        if (!(e instanceof PnpScratchLimitError) && /failed with -27/.test(String(e.message))) continue; // the memory budget is below the floor
        throw e;
      }
      assert.equal(est.scratchLimitBytes, 0, "no scratch ceiling set");
      if (est.scratchBytes > 0) { found = { mib, need: est.scratchBytes, est }; break; }
    }
    if (!found) {
      console.log("  SKIP: the k=13 scratch stays in the RAM tier at every memory budget that fits");
      return;
    }
    const { mib, need } = found;
    const totalBytes = mib * MIB;
    console.log(`  empty-offer at ${mib} MiB: ${(need / 1024).toFixed(0)} KiB on the scratch slot (concurrency ${found.est.concurrency})`);

    // Below it: refused with the typed error, before any proof, the slot untouched.
    for (const scratchLimitBytes of [1, Math.floor(need / 2), need - 1]) {
      assert.throws(
        () => pnp.estimateTransaction({ tx, totalBytes, threads: 1, scratchLimitBytes }),
        (e) => e instanceof PnpScratchLimitError && e.name === "PnpScratchLimitError" && e.code === -30 && /ceiling/.test(e.detail) && /midnight\/dust\/spend/.test(e.detail) && !/-27/.test(e.message),
        `limit ${scratchLimitBytes}`,
      );
    }
    const events = [];
    assert.throws(
      () => pnp.proveTransaction({ tx, totalBytes, scratchLimitBytes: Math.floor(need / 2), onEvent: (e) => events.push(e) }),
      (e) => e instanceof PnpScratchLimitError && e.code === -30,
    );
    assert.deepEqual(events.filter((e) => e.kind === 9 && e.a > 0), [], "no proof completed");
    assert.equal(store.size(POOL.scratch), 0, "the scratch slot was not written");

    // A scratch ceiling that holds: the estimate carries it, the proof is made, the slot is empty after it.
    const limit = need + 4 * MIB;
    const held = pnp.estimateTransaction({ tx, totalBytes, threads: 1, scratchLimitBytes: limit });
    assert.deepEqual([held.scratchLimitBytes, held.scratchBytes], [limit, need]);
    const proved = pnp.proveTransaction({ tx, totalBytes, scratchLimitBytes: limit });
    assert.ok(proved.len > tx.length && proved.bytes.length === proved.len);
    const stats = pnp.txProofStats();
    assert.ok(stats.some((p) => p.diskWritten > 0), `the proof really used the slot: ${JSON.stringify(stats)}`);
    assert.equal(store.size(POOL.scratch), 0, "the slot is emptied after the proof");

    // Per call, then the attach's default, then none: a call that names none inherits no other call's.
    pnp.attachTxKeys({ keys: blobs.keys, srs: blobs.srs, indexes: blobs.indexes, threads: 1, scratchLimitBytes: Math.floor(need / 2) });
    assert.throws(() => pnp.estimateTransaction({ tx, totalBytes, threads: 1 }), PnpScratchLimitError, "the attach's default applies");
    assert.equal(pnp.estimateTransaction({ tx, totalBytes, threads: 1, scratchLimitBytes: 0 }).scratchLimitBytes, 0, "a call's 0 lifts it");
    assert.equal(pnp.estimateTransaction({ tx, totalBytes, threads: 1, scratchLimitBytes: limit }).scratchLimitBytes, limit, "a call's own wins");
    pnp.attachTxKeys({ keys: blobs.keys, srs: blobs.srs, indexes: blobs.indexes, threads: 1, scratchLimitBytes: null });
    assert.equal(pnp.estimateTransaction({ tx, totalBytes, threads: 1 }).scratchLimitBytes, 0, "none again");
    assert.throws(() => pnp.proveTransaction({ tx, scratchLimitBytes: -1 }), RangeError);

    // The instance is whole after a refusal and after the scratch ceiling: it proves with none.
    const again = pnp.proveTransaction({ tx, totalBytes });
    assert.equal(again.len, proved.len);
    assert.equal(store.size(POOL.scratch), 0);
  } finally {
    server.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
