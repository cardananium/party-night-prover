// The loader's transaction surface (over `pnp_tx::Prover` on the module's
// OpfsHost, in the host module `web/out/pnp_wasm_stand.wasm` —
// `pnp_wasm_tx.wasm` is gone): the keys
// blob framing pins `pnp.h`'s bytes; `txBlobIds` names one blob per
// deployed artefact from `TX_POOL_BASE`; the cold start — the deployed set
// fetched from a local fixture server (no network) into an empty store
// with `fetchArtefacts`, attached with `attachTxKeys` — then
// `checkTransaction` lists the walk the fixture's `.walk` pins,
// `estimateTransaction` prices it with the band, `proveTransaction` at the
// goldens' seed proves the one-proof fixture (`empty-offer`: dust/spend,
// k=13) with the channel watched (`(0, total)` then each proof), and its
// structure is what the golden line counts. The byte golden is compared
// and is the golden's, as `gate.mjs --tx` holds it. The ABI is 7.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";
import { fixtureDir, missingFixture } from "../../../packages/core/test/support/fixtures.mjs";
import { EVENT_KINDS, TX_POOL_BASE, deployedSet, frameTxInput, frameTxKeys, load, manifestFor, txBlobIds } from "../../../packages/core/src/pnp-loader.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");
const MODULE = join(ROOT, "web", "out", "pnp_wasm_stand.wasm");
// The ledger 8 transactions are Midnight-derived: the fixture cache's
// (ci/fetch-fixtures.sh). Their walks (`*.walk`) are pins and stay in the tree.
const FIXTURES = fixtureDir("conformance/tx");
const WALKS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "fixtures", "tx");
const NAMES = ["shielded-transfer", "fallible-transfer", "contract-call", "claim-rewards", "empty-offer", "guaranteed-only"];
const GOLDENS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "goldens", "tx.txt");
const cacheDir = () =>
  process.env.MIDNIGHT_PP ??
  (process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "midnight", "zk-params") : join(homedir(), ".cache", "midnight", "zk-params"));

const manifest = manifestFor("testnet-02");
const paths = deployedSet(manifest);
const missing = paths.filter((p) => !existsSync(join(cacheDir(), p)));
const why = !existsSync(MODULE)
  ? `no ${MODULE} (./scripts/build-wasm.sh stand)`
  : missing.length ? `run ./ci/fetch-artefacts.sh (${missing.join(", ")} not in ${cacheDir()})`
  : missingFixture("conformance/tx", ...NAMES.map((n) => `${n}.unproven`)) || false;

test("frameTxKeys / frameTxInput are pnp.h's keys blob and the module's input, byte for byte", () => {
  assert.deepEqual([...frameTxKeys()], [0, 0, 0, 0]);
  const m = { proverKey: new Uint8Array([1, 2, 3]), verifierKey: new Uint8Array([4]), irSource: new Uint8Array([5, 6]) };
  const blob = frameTxKeys({ count: m });
  // u32 1; u32 5 "count"; u32 2 [5,6]; u32 3 [1,2,3]; u32 1 [4]
  assert.deepEqual([...blob], [1, 0, 0, 0, 5, 0, 0, 0, 99, 111, 117, 110, 116, 2, 0, 0, 0, 5, 6, 3, 0, 0, 0, 1, 2, 3, 1, 0, 0, 0, 4]);
  const input = frameTxInput(new Uint8Array([9, 9]), { count: m });
  assert.deepEqual([...input.subarray(0, 6)], [2, 0, 0, 0, 9, 9]);
  assert.deepEqual([...input.subarray(6)], [...blob]);
  assert.throws(() => frameTxKeys({ x: { ...m, irSource: new Uint8Array() } }), TypeError);
});

test("txBlobIds names one blob per deployed artefact from TX_POOL_BASE, keys and SRS by location and k", () => {
  const b = txBlobIds(manifest);
  assert.equal(TX_POOL_BASE, 16);
  const ids = Object.values(b.ids);
  assert.equal(ids.length, paths.length);
  assert.equal(Math.min(...ids), 16);
  assert.equal(new Set(ids).size, ids.length, "distinct");
  // One index slot per proving location after the artefacts, then `next`.
  const locs = ["midnight/zswap/spend", "midnight/zswap/output", "midnight/dust/spend"];
  assert.deepEqual(Object.keys(b.indexes).sort(), [...locs].sort());
  assert.deepEqual(Object.values(b.indexes).sort((a, c) => a - c), [16 + ids.length, 17 + ids.length, 18 + ids.length]);
  assert.equal(b.next, 16 + ids.length + locs.length);
  for (const loc of locs) {
    assert.ok(b.keys[loc], loc);
    assert.ok([b.keys[loc].prover, b.keys[loc].verifier, b.keys[loc].ir].every(Number.isInteger));
  }
  assert.deepEqual(Object.keys(b.srs).map(Number).sort((a, c) => a - c), [13, 14, 15]);
  assert.equal(EVENT_KINDS[9], "tx_proof");
});

function fixtureServer(dir) {
  const server = createServer((req, res) => {
    const path = decodeURIComponent(req.url.replace(/^\/+/, ""));
    const file = join(dir, path);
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

test("cold start: the deployed set from a local server into an empty store, attached, then check / estimate / prove of the one-proof fixture", { skip: why, timeout: 600_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-tx-loader-"));
  const store = fileStore(dir);
  const server = await fixtureServer(cacheDir());
  try {
    const pnp = await load(new Uint8Array(readFileSync(MODULE)), store, null, { maxPages: 16384 });
    assert.equal(pnp.abi, 7, "the transaction module is ABI 7: the ledger epoch is the entry points' first argument");
    assert.equal(typeof pnp.e.pnpw_prove_tx, "function");
    assert.equal(pnp.txLedgerVersion, 9, "an instance starts on ledger 9");
    // The fixtures and goldens are ledger 8's: the epoch is named, as the network is.
    pnp.setLedgerVersion(8);
    const blobs = txBlobIds(manifest);
    const t0 = Date.now();
    const records = await pnp.fetchArtefacts({ network: "testnet-02", source: server.base, ids: blobs.ids, paths });
    const fetchMs = Date.now() - t0;
    assert.equal(records.length, paths.length);
    assert.ok(records.every((r) => r.state === "fetched"), "an empty store fetches everything");
    const attached = pnp.attachTxKeys({ keys: blobs.keys, srs: blobs.srs, indexes: blobs.indexes, threads: 1 });
    assert.deepEqual([attached.locations, attached.srs, attached.indexes], [3, 3, 3]);
    assert.ok(attached.totalBytes > 0);
    // A second fetch finds everything present: nothing fetched twice.
    const again = await pnp.fetchArtefacts({ network: "testnet-02", source: server.base, ids: blobs.ids, paths });
    assert.ok(again.every((r) => r.state === "present"));

    const name = "empty-offer";
    const unproven = new Uint8Array(readFileSync(join(FIXTURES, `${name}.unproven`)));
    const pinned = readFileSync(join(WALKS, `${name}.walk`), "utf8").split("\n").filter((l) => l.startsWith("prove ")).map((l) => l.split(/\s+/)[2]);
    const check = pnp.checkTransaction({ tx: unproven });
    assert.deepEqual(check.walk.map((w) => w.location), pinned, "the walk is the fixture's");
    assert.equal(check.proofs, 1);
    assert.deepEqual([check.kMin, check.kMax, check.external, check.bytesIn], [13, 13, 0, unproven.length]);
    const est = pnp.estimateTransaction({ tx: unproven, maxPages: 16384, threads: 1 });
    assert.equal(est.proofs, 1);
    assert.ok(est.wallMsLo <= est.wallMs && est.wallMs <= est.wallMsHi && est.wallMs > 0, JSON.stringify(est));
    assert.equal(est.concurrency, 1);
    assert.ok(est.fits);

    const golden = readFileSync(GOLDENS, "utf8").split("\n").map((l) => l.trim().split(/\s+/)).find((f) => f[0] === name);
    const seed = golden ? Number(golden[1]) : 42;
    const events = [];
    const progress = [];
    const before = pnp.memMiB();
    const r = pnp.proveTransaction({ tx: unproven, seed, onEvent: (e) => events.push(e), onProgress: (p) => progress.push(p.proofs) });
    assert.ok(r.bytes instanceof Uint8Array && r.len === r.bytes.length && r.len > unproven.length);
    assert.deepEqual(r.proofs, { done: 1, total: 1 });
    assert.deepEqual(events.filter((e) => e.kind === 9).map((e) => [e.a, e.b, e.name]), [[0, 1, "tx_proof"], [1, 1, "tx_proof"]], "the plan, then the proof");
    // Every tick after the plan carries the count, monotone, 0 first and the total last.
    const done = progress.map((p) => p.done);
    assert.ok(done.length >= 2 && done[0] === 0 && done.at(-1) === 1 && done.every((d, i) => i === 0 || d >= done[i - 1]), JSON.stringify(done));
    assert.ok(pnp.memPages() <= 16384, `under the ceiling: ${pnp.memPages()} pages`);
    const snap = pnp.progress();
    assert.deepEqual([snap.proofsDone, snap.proofsTotal], [1, 1]);
    console.log(`  ${name}: fetch ${fetchMs} ms (${records.length} files), prove ${r.len} bytes in ${r.ms} ms, mem ${before.toFixed(1)} -> ${pnp.memMiB().toFixed(1)} MiB; digest ${r.digest}${golden ? ` golden ${golden[3]} ${r.digest === golden[3] ? "IDENTICAL" : "DIFFERENT"}` : ""}`);
    if (golden) assert.equal(r.digest, golden[3], "browser bytes == golden bytes");
    // The second call on the same bytes with fresh entropy: different bytes, same length.
    const fresh = pnp.proveTransaction({ tx: unproven });
    assert.equal(fresh.len, r.len);
    assert.notEqual(fresh.digest, r.digest, "fresh entropy at the root of the walk");
    // Bytes that are not a transaction are refused by name.
    assert.throws(() => pnp.checkTransaction({ tx: new Uint8Array([1, 2, 3]) }), /transaction bytes/);
    pnp.detachTxKeys();
    assert.throws(() => pnp.checkTransaction({ tx: unproven }), /no key material/);
  } finally {
    server.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("every fixture's walk in the tree is what checkTransaction lists (the contract fixture's dApp key aside)", { skip: why, timeout: 120_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-tx-walks-"));
  const store = fileStore(dir, { paths: Object.fromEntries(Object.entries(txBlobIds(manifest).ids).map(([p, id]) => [id, join(cacheDir(), p)])) });
  try {
    const pnp = await load(new Uint8Array(readFileSync(MODULE)), store, null, { maxPages: 8192 });
    pnp.setLedgerVersion(8);
    const blobs = txBlobIds(manifest);
    pnp.attachTxKeys({ keys: blobs.keys, srs: blobs.srs });
    let checked = 0;
    for (const name of NAMES) {
      const unproven = new Uint8Array(readFileSync(join(FIXTURES, `${name}.unproven`)));
      const pinned = readFileSync(join(WALKS, `${name}.walk`), "utf8").split("\n").filter((l) => l.startsWith("prove ")).map((l) => l.split(/\s+/)[2]);
      if (pinned.includes("count")) {
        assert.throws(() => pnp.checkTransaction({ tx: unproven }), /count: no key material/, `${name}: the dApp's key is named`);
        continue;
      }
      const check = pnp.checkTransaction({ tx: unproven });
      assert.deepEqual(check.walk.map((w) => w.location), pinned, name);
      checked++;
    }
    assert.ok(checked >= 4, `${checked} fixtures walked`);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
