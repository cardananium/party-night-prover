// Cancel on the browser host (ABI 6): the cell stops a
// proof blocked in another thread at its next checkpoint, `terminate()` stops
// one that has no cell, and in both cases the store — the key index and the
// scratch, on files here as on OPFS handles in a browser — is reopenable and
// the next proof reproduces the golden. Plus the page-side handle
// (`ProverCancel`) on a fake worker, and a signal that is aborted before the
// call refusing before any work without condemning the instance.
//
// The prover runs in a `worker_threads` Worker (this file, role "prover"),
// blocked inside `provePaged` exactly as a browser's dedicated worker is; the
// test is the page. What differs from a browser: Node's file descriptors are
// process-wide, so a terminated worker's fds are not closed by the runtime
// (OPFS sync access handles are); the reopen below opens the files again
// regardless, which is the claim — the bytes on disk are usable.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { load, POOL, pagedMaxPages, cancelCell, cancelImport, ProverCancel, PnpCancelledError } from "../../../packages/core/src/pnp-loader.mjs";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";

const SELF = fileURLToPath(import.meta.url);
const MODULE = process.env.PNP_WASM_MODULE ? new URL(`file://${process.env.PNP_WASM_MODULE}`) : new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url);
const BUDGET = 1048576; // 1 MiB: block 2^12 at k=13, so a checkpoint every 128 KiB of rows
const MAX_PAGES = pagedMaxPages({ budgetBytes: 64 * 1048576 });
const nowMs = () => Number(process.hrtime.bigint() / 1000n) / 1000;

// ---------------------------------------------------------------------------
// The prover, in a worker: write the golden key, install it, prove — and
// report how the proof ended. A `PnpCancelledError` is not structured-
// clonable, so its fields go across as plain data.
// ---------------------------------------------------------------------------
if (!isMainThread && workerData?.role === "prover") {
  const { dir, cell } = workerData;
  const store = fileStore(dir);
  const post = (m) => parentPort.postMessage(m);
  try {
    const pnp = await load(readFileSync(MODULE), store, null, { maxPages: MAX_PAGES, cancel: cell ? new Int32Array(cell) : null });
    pnp.journalAttachMemory();
    const k = pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
    const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: pnp.budgetPlan({ k, budgetBytes: BUDGET }).blockRows });
    const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
    post({ ready: true, abi: pnp.abi, cell: !!pnp.cancel, reopened: key.reopened });
    try {
      const r = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, budgetBytes: BUDGET, seed: 7, mode: "golden" });
      post({ done: true, digest: r.digest, returnedAt: nowMs() });
    } catch (e) {
      post({ done: true, returnedAt: nowMs(), reason: e.reason ?? null, elapsedMs: e.elapsedMs ?? null, condemned: pnp.condemned, error: String(e) });
    }
  } catch (e) {
    post({ done: true, error: String(e?.stack ?? e) });
  } finally {
    store.close();
  }
}

const golden = readFileSync(new URL("../../../rust/crates/test/pnp-conformance/goldens/proofs.txt", import.meta.url), "utf8")
  .split("\n").find((l) => l.startsWith("24 7 ")).trim().split(/\s+/).at(-1);

function prover(dir, cell) {
  const w = new Worker(SELF, { workerData: { role: "prover", dir, cell } });
  const messages = [];
  const waiters = [];
  w.on("message", (m) => { messages.push(m); for (const f of waiters.splice(0)) f(); });
  w.on("error", (e) => { messages.push({ done: true, error: String(e) }); for (const f of waiters.splice(0)) f(); });
  const until = async (pred, ms = 120000) => {
    const t0 = Date.now();
    for (;;) {
      const m = messages.find(pred);
      if (m) return m;
      if (Date.now() - t0 > ms) throw new Error(`no message matched within ${ms} ms: ${JSON.stringify(messages)}`);
      await new Promise((r) => waiters.push(r));
    }
  };
  return { w, until, messages };
}

// The claim both halves end on: a fresh module over the same files reopens
// the index (no install) and proves the golden through the scratch that was
// mid-proof a moment ago.
async function reopensAndProves(dir) {
  const store = fileStore(dir);
  try {
    const pnp = await load(readFileSync(MODULE), store, null, { maxPages: MAX_PAGES });
    pnp.journalAttachMemory();
    // The golden witness lives in the instance that wrote the key; writing
    // the same key again (deterministic bytes) registers it here, and the
    // index — keyed by the file's digest — is REOPENED, not reinstalled.
    pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
    const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex });
    assert.equal(key.reopened, true, "the key index written before the cancel is reopened, not reinstalled");
    const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
    const r = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, budgetBytes: BUDGET, seed: 7, mode: "golden" });
    assert.equal(r.digest, golden, "the reopened store proves the golden");
    assert.equal(r.scratch.bytes, 0, "every scratch column released after the proof");
    pnp.keyRelease(key.handle);
    pnp.srsRelease(srs);
    return r;
  } finally {
    store.close();
  }
}

test("the cell stops a proof blocked in a worker at its next checkpoint; the store reopens and reproduces the golden", { timeout: 300000, skip: !isMainThread }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-cancel-cell-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const cell = cancelCell();
  assert.ok(cell instanceof Int32Array && cell.buffer instanceof SharedArrayBuffer, "Node has shared memory");
  assert.equal(cancelImport(cell)(), 0);
  const p = prover(dir, cell.buffer);
  const ready = await p.until((m) => m.ready);
  assert.equal(ready.abi, 7, "an ABI 7 module (pnpw_cancelled imported)");
  assert.equal(ready.cell, true);
  // The proof is now running (or about to): give it a moment to be inside
  // the body, then store — the page's whole gesture.
  await new Promise((r) => setTimeout(r, 400));
  const storedAt = nowMs();
  Atomics.store(cell, 0, 1);
  const done = await p.until((m) => m.done);
  const latencyMs = done.returnedAt - storedAt;
  console.log(`  cell cancel: reason ${done.reason}, condemned ${done.condemned}, elapsed ${done.elapsedMs} ms in the call, store→return ${latencyMs.toFixed(1)} ms`);
  assert.equal(done.reason, "cancelled", done.error ?? "");
  assert.equal(done.condemned, "cancelled", "the instance is condemned after a cancelled proof");
  assert.equal(done.digest, undefined);
  assert.ok(latencyMs >= 0 && latencyMs < 10000, `store→return ${latencyMs} ms`);
  await p.w.terminate();
  await reopensAndProves(dir);
});

test("terminate() mid-proof (no cell) leaves the store reopenable and the golden reproducible", { timeout: 300000, skip: !isMainThread }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-cancel-term-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const p = prover(dir, null);
  const ready = await p.until((m) => m.ready);
  assert.equal(ready.cell, false, "no cell: the import answers 0 and the proof cannot be stopped from inside");
  await new Promise((r) => setTimeout(r, 400));
  const t0 = nowMs();
  await p.w.terminate();
  console.log(`  terminate(): ${(nowMs() - t0).toFixed(1)} ms; the proof never reported`);
  assert.ok(!p.messages.some((m) => m.done), "a terminated worker reports nothing");
  await reopensAndProves(dir);
});

test("ProverCancel: the cell when the worker announced one, terminate() otherwise, and the rejection names which", { timeout: 20000, skip: !isMainThread }, async () => {
  class FakeWorker {
    constructor() { this.posted = []; this.terminated = false; }
    postMessage(m) { this.posted.push(m); }
    terminate() { this.terminated = true; }
  }
  // No cell: terminate, at once, and the promise rejects "terminated".
  {
    const w = new FakeWorker();
    const h = new ProverCancel(w);
    assert.equal(h.handle({ pnpCancelCell: null }), true);
    assert.equal(h.cell, null);
    const ac = new AbortController();
    const run = h.run({ job: 1 }, { signal: ac.signal });
    assert.deepEqual(w.posted, [{ job: 1 }]);
    ac.abort();
    assert.equal(h.reason, "terminated");
    assert.equal(w.terminated, true);
    await assert.rejects(run, (e) => e instanceof PnpCancelledError && e.reason === "terminated");
  }
  // A cell: Atomics.store, reason "cancelled", and the rejection waits for
  // the worker's report (so the handles are closed and the latency known).
  {
    const w = new FakeWorker();
    const h = new ProverCancel(w, { graceMs: 5000 });
    const cell = cancelCell();
    assert.equal(h.handle({ pnpThreadsReady: true, pnpCancelCell: cell.buffer }), false, "the pool's own message is not consumed");
    assert.ok(h.cell instanceof Int32Array);
    const ac = new AbortController();
    const run = h.run({ job: 2 }, { signal: ac.signal });
    ac.abort();
    assert.equal(h.reason, "cancelled");
    assert.equal(Atomics.load(cell, 0), 1, "the page stored into the cell");
    assert.equal(w.terminated, false, "no terminate while the worker can still report");
    h.handle({ pnpDone: true, ok: false, reason: "cancelled", cancelLatencyMs: 12 });
    await assert.rejects(run, (e) => e instanceof PnpCancelledError && e.reason === "cancelled" && e.latencyMs === 12);
    assert.equal(w.terminated, false);
  }
  // A cell the worker never answers: the grace runs out, terminate, "terminated".
  {
    const w = new FakeWorker();
    const h = new ProverCancel(w, { graceMs: 30 });
    h.handle({ pnpCancelCell: cancelCell().buffer });
    const ac = new AbortController();
    const run = h.run({ job: 3 }, { signal: ac.signal });
    ac.abort();
    await assert.rejects(run, (e) => e instanceof PnpCancelledError && e.reason === "terminated");
    assert.equal(w.terminated, true);
  }
  // A signal aborted BEFORE the call: nothing is posted and
  // nothing is stopped — the rejection says `before` and the handle stays
  // usable for the next job.
  {
    const w = new FakeWorker();
    const h = new ProverCancel(w, { graceMs: 30 });
    h.handle({ pnpCancelCell: cancelCell().buffer });
    const run = h.run({ job: 5 }, { signal: AbortSignal.abort() });
    await assert.rejects(run, (e) => e instanceof PnpCancelledError && e.reason === "cancelled" && e.before === true);
    assert.deepEqual(w.posted, [], "nothing was posted for a request aborted before it");
    assert.equal(w.terminated, false);
    assert.equal(h.reason, null, "the handle is untouched");
    const next = h.run({ job: 6 });
    h.handle({ pnpDone: true, ok: true });
    assert.deepEqual(await next, { pnpDone: true, ok: true });
  }
  // A job that completes resolves with the worker's message.
  {
    const w = new FakeWorker();
    const h = new ProverCancel(w);
    const run = h.run({ job: 4 });
    h.handle({ pnpDone: true, ok: true });
    assert.deepEqual(await run, { pnpDone: true, ok: true });
    assert.equal(h.reason, null);
  }
});

test("a signal aborted before the call, or a cell already set, refuses before any work and leaves the instance usable", { timeout: 300000, skip: !isMainThread }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-cancel-before-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  const pnp = await load(readFileSync(MODULE), store, null, { maxPages: MAX_PAGES });
  assert.equal(pnp.abi, 7);
  pnp.journalAttachMemory();
  const k = pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: pnp.budgetPlan({ k, budgetBytes: BUDGET }).blockRows });
  const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
  const args = { key: key.handle, srs, scratchId: POOL.scratch, budgetBytes: BUDGET, seed: 7, mode: "golden" };
  assert.throws(() => pnp.provePaged({ ...args, signal: AbortSignal.abort() }), (e) => e instanceof PnpCancelledError && e.reason === "cancelled" && e.before === true);
  assert.equal(pnp.condemned, null, "nothing ran, nothing is condemned");
  assert.equal(pnp.requestCancel(), true);
  assert.equal(pnp.cancelRequested(), true);
  assert.throws(() => pnp.provePaged(args), (e) => e instanceof PnpCancelledError && e.before === true);
  pnp.resetCancel();
  assert.equal(pnp.cancelRequested(), false);
  const r = pnp.provePaged(args);
  assert.equal(r.digest, golden, "after the reset the same instance proves the golden");
  // The resident prover reads the same cell.
  assert.throws(() => pnp.prove({ witnessBytes: 24, seed: 7, proverKind: "resident", signal: AbortSignal.abort() }), (e) => e instanceof PnpCancelledError);
  pnp.keyRelease(key.handle);
  pnp.srsRelease(srs);
});
