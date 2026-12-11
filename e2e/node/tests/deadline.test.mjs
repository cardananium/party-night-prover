// Deadline on the browser host: a deadline is a cancel from a clock, and an
// abortable fetch leaves the store consistent.
//
//   1. `provePaged({deadlineMs})` in the worker: the `pnpw_cancelled` import
//      reads this instance's clock, so the proof stops at the first
//      checkpoint past the deadline — `PnpCancelledError` with `reason:
//      "deadline"`, the instance condemned — with or without a cancel cell
//      (no isolation needed: the clock is the import's own), and a deadline
//      the proof beats changes nothing. The wall past the deadline is printed
//      over three fresh instances.
//   2. `ProverCancel.run(request, {deadlineMs})` on a fake worker: the cell
//      gets `2` and the reason is "deadline"; without a cell the worker is
//      terminated and the reason is still "deadline" (`how: "terminated"`);
//      a job that finishes first clears the timer.
//   3. `streamToBlob` / `fetchToBlob` with a `signal`: the source is
//      cancelled, the blob is truncated to exactly the bytes that were
//      flushed, the rejection is an `AbortError` that says how many; a signal
//      aborted beforehand touches nothing.
//   4. The row's shape: a 6 GiB SRS stream (a k=25 header and zero chunks —
//      what a `bls_midnight_2p25` download looks like to the store; 64 MiB of
//      it land) aborted through `openSrsFrom({signal})`: `openSrs` is never
//      started, the store is consistent, and `openSrs` on the partial blob
//      refuses BY NAME — this instance from its own record of the abort, a
//      fresh instance from the module's length check with the blob's size —
//      until the real SRS is streamed into the same blob, after which the
//      golden proves. `installKeyFrom({signal})` likewise never starts the
//      install.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  load, POOL, pagedMaxPages, cancelCell, ProverCancel, PnpCancelledError, streamToBlob, fetchToBlob, PnpStreamAbortedError, deadlineClock, cancelImport,
} from "../../../packages/core/src/pnp-loader.mjs";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";

const MODULE = process.env.PNP_WASM_MODULE ? new URL(`file://${process.env.PNP_WASM_MODULE}`) : new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url);
const bytes = readFileSync(MODULE);
const BUDGET = 1048576; // 1 MiB: block 2^12 at k=13, a checkpoint every block
const MAX_PAGES = pagedMaxPages({ budgetBytes: 64 * 1048576 });
const golden = readFileSync(new URL("../../../rust/crates/test/pnp-conformance/goldens/proofs.txt", import.meta.url), "utf8")
  .split("\n").find((l) => l.startsWith("24 7 ")).trim().split(/\s+/).at(-1);
const load1 = () => { try { return require("node:os").loadavg()[0].toFixed(1); } catch { return "?"; } };
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const dist = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const mean = s.reduce((a, b) => a + b, 0) / s.length;
  const median = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  return `mean ${mean.toFixed(1)} / median ${median.toFixed(1)} / min–max ${s[0].toFixed(1)}–${s.at(-1).toFixed(1)} ms over ${s.length}`;
};

function tempStore(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  return { dir, store };
}

/** A fresh instance with the golden key written and installed and the SRS opened. */
async function prepared(store, opts = {}) {
  const pnp = await load(bytes, store, null, { maxPages: MAX_PAGES, ...opts });
  pnp.journalAttachMemory();
  const k = pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: pnp.budgetPlan({ k, budgetBytes: BUDGET }).blockRows });
  const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
  return { pnp, key, srs, args: { key: key.handle, srs, scratchId: POOL.scratch, budgetBytes: BUDGET, seed: 7, mode: "golden" } };
}

test("the import's clock: a deadline stops the proof at the first checkpoint past it, with and without a cell; a deadline the proof beats changes nothing", { timeout: 300000 }, async (t) => {
  const { store } = tempStore(t, "pnp-deadline-");
  // The clock behind the import, on its own.
  const clock = deadlineClock();
  const cell = cancelCell();
  const imp = cancelImport(cell, clock);
  assert.equal(imp(), 0);
  clock.at = performance.now() - 1;
  assert.equal(imp(), 2, "past the deadline the import answers CANCEL_DEADLINE");
  assert.equal(Atomics.load(cell, 0), 2, "and stores it into the cell for the threads and the page");
  assert.equal(clock.fired, 2);
  const noCell = deadlineClock();
  const imp2 = cancelImport(null, noCell);
  assert.equal(imp2(), 0);
  noCell.at = 0;
  assert.equal(imp2(), 2, "no cell: the clock alone");

  // The uncancelled wall, for scale.
  const full = await prepared(store);
  const t0 = performance.now();
  const r0 = full.pnp.provePaged(full.args);
  const fullMs = performance.now() - t0;
  assert.equal(r0.digest, golden);
  full.pnp.keyRelease(full.key.handle);
  full.pnp.srsRelease(full.srs);

  const DEADLINE = 30;
  const past = [];
  for (const withCell of [true, false, true]) {
    const p = await prepared(store, withCell ? {} : { cancel: null });
    assert.equal(!!p.pnp.cancel, withCell);
    assert.equal(p.pnp.abi, 7);
    const t1 = performance.now();
    assert.throws(() => p.pnp.provePaged({ ...p.args, deadlineMs: DEADLINE }), (e) => {
      assert.ok(e instanceof PnpCancelledError, String(e));
      assert.equal(e.reason, "deadline");
      assert.equal(e.how, "cell");
      assert.equal(e.deadlineMs, DEADLINE);
      assert.ok(e.elapsedMs >= DEADLINE - 1, `ran ${e.elapsedMs} ms`);
      return true;
    });
    const ms = performance.now() - t1;
    past.push(ms - DEADLINE);
    assert.equal(p.pnp.condemned, "deadline", "condemned by the deadline, as by a cancel");
    assert.equal(p.pnp.cancelReason(), "deadline");
    if (withCell) assert.equal(Atomics.load(p.pnp.cancel, 0), 2, "the cell carries the reason");
    assert.throws(() => p.pnp.provePaged(p.args), /condemned by a deadline proof/);
  }
  console.log(`  provePaged({deadlineMs: ${DEADLINE}}) k=13 block 2^12: past the deadline ${dist(past)} (uncancelled wall ${fullMs.toFixed(0)} ms; 1-min load ${load1()})`);
  assert.ok(past.every((x) => x >= -1 && x < fullMs), `every stop lies between the deadline and the full wall: ${past}`);

  // A deadline the proof beats: the golden, the clock reset, nothing fires after.
  const late = await prepared(store);
  const r = late.pnp.provePaged({ ...late.args, deadlineMs: 60000 });
  assert.equal(r.digest, golden);
  assert.equal(late.pnp.deadline.at, Infinity, "the clock is disarmed at the return");
  assert.equal(late.pnp.condemned, null);
  await sleep(50);
  assert.equal(late.pnp.cancelReason(), null, "nothing fires after the call");
  const r2 = late.pnp.provePaged(late.args);
  assert.equal(r2.digest, golden, "the same instance proves again");
  // A deadline that is not a number is refused before any work; 0 fires at
  // the first checkpoint.
  assert.throws(() => late.pnp.provePaged({ ...late.args, deadlineMs: -1 }), RangeError);
  assert.equal(late.pnp.condemned, null);
  assert.throws(() => late.pnp.provePaged({ ...late.args, deadlineMs: 0 }), (e) => e instanceof PnpCancelledError && e.reason === "deadline");
  assert.equal(late.pnp.condemned, "deadline");
});

test("ProverCancel.run({deadlineMs}): the cell gets 2 and the reason is 'deadline'; without a cell the worker is terminated, reason still 'deadline'; a job that finishes first clears the timer", { timeout: 20000 }, async () => {
  class FakeWorker {
    constructor() { this.posted = []; this.terminated = false; }
    postMessage(m) { this.posted.push(m); }
    terminate() { this.terminated = true; }
  }
  // A cell: the timer stores CANCEL_DEADLINE, the worker reports, the
  // rejection is "deadline" with the reported latency.
  {
    const w = new FakeWorker();
    const h = new ProverCancel(w, { graceMs: 5000 });
    const cell = cancelCell();
    h.handle({ pnpCancelCell: cell.buffer });
    const run = h.run({ job: 1 }, { deadlineMs: 20 });
    assert.equal(h.reason, null);
    await sleep(60);
    assert.equal(h.reason, "deadline");
    assert.equal(h.how, "cell");
    assert.equal(Atomics.load(cell, 0), 2, "the page stored CANCEL_DEADLINE");
    assert.equal(w.terminated, false, "the worker can still report");
    h.handle({ pnpDone: true, ok: false, reason: "deadline", cancelLatencyMs: 7 });
    await assert.rejects(run, (e) => e instanceof PnpCancelledError && e.reason === "deadline" && e.how === "cell" && e.latencyMs === 7 && e.deadlineMs === 20);
    assert.equal(w.terminated, false);
  }
  // No cell: terminate at the deadline; the reason names the deadline, `how` the kill.
  {
    const w = new FakeWorker();
    const h = new ProverCancel(w);
    h.handle({ pnpCancelCell: null });
    const run = h.run({ job: 2 }, { deadlineMs: 20 });
    await assert.rejects(run, (e) => e instanceof PnpCancelledError && e.reason === "deadline" && e.how === "terminated");
    assert.equal(w.terminated, true);
    assert.equal(h.reason, "deadline");
  }
  // A cell the worker never answers: the grace runs out, terminate, still "deadline".
  {
    const w = new FakeWorker();
    const h = new ProverCancel(w, { graceMs: 30 });
    h.handle({ pnpCancelCell: cancelCell().buffer });
    const run = h.run({ job: 3 }, { deadlineMs: 10 });
    await assert.rejects(run, (e) => e instanceof PnpCancelledError && e.reason === "deadline" && e.how === "terminated");
    assert.equal(w.terminated, true);
  }
  // The job finishes first: resolved, the timer cleared, nothing later.
  {
    const w = new FakeWorker();
    const h = new ProverCancel(w);
    h.handle({ pnpCancelCell: cancelCell().buffer });
    const run = h.run({ job: 4 }, { deadlineMs: 30 });
    h.handle({ pnpDone: true, ok: true });
    assert.deepEqual(await run, { pnpDone: true, ok: true });
    await sleep(60);
    assert.equal(h.reason, null, "no deadline fired after the job was over");
    assert.equal(Atomics.load(h.cell, 0), 0);
    assert.equal(w.terminated, false);
  }
  // An abort before the deadline is a cancel, not a deadline.
  {
    const w = new FakeWorker();
    const h = new ProverCancel(w, { graceMs: 5000 });
    h.handle({ pnpCancelCell: cancelCell().buffer });
    const ac = new AbortController();
    const run = h.run({ job: 5 }, { signal: ac.signal, deadlineMs: 5000 });
    ac.abort();
    assert.equal(h.reason, "cancelled");
    assert.equal(Atomics.load(h.cell, 0), 1);
    h.handle({ pnpDone: true, ok: false, reason: "cancelled" });
    await assert.rejects(run, (e) => e instanceof PnpCancelledError && e.reason === "cancelled");
  }
  await assert.rejects(new ProverCancel(new FakeWorker()).run({ job: 6 }, { deadlineMs: -5 }), RangeError);
});

test("streamToBlob / fetchToBlob with a signal: the source is cancelled, the blob is truncated to the flushed extent, the rejection says how many bytes", { timeout: 20000 }, async (t) => {
  const { store } = tempStore(t, "pnp-abort-stream-");
  // A stream that hands out 64 KiB chunks every few ms, forever, and
  // notices its own cancellation.
  const slow = (chunkBytes = 65536, everyMs = 2) => {
    const state = { cancelled: null, sent: 0 };
    const stream = new ReadableStream({
      async pull(c) {
        await sleep(everyMs);
        c.enqueue(new Uint8Array(chunkBytes).fill((state.sent++ & 0xff) || 1));
      },
      cancel(reason) { state.cancelled = reason ?? true; },
    });
    return { stream, state };
  };
  // Mid-stream abort.
  {
    const { stream, state } = slow();
    const ac = new AbortController();
    const seen = [];
    const run = streamToBlob(stream, store, POOL.srs, { signal: ac.signal, onProgress: (o) => seen.push(o) });
    await sleep(40);
    ac.abort(new Error("the user left"));
    await assert.rejects(run, (e) => {
      assert.ok(e instanceof PnpStreamAbortedError, String(e));
      assert.equal(e.name, "AbortError");
      assert.equal(e.blobId, POOL.srs);
      assert.ok(e.bytes > 0 && e.bytes % 65536 === 0, `a whole number of chunks: ${e.bytes}`);
      assert.equal(e.bytes, seen.at(-1), "the bytes reported are the last progress");
      assert.equal(e.cause?.message, "the user left");
      return true;
    }).then(() => {
      assert.equal(store.size(POOL.srs), seen.at(-1), "the blob is truncated to exactly the flushed extent");
      assert.ok(state.cancelled, "the source was cancelled");
      const back = new Uint8Array(65536);
      store.readInto(POOL.srs, seen.at(-1) - 65536, back);
      assert.equal(back[0], ((seen.length - 1) & 0xff) || 1, "the last chunk kept is the last one written");
    });
  }
  // Aborted beforehand: nothing is touched.
  {
    const before = store.size(POOL.srs);
    const { stream, state } = slow();
    await assert.rejects(streamToBlob(stream, store, POOL.srs, { signal: AbortSignal.abort() }), (e) => e.name === "AbortError" && e.bytes === 0);
    assert.equal(store.size(POOL.srs), before, "an already-aborted signal leaves the blob as it was (no truncation)");
    assert.equal(state.cancelled, null, "and never touched the source");
  }
  // fetchToBlob: the signal reaches the fetch and the stream; a fetch that
  // honours it rejects the pending read, and the blob is truncated anyway.
  {
    const seenInit = [];
    const fetchImpl = async (url, init) => {
      seenInit.push(init);
      const { stream } = slow();
      // What a real fetch does: the body's reads reject once the signal aborts.
      const body = new ReadableStream({
        async start(c) {
          const reader = stream.getReader();
          init.signal.addEventListener("abort", () => { c.error(Object.assign(new Error("aborted"), { name: "AbortError" })); reader.cancel(); }, { once: true });
          for (;;) {
            const { value, done } = await reader.read().catch(() => ({ done: true }));
            if (done) return;
            try { c.enqueue(value); } catch { return; }
          }
        },
      });
      return new Response(body, { status: 200 });
    };
    const ac = new AbortController();
    const run = fetchToBlob("http://example.invalid/bls_midnight_2p25", store, 9, { fetchImpl, signal: ac.signal });
    await sleep(40);
    ac.abort();
    await assert.rejects(run, (e) => e.name === "AbortError" && e.blobId === 9 && e.bytes >= 0);
    assert.ok(seenInit[0]?.signal === ac.signal, "the fetch got the signal");
    const err = await run.catch((e) => e);
    assert.equal(store.size(9), err.bytes, "truncated to the flushed extent");
    // Aborted before the fetch: the fetch is never made.
    seenInit.length = 0;
    await assert.rejects(fetchToBlob("http://example.invalid/x", store, 9, { fetchImpl, signal: AbortSignal.abort() }), (e) => e.name === "AbortError" && e.bytes === 0);
    assert.equal(seenInit.length, 0);
  }
});

test("an aborted 6 GiB SRS stream leaves the store consistent, openSrs is not started, and openSrs on the partial blob refuses by name until the real SRS is streamed", { timeout: 300000 }, async (t) => {
  const { store } = tempStore(t, "pnp-abort-srs-");
  const p = await prepared(store);
  // The 6 GiB download as the store sees it: a k=25 header, then 1 MiB zero
  // chunks — 4 + 192·2^25 + 384 = 6 442 451 332 bytes if it ran to the end.
  const K = 25;
  const TOTAL = 4 + 192 * 2 ** K + 384;
  const CHUNK = 1048576;
  const KEEP = 64 * CHUNK;
  const ac = new AbortController();
  let sent = 0;
  const source = {
    async *[Symbol.asyncIterator]() {
      const header = new Uint8Array(CHUNK);
      new DataView(header.buffer).setUint32(0, K, true);
      yield header;
      sent += CHUNK;
      while (sent < TOTAL) {
        yield new Uint8Array(CHUNK);
        sent += CHUNK;
        if (sent >= KEEP) ac.abort();
      }
    },
  };
  const progress = [];
  const t0 = performance.now();
  await assert.rejects(p.pnp.openSrsFrom({ blob: source, id: POOL.srs, signal: ac.signal, onProgress: (o) => progress.push(o) }), (e) => {
    assert.equal(e.name, "AbortError");
    assert.equal(e.blobId, POOL.srs);
    assert.equal(e.bytes, KEEP, `truncated to the flushed extent (${KEEP} bytes = the chunk the abort arrived in)`);
    return true;
  });
  const ms = performance.now() - t0;
  assert.equal(store.size(POOL.srs), KEEP, "the blob holds exactly the flushed bytes");
  assert.ok(sent < TOTAL, "the stream was stopped, not drained");
  assert.equal(progress.at(-1), KEEP);
  console.log(`  6 GiB SRS stream aborted after ${KEEP >> 20} MiB in ${ms.toFixed(0)} ms (${sent >> 20} MiB drawn from the source, ${TOTAL} bytes it would have been)`);
  // Not started: no SRS handle was made, and this instance refuses the blob
  // by name — before the module sees it.
  assert.throws(() => p.pnp.openSrs({ id: POOL.srs }), /openSrs\(4@0\): blob 4 holds a partial SRS — the stream into it was aborted after 67108864 bytes/);
  // A fresh instance over the same store has no record of the abort: the
  // module's length check refuses it, and the message names the blob and
  // its size.
  const fresh = await load(bytes, store, null, { maxPages: MAX_PAGES });
  fresh.journalAttachMemory();
  assert.throws(() => fresh.openSrs({ id: POOL.srs }), (e) => {
    assert.match(e.message, /openSrs\(4@0\) failed with/);
    assert.match(e.message, /paged SRS: blob shorter/);
    assert.match(e.message, /blob 4 is 67108864 bytes/);
    return true;
  });
  // The store is consistent: the key index and the scratch are what they
  // were, and the real SRS streamed into the same blob opens and proves.
  const file = readFileSync(store.path(POOL.key));
  const srsBytes = file.subarray(12, 12 + 192 * 8192 + 388);
  const srs2 = await p.pnp.openSrsFrom({ blob: new Blob([srsBytes]), id: POOL.srs });
  assert.deepEqual(p.pnp.srsInfo(srs2), { k: 13, paged: true, bytesRead: 0 });
  assert.equal(store.size(POOL.srs), srsBytes.length, "the partial bytes are gone: the blob is the SRS");
  const r = p.pnp.provePaged({ ...p.args, srs: srs2 });
  assert.equal(r.digest, golden, "the golden through the re-streamed SRS");
  assert.equal(p.pnp.partialBlobs.size, 0, "the completed stream cleared the mark");
  p.pnp.srsRelease(srs2);
  // installKeyFrom with an aborted signal never starts the install, and
  // installKey on the partial key blob refuses by name.
  const ac2 = new AbortController();
  const keySource = {
    async *[Symbol.asyncIterator]() {
      yield file.subarray(0, 65536);
      ac2.abort();
      yield file.subarray(65536, 131072);
    },
  };
  await assert.rejects(p.pnp.installKeyFrom({ blob: keySource, keyId: 7, indexId: 8, signal: ac2.signal }), (e) => e.name === "AbortError" && e.blobId === 7 && e.bytes === 65536);
  assert.equal(store.size(7), 65536);
  assert.throws(() => p.pnp.installKey({ keyId: 7, indexId: 8 }), /installKey\(7 -> 8\): blob 7 holds a partial key — the stream into it was aborted after 65536 bytes/);
  // Streamed whole, the same blob installs.
  const key2 = await p.pnp.installKeyFrom({ blob: new Blob([file]), keyId: 7, indexId: 8, block: 2048 });
  assert.equal(key2.digest, p.key.digest);
  p.pnp.keyRelease(key2.handle);
  p.pnp.keyRelease(p.key.handle);
  p.pnp.srsRelease(p.srs);
});
