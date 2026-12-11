// Resume in the browser host: a paged proof of the k=13 golden runs in a worker under a
// resumable session — the scratch sealed under a 32-byte session key the
// page keeps, a checkpoint record in a second blob at every phase boundary
// and sub-step — and the worker is `terminate()`d mid-proof, which is what
// a closed tab, a crashed renderer or a jetsam does to a dedicated worker:
// no unwinding, no flush, no unlink. A fresh module over the same files and
// the same key finds the record, resumes from its phase and reproduces
// `proofs.txt`; the run after that starts from the start (the set was
// cleared); another key reads no record and proves the golden fresh.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { load, POOL, pagedMaxPages, PHASE_NAMES } from "../../../packages/core/src/pnp-loader.mjs";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";

const SELF = fileURLToPath(import.meta.url);
const MODULE = process.env.PNP_WASM_MODULE ? new URL(`file://${process.env.PNP_WASM_MODULE}`) : new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url);
const BUDGET = 1048576; // 1 MiB: block 2^12 at k=13, sub-chunk writes on the sealed scratch
const RAM_TIER = 4 * 1048576; // part of the scratch in the tier, part on the blob — both must survive the kill
const MAX_PAGES = pagedMaxPages({ budgetBytes: 64 * 1048576 });
const SESSION_KEY = Uint8Array.from({ length: 32 }, (_, i) => (i * 37 + 11) & 0xff);
const OTHER_KEY = Uint8Array.from({ length: 32 }, (_, i) => (i * 59 + 3) & 0xff);

// ---------------------------------------------------------------------------
// The prover, in a worker: write the golden key, install (or reopen) it,
// prove under the session, post every progress message and how it ended.
// ---------------------------------------------------------------------------
if (!isMainThread && workerData?.role === "prover") {
  const { dir, key: keyBytes } = workerData;
  const store = fileStore(dir);
  const post = (m) => parentPort.postMessage(m);
  try {
    const pnp = await load(readFileSync(MODULE), store, null, { maxPages: MAX_PAGES });
    pnp.journalAttachMemory();
    const k = pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
    const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: pnp.budgetPlan({ k, budgetBytes: BUDGET }).blockRows });
    const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
    post({ ready: true, reopened: key.reopened });
    try {
      const r = pnp.provePaged({
        key: key.handle, srs, scratchId: POOL.scratch, budgetBytes: BUDGET, seed: 7, mode: "golden",
        resumable: { key: new Uint8Array(keyBytes), checkpointId: POOL.checkpoint, ramTier: RAM_TIER },
        onProgress: (p) => post({ progress: true, phase: p.phase, phaseName: p.phaseName }),
      });
      post({ done: true, digest: r.digest, resume: r.resume, route: r.route });
    } catch (e) {
      post({ done: true, error: String(e?.stack ?? e) });
    }
    pnp.keyRelease(key.handle);
    pnp.srsRelease(srs);
  } catch (e) {
    post({ done: true, error: String(e?.stack ?? e) });
  } finally {
    store.close();
  }
}

const golden = readFileSync(new URL("../../../rust/crates/test/pnp-conformance/goldens/proofs.txt", import.meta.url), "utf8")
  .split("\n").find((l) => l.startsWith("24 7 ")).trim().split(/\s+/).at(-1);

function prover(dir, key) {
  const w = new Worker(SELF, { workerData: { role: "prover", dir, key: Array.from(key) } });
  const messages = [];
  const waiters = [];
  w.on("message", (m) => { messages.push(m); for (const f of waiters.splice(0)) f(); });
  w.on("error", (e) => { messages.push({ done: true, error: String(e) }); for (const f of waiters.splice(0)) f(); });
  const until = async (pred, ms = 180000) => {
    const t0 = Date.now();
    for (;;) {
      const m = messages.find(pred);
      if (m) return m;
      if (Date.now() - t0 > ms) throw new Error(`no message matched within ${ms} ms: ${JSON.stringify(messages.slice(-5))}`);
      await new Promise((r) => waiters.push(r));
    }
  };
  return { w, until, messages };
}

async function proveToEnd(dir, key) {
  const p = prover(dir, key);
  const done = await p.until((m) => m.done);
  await p.w.terminate();
  assert.equal(done.error, undefined, done.error);
  return done;
}

test("terminate() at a phase, then provePaged again over the same files and key, resumes and reproduces proofs.txt", { timeout: 600000, skip: !isMainThread }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-resume-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const killAt = PHASE_NAMES.indexOf("cosets.done");
  assert.ok(killAt > 0, `a phase mark to kill at: ${PHASE_NAMES}`);

  // 1. The proof runs; at the cosets mark (the numerator is next, the
  //    longest phase) the worker is terminated: no flush, no unwind.
  const first = prover(dir, SESSION_KEY);
  await first.until((m) => m.ready);
  const reached = await first.until((m) => m.progress && m.phase >= killAt);
  const t0 = Date.now();
  await first.w.terminate();
  console.log(`  terminated ${Date.now() - t0} ms after ${reached.phaseName} (phase ${reached.phase}); ${first.messages.filter((m) => m.progress).length} progress messages before`);
  assert.ok(!first.messages.some((m) => m.done), "a terminated worker reports nothing");

  // 2. A fresh module over the same files with the same key: the index is
  //    reopened, the record is found, the proof resumes and is the golden.
  const second = await proveToEnd(dir, SESSION_KEY);
  console.log(`  resumed from ${second.resume.resumedFromPhase}:${second.resume.resumedFromStep} (phase id ${second.resume.resumedFromPhaseId}); ${second.resume.checkpoints} records written by the resumed run; tier flushed ${second.resume.tierFlushed} B; route ${second.route}; disk read ${second.resume.scratch.diskRead} B`);
  assert.equal(second.digest, golden, "the resumed proof is the golden");
  assert.notEqual(second.resume.resumedFromPhase, null, "the second run resumed a record");
  assert.ok(second.resume.resumedFromPhaseId >= 5, `resumed from vanishing or later: ${second.resume.resumedFromPhase}`);
  assert.ok(second.resume.checkpoints < 31, `fewer records than a whole run: ${second.resume.checkpoints}`);

  // 3. The set was cleared with the proof: the next run starts from the start.
  const third = await proveToEnd(dir, SESSION_KEY);
  assert.equal(third.digest, golden);
  assert.equal(third.resume.resumedFromPhase, null, "nothing to resume after a completed proof");
  assert.equal(third.resume.checkpoints, 31, "a whole run at this shape: 11 boundaries + 20 sub-steps");

  // 4. Killed again, then another key: the record does not open under it,
  //    the proof runs fresh, and is still the golden.
  const fourth = prover(dir, SESSION_KEY);
  await fourth.until((m) => m.progress && m.phase >= killAt);
  await fourth.w.terminate();
  const other = await proveToEnd(dir, OTHER_KEY);
  assert.equal(other.digest, golden);
  assert.equal(other.resume.resumedFromPhase, null, "another key reads no record");
  // 5. And the original key, after that: the other key's proof cleared the
  //    set, so nothing remains to resume.
  const fifth = await proveToEnd(dir, SESSION_KEY);
  assert.equal(fifth.resume.resumedFromPhase, null);
  assert.equal(fifth.digest, golden);
});
