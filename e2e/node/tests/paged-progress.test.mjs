// The progress channel on the real module (ABI 6): a paged proof of the k=13
// golden reports ≥ 12 progress messages with monotone `bytesDone` ending near
// `bytesPlanned`, every one of the 14 phase marks as an event, the route, and
// the same messages through every delivery — the per-proof callbacks, the
// instance's subscriptions and the worker's `postMessage` (faked here: Node's
// main thread has no `self`). The proof's bytes are still the golden's: the
// channel is additive.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { load, POOL, PHASE_NAMES, EVENT_KINDS, pagedMaxPages } from "../../../packages/core/src/pnp-loader.mjs";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";

const bytes = readFileSync(process.env.PNP_WASM_MODULE ? new URL(`file://${process.env.PNP_WASM_MODULE}`) : new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url));
const goldens = readFileSync(new URL("../../../rust/crates/test/pnp-conformance/goldens/proofs.txt", import.meta.url), "utf8");
const golden = goldens.split("\n").find((l) => l.startsWith("24 7 ")).trim().split(/\s+/).at(-1);

// The model's slack: `bytesPlanned` is pnp-admit's `io_bytes` at the
// body's blocks less the SRS bases (three volumes per commitment, read from
// the published file, not a store), against `bytesDone` = the scratch's
// reads + writes and the key index's reads. What this test prints
// (k=13 on the class index, the default at k ≤ 15, with the multi-open's
// model): block = n ends at
// 1.014 of the plan (200116320 / 197394432), a 1 MiB budget at 0.802
// (324407680 / 404488192), 0.086 and 0.052 inside the bands. On the
// `Both` index: block = n at 0.99 (k=13) and 0.92 (k=15), a
// 1 MiB budget at 0.77 (k=13) and 1.05 (k=15). The band held here is
// ±25 % everywhere and ±10 % on the block = n path every host takes at
// these k: wide enough for the model, narrow enough that a plan of the
// wrong shape (a missing pass, a doubled one) fails.
const SLACK = 0.25;
const SLACK_BLOCK_N = 0.10;

function checkChannel(progress, events, r, label, slack = SLACK) {
  assert.ok(progress.length >= 12, `${label}: ${progress.length} progress messages, want ≥ 12`);
  for (let i = 1; i < progress.length; i++) {
    assert.ok(progress[i].bytesDone >= progress[i - 1].bytesDone, `${label}: bytesDone fell at message ${i}: ${progress[i - 1].bytesDone} -> ${progress[i].bytesDone}`);
    assert.ok(progress[i].blocksDone >= progress[i - 1].blocksDone, `${label}: blocksDone fell at ${i}`);
    assert.ok(progress[i].phase >= progress[i - 1].phase, `${label}: phase fell at ${i}`);
    assert.ok(progress[i].ms >= progress[i - 1].ms, `${label}: ms fell at ${i}`);
  }
  const last = progress.at(-1);
  assert.equal(last.phases, PHASE_NAMES.length);
  assert.equal(last.phase, PHASE_NAMES.length - 1, `${label}: the last message is proof.done's: ${JSON.stringify(last)}`);
  assert.equal(last.phaseName, "proof.done");
  assert.ok(last.bytesPlanned > 0, `${label}: a plan was set`);
  const ratio = last.bytesDone / last.bytesPlanned;
  assert.ok(Math.abs(ratio - 1) <= slack, `${label}: bytesDone ${last.bytesDone} vs planned ${last.bytesPlanned}: ${ratio.toFixed(3)}, outside ±${slack}`);
  // What the stores counted is what the channel reported: the scratch's
  // reads + writes and the index's reads (`indexRead`, the caller's delta).
  assert.equal(last.bytesDone, r.scratch.ioRead + r.scratch.ioWritten + r.indexRead, `${label}: bytesDone is the scratch's io_read + io_written plus the index's reads`);
  assert.ok(last.blocksDone > 0);
  // Every phase mark, as an event, in order; the route first.
  const phases = events.filter((e) => e.kind === 5);
  const seen = new Set(phases.map((e) => e.a));
  for (let i = 0; i < PHASE_NAMES.length; i++) assert.ok(seen.has(i), `${label}: phase ${i} (${PHASE_NAMES[i]}) never emitted`);
  assert.deepEqual(phases.map((e) => e.phaseName).filter((n, i, a) => a.indexOf(n) === i), [...PHASE_NAMES], `${label}: the marks in order`);
  assert.equal(phases[0].b, 1, "the first mark is the first");
  assert.equal(phases.at(-1).a, PHASE_NAMES.length - 1);
  const route = events.find((e) => e.kind === 1);
  assert.ok(route, `${label}: a route event`);
  assert.equal(route.name, "route");
  assert.ok(route.route === "in-core (tiered)" || route.route === "paged", route.route);
  assert.equal(events.findIndex((e) => e.kind === 1) < events.findIndex((e) => e.kind === 5), true, "the route comes before the first mark");
  for (const e of events) assert.equal(e.name, EVENT_KINDS[e.kind] ?? String(e.kind));
  return { ratio, route: route.route };
}

test("provePaged reports ≥ 12 progress messages, monotone bytesDone ending at the plan, every phase mark, on every delivery", { timeout: 600000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-progress-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  // The worker's `postMessage`, faked: what a page would receive.
  const posted = [];
  const pnp = await load(bytes, store, null, { maxPages: pagedMaxPages({ budgetBytes: 256 * 1048576 }), postProgress: (m) => posted.push(m) });
  assert.ok(pnp.abi >= 6, `ABI ${pnp.abi}`);
  pnp.journalAttachMemory();
  const k = pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
  assert.equal(k, 13);
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: 8192 });
  const srs = pnp.openSrs({ id: POOL.key, offset: 12 });

  // Before any proof: the snapshot is idle.
  const idle = pnp.progress();
  assert.ok(idle, "the module has pnpw_progress_snapshot");
  assert.equal(idle.running, false);

  // The instance's subscriptions, beside the per-proof callbacks.
  const subscribed = { progress: [], events: [] };
  const offP = pnp.onProgress((p) => subscribed.progress.push(p));
  const offE = pnp.onEvent((e) => subscribed.events.push(e));

  // 1. The auto path (tiered scratch, block = n): the fewest blocks a
  //    proof at k=13 makes, and still ≥ 12 messages — every phase
  //    boundary is one.
  const progress = [];
  const events = [];
  // The index's reads are part of `bytesDone`; the auto path would copy
  // the index into memory (a fresh store) inside `provePaged`, so the copy
  // is made here and the baseline taken after it.
  pnp.keyToRam(key.handle);
  // The worker's post was attached at load, so it heard the install: its
  // transforms' passes as mark events, and no progress message, which
  // belongs to a proof. The deliveries are compared from the proof on.
  const outsideAProof = (label) => {
    assert.equal(posted.filter((m) => m.pnpProgress).length, 0, `${label}: progress outside a proof: ${JSON.stringify(posted.find((m) => m.pnpProgress))}`);
    assert.ok(posted.length > 0 && posted.every((m) => m.pnpEvent?.name === "mark"), `${label}: ${JSON.stringify(posted.find((m) => m.pnpEvent?.name !== "mark"))}`);
    posted.length = 0;
  };
  outsideAProof("the install");
  const indexRead = () => pnp.storeStats(pnp.keyInfo(key.handle).store).ioRead;
  let idx0 = indexRead();
  const r = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, seed: 7, mode: "golden", onProgress: (p) => progress.push(p), onEvent: (e) => events.push(e) });
  r.indexRead = indexRead() - idx0;
  assert.equal(r.digest, golden, "the channel changed no byte");
  const auto = checkChannel(progress, events, r, "auto", SLACK_BLOCK_N);
  assert.equal(auto.route, r.route, "the route event says what the counters said");
  // The three deliveries carry the same messages.
  assert.deepEqual(subscribed.progress, progress);
  assert.deepEqual(subscribed.events, events);
  assert.deepEqual(posted.filter((m) => m.pnpProgress).map((m) => m.pnpProgress), progress);
  assert.deepEqual(posted.filter((m) => m.pnpEvent).map((m) => m.pnpEvent), events);
  assert.equal(pnp.progressChannel.error, null);
  // Polled after the proof: the module's own snapshot agrees with the last message.
  const after = pnp.progress();
  assert.equal(after.running, false);
  assert.equal(after.phase, PHASE_NAMES.length - 1);
  assert.equal(after.bytesDone, progress.at(-1).bytesDone);
  assert.equal(after.bytesPlanned, progress.at(-1).bytesPlanned);
  assert.equal(after.blocksDone, progress.at(-1).blocksDone);
  assert.ok(after.msElapsed > 0 && after.msElapsed <= r.ms + 1000, `${after.msElapsed} vs ${r.ms}`);
  console.log(`# auto: ${progress.length} progress messages, ${events.length} events, bytesDone/planned ${auto.ratio.toFixed(3)} (${progress.at(-1).bytesDone} / ${progress.at(-1).bytesPlanned}), route ${auto.route}, blocks ${progress.at(-1).blocksDone}, stride ${after.stride}, ${r.ms} ms`);

  // 2. An explicit 1 MiB budget (2^12-row blocks): many more ticks, the
  //    same marks, the same monotone count, a plan of its own.
  offP();
  offE();
  // An install after the proof: the same, and the proof's callbacks, its
  // call returned, hear nothing of it.
  posted.length = 0;
  const heard = [progress.length, events.length];
  pnp.keyRelease(pnp.installKey({ keyId: POOL.key, indexId: POOL.checkpoint + 1, block: 8192 }).handle);
  assert.deepEqual([progress.length, events.length], heard, "a finished call's callbacks");
  outsideAProof("an install after a proof");
  const progress2 = [];
  const events2 = [];
  idx0 = indexRead();
  const r2 = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, budgetBytes: 1048576, seed: 7, mode: "golden", onProgress: (p) => progress2.push(p), onEvent: (e) => events2.push(e) });
  r2.indexRead = indexRead() - idx0;
  assert.equal(r2.digest, golden);
  const small = checkChannel(progress2, events2, r2, "1 MiB");
  assert.ok(progress2.at(-1).blocksDone > progress.at(-1).blocksDone, "smaller blocks, more ticks");
  assert.equal(subscribed.progress.length, progress.length, "unsubscribed: the second proof reached the subscriptions no more");
  assert.equal(posted.filter((m) => m.pnpProgress).length, progress2.length, "but the worker's post still carried every message");
  console.log(`# 1 MiB: ${progress2.length} progress messages, ${events2.length} events, bytesDone/planned ${small.ratio.toFixed(3)} (${progress2.at(-1).bytesDone} / ${progress2.at(-1).bytesPlanned}), route ${small.route}, blocks ${progress2.at(-1).blocksDone}, ${r2.ms} ms`);

  // 3. No callbacks at all: the proof runs the same; the channel still counts.
  const before = pnp.progressChannel.count;
  const r3 = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, seed: 7, mode: "golden" });
  assert.equal(r3.digest, golden);
  assert.ok(pnp.progressChannel.count - before >= 12);

  pnp.keyRelease(key.handle);
  pnp.srsRelease(srs);
});

test("a listener that throws does not unwind the proof", { timeout: 600000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-progress-throw-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  const pnp = await load(bytes, store, null, { maxPages: pagedMaxPages({ budgetBytes: 256 * 1048576 }), postProgress: false });
  pnp.journalAttachMemory();
  pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: 8192 });
  const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
  let calls = 0;
  const r = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, seed: 7, mode: "golden", onProgress: () => { calls++; throw new Error("listener"); } });
  assert.equal(r.digest, golden, "the proof completed");
  assert.ok(calls >= 12);
  assert.match(String(pnp.progressChannel.error), /listener/);
  pnp.keyRelease(key.handle);
  pnp.srsRelease(srs);
});
