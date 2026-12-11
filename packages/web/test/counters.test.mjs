// The worker's `result.gpu`: the bridge's counters across one transaction
// (`counted` in src/counters.ts). In Node the worker has no ring, so the
// prover's own test sees `gpu === null` whatever the arithmetic does; this
// holds the arithmetic on the readings a Chrome worker printed.
import assert from "node:assert/strict";
import { test } from "node:test";
import { counted, counterDelta, measured } from "../dist/counters.js";

// Two consecutive `gpu {...}` lines of one worker, cumulative over its life
// (from a measured transaction run), with the two fields the stats carry
// that the log lines lack, added by hand: the primer's record `prime` (an
// object, not a counter) and the count `products_streamed`.
const AFTER_RUN_1 = {"installed":true,"gpu":84,"cpu":28,"gave_up":false,"busy":0,"streams_gpu":21,"stream_blocks":21,"streams_cpu":0,"ntt_gpu":1061,"ntt_cpu":0,"ntt_flown":352,"win_gpu":140,"win_cpu":0,"win_drained":0,"win_drained_mid":0,"win_cross":0,"win_bands_ms":83,"win_locals_ms":17,"win_hook_ms":214,"win_write_ms":0,"win_collect_ms":0,"win_left":0,"win_lost":0,"win_redone":0,"msm_words_ms":17,"msm_blocks_ms":33,"prime":{"mode":"mask","mask":0},"products_streamed":6};
const AFTER_RUN_2 = {"installed":true,"gpu":168,"cpu":56,"gave_up":false,"busy":0,"streams_gpu":42,"stream_blocks":42,"streams_cpu":0,"ntt_gpu":1517,"ntt_cpu":0,"ntt_flown":704,"win_gpu":280,"win_cpu":0,"win_drained":0,"win_drained_mid":0,"win_cross":0,"win_bands_ms":159,"win_locals_ms":34,"win_hook_ms":418,"win_write_ms":0,"win_collect_ms":0,"win_left":0,"win_lost":0,"win_redone":0,"msm_words_ms":33,"msm_blocks_ms":62,"prime":{"mode":"auto","windows":32,"trial":"done","joint":true},"products_streamed":12};

/** A `gpuStats` that answers `readings` in turn, and the proof that moves it on by one. */
function bridge(readings) {
  let at = 0;
  return { read: () => readings[at], prove: () => { at += 1; return "proven"; } };
}

test("counted: the transaction's own counters, not the worker's cumulative ones", () => {
  const b = bridge([AFTER_RUN_1, AFTER_RUN_2]);
  const { value, after, delta } = counted(b.read, b.prove);
  assert.equal(value, "proven");
  assert.deepEqual(after, AFTER_RUN_2, "the verbose line's reading is the cumulative one");
  // The measured run at the floor 13: 456 transforms a transaction, 352 of them
  // flown; 84 MSMs on the device, 28 on the pool; 140 window pieces.
  assert.equal(delta.ntt_gpu, 456);
  assert.equal(delta.ntt_flown, 352);
  assert.equal(delta.gpu, 84);
  assert.equal(delta.cpu, 28);
  assert.equal(delta.win_gpu, 140);
  assert.equal(delta.msm_blocks_ms, 29);
  assert.ok(!("installed" in delta) && !("gave_up" in delta), "flags are not counters");
  assert.equal(delta.products_streamed, 6, "the products this transaction streamed");
  assert.ok(!("prime" in delta), "the primer's record is not a counter");
});

test("counted: no device, or a reading that fails, gives null on both sides and still proves", () => {
  let proved = 0;
  assert.deepEqual(counted(null, () => ++proved), { value: 1, after: null, delta: null });
  const throws = () => { throw new Error("no bridge"); };
  assert.deepEqual(counted(throws, () => ++proved), { value: 2, after: null, delta: null });
  let n = 0;
  const failsAfter = () => { if (n++ > 0) throw new Error("gone"); return AFTER_RUN_1; };
  assert.deepEqual(counted(failsAfter, () => ++proved), { value: 3, after: null, delta: null });
  assert.throws(() => counted(() => AFTER_RUN_1, () => { throw new Error("the proof's own"); }), /the proof's own/);
});

test("counterDelta keeps only counters present on both sides; measured swallows a reading's failure", () => {
  assert.deepEqual(counterDelta({ a: 1, b: 2, f: true }, { a: 4, b: 2, c: 9, f: true }), { a: 3, b: 0 });
  // A number on both sides, nothing else: the record is null while a trial runs, an object after.
  assert.deepEqual(counterDelta({ prime: null, products_streamed: 1 }, { prime: { mode: "auto" }, products_streamed: 3 }), { products_streamed: 2 });
  assert.equal(measured(() => { throw new Error("x"); }), null);
  assert.equal(measured(() => 5), 5);
});
