import assert from "node:assert/strict";
import { test } from "node:test";
import { Worker } from "node:worker_threads";
import { gpuNttManyImports, gpuHostImports } from "@cardananium/prover-core";
import {
  makeRing, makeMeter, readMeter, ringCaps, nttManySlots, nttManyCapacity, nttTwistWords, ringBytes,
  IDX_LOCK, IDX_STATE, IDX_SEQ, IDX_STATUS, IDX_JOBS, IDX_N, IDX_OP, IDX_OFFSET, HEADER_WORDS, OP_NTT, OP_NTT_MANY,
  IDX_CAPS, IDX_FLAGS, METER_NTT_MANY_COLS, METER_WORDS, CAP_NTT_MANY, CAP_WINDOW_PIECES_SHIFT, WINDOW_PIECES,
} from "@cardananium/prover-core/ring";

// Several transforms in one request (`OP_NTT_MANY`, `pnpw_gpu_ntt_many_*`):
// the layout, the capacity from the ring's own words, the agent's capability
// word, and the requester's protocol against a fake agent — the ring held
// from `open` to `close`, the instance's other requests busy meanwhile, the
// answer taken column by column, and the three states a proving call that
// throws can leave a batch in.

const N = 8; // elements of 8 words a column
const LO = 2; // the twist's split: tables of 4 and 2 elements
const K = 3;
const COL = 256; // bytes a column
const DATA = 0, OUT = 4096, OMEGA = 8192, TWIST = 8448; // byte offsets in the module's memory
const TWIST_WORDS = nttTwistWords(N, LO);
const CAPS = CAP_NTT_MANY | (WINDOW_PIECES << CAP_WINDOW_PIECES_SHIFT);

function memory() {
  const m = new WebAssembly.Memory({ initial: 1 });
  const w = new Uint32Array(m.buffer);
  for (let j = 0; j < K; j++) for (let i = 0; i < N * 8; i++) w[(DATA + j * COL) / 4 + i] = 1000 * (j + 1) + i;
  for (let i = 0; i < 8; i++) w[OMEGA / 4 + i] = 2000 + i;
  for (let i = 0; i < TWIST_WORDS; i++) w[TWIST / 4 + i] = 3000 + i;
  return m;
}

// A ring that carries 7 columns of 8 elements with the twist, whose agent
// serves batches (its word 3, as the agent writes it at attach), and a meter.
function setup(caps = CAPS) {
  const ring = makeRing(16, 1);
  new Int32Array(ring)[IDX_CAPS] = caps;
  return { ring, words: new Int32Array(ring), u32: new Uint32Array(ring), meter: makeMeter(), m: memory() };
}

// The agent answers one request when told to: `ok` adds 100000·(j+1) to
// every word of column j, laid out by its own arithmetic (root, twist,
// columns); `fail` answers FAILED −2. It reports the header it read.
const agent = (ring) => new Worker(`
  const { workerData: { ring }, parentPort } = require('node:worker_threads');
  const w = new Int32Array(ring);
  parentPort.postMessage('ready');
  parentPort.on('message', (answer) => {
    while (Atomics.load(w, 0) !== 1) Atomics.wait(w, 0, 0);
    const n = w[2], k = w[5], op = w[6], lo = w[9];
    if (answer === 'fail') { Atomics.store(w, 8, -2); Atomics.store(w, 0, 4); }
    else {
      const logN = 31 - Math.clz32(n);
      const at = 12 + 8 + (lo ? ((1 << lo) + (1 << (logN - lo))) * 8 : 0);
      for (let j = 0; j < k; j++) for (let x = 0; x < n * 8; x++) w[at + j * n * 8 + x] += 100000 * (j + 1);
      Atomics.store(w, 0, 3);
    }
    Atomics.notify(w, 0);
    parentPort.postMessage({ n, k, op, lo });
  });
`, { eval: true, workerData: { ring } });
const next = (w) => new Promise((resolve, reject) => { w.once("message", resolve); w.once("error", reject); });

test("the layout: root, twist, then the columns, a column's offset independent of the count", () => {
  for (const [n, lo] of [[8, 2], [8, 0], [2 ** 13, 7], [2 ** 15, 8]]) {
    const one = nttManySlots(n, 1, lo);
    assert.equal(one.rootAt, HEADER_WORDS, "the root right after the header");
    assert.equal(one.twistAt, HEADER_WORDS + 8, "the twist after the root");
    assert.equal(one.elementsAt, HEADER_WORDS + 8 + nttTwistWords(n, lo), "the columns after the twist");
    assert.equal(one.slotWords, n * 8);
    for (const k of [2, 7, 19]) {
      const s = nttManySlots(n, k, lo);
      assert.equal(s.elementsAt, one.elementsAt, "column j's offset does not depend on k");
      assert.equal(s.words, s.elementsAt + k * n * 8);
    }
  }
  assert.equal(nttTwistWords(2 ** 13, 7), (128 + 64) * 8);
  assert.equal(nttTwistWords(2 ** 13, 0), 0);
  for (const [n, k, lo] of [[0, 1, 0], [1, 1, 0], [12, 1, 0], [8, 0, 0], [8, 1.5, 0], [8, 1, 4], [8, 1, -1]]) {
    assert.throws(() => nttManySlots(n, k, lo), RangeError, `n=${n} k=${k} lo=${lo}`);
  }
  assert.notEqual(OP_NTT_MANY, OP_NTT, "never the single transform's op with k in the jobs word");
});

test("the capacity on the product's ring: 19 / 9 / 4 twisted and 20 / 10 / 5 plain at 2^13 / 2^14 / 2^15, from the ring's words", () => {
  // The product's ring: 2^15 rows, two jobs (`executionProfile`, interactive).
  const ringWords = ringBytes(2 ** 15, 2) / 4;
  assert.equal(ringWords, 1310804);
  const want = { 13: [19, 20], 14: [9, 10], 15: [4, 5] };
  for (const logN of [13, 14, 15]) {
    const n = 2 ** logN;
    // The bridge's twist split: lo = ⌈log n / 2⌉.
    const lo = Math.ceil(logN / 2);
    const [twisted, plain] = [nttManyCapacity(ringWords, n, lo), nttManyCapacity(ringWords, n, 0)];
    assert.deepEqual([twisted, plain], want[logN], `2^${logN}`);
    for (const [cap, l] of [[twisted, lo], [plain, 0]]) {
      assert.ok(nttManySlots(n, cap, l).words <= ringWords, "the capacity fits the ring");
      assert.ok(nttManySlots(n, cap + 1, l).words > ringWords, "and one more does not");
    }
  }
  // The ring's words, not a profile's: a ring made for one job carries
  // fewer (a hidden extension page's profile has maxBatch 1, its ring the
  // size it was made with — the capacity follows the ring).
  assert.equal(nttManyCapacity(ringBytes(2 ** 15, 1) / 4, 2 ** 15, 8), 3);
  assert.equal(nttManyCapacity(100, 2 ** 15, 8), 0, "not even one");
  assert.equal(nttManyCapacity(ringWords, 12, 0), 0, "not a power of two");
  // Through the import: the ring's capacity when the agent serves the op
  // (the ring's word, whatever the meter says), 1 (none batched) when the
  // ring does not say so.
  const ring = makeRing(2 ** 15, 2);
  const words = new Int32Array(ring);
  const m = memory();
  const meter = makeMeter();
  // A meter whose every word is set says nothing about the agent.
  new Int32Array(meter).fill(-1);
  const imports = gpuNttManyImports(ring, () => m, "wait", meter);
  assert.equal(imports.capacity(2 ** 13, 7), 1, "an agent of before writes no capability word: a fresh ring's word 3 is 0");
  words[IDX_CAPS] = WINDOW_PIECES << CAP_WINDOW_PIECES_SHIFT; // other bits only
  assert.equal(imports.capacity(2 ** 13, 7), 1, "without the bit");
  words[IDX_CAPS] = CAPS;
  assert.deepEqual([13, 14, 15].map((l) => imports.capacity(2 ** l, Math.ceil(l / 2))), [19, 9, 4]);
  assert.deepEqual([13, 14, 15].map((l) => imports.capacity(2 ** l, 0)), [20, 10, 5]);
  assert.equal(imports.capacity(2 ** 22, 11), 1, "none fit: none batched");
  assert.equal(gpuNttManyImports(ring, () => m, "wait", null).capacity(2 ** 13, 7), 19, "no meter: batches all the same");
  assert.equal(gpuNttManyImports(null, () => m).capacity(2 ** 13, 7), 1, "no ring");
  words[IDX_CAPS] = 0;
  assert.equal(gpuNttManyImports(ring, () => m, "wait", null).capacity(2 ** 13, 7), 1, "the bit clear in the ring, no meter");
});

test("the capability word: the ring's word 3, read by name; the meter is counters only", () => {
  const ring = makeRing(16, 1);
  assert.equal(IDX_CAPS, 3);
  assert.equal(IDX_FLAGS, IDX_CAPS, "the old name of the word");
  assert.equal(ringCaps(ring), 0, "a fresh ring");
  new Int32Array(ring)[IDX_CAPS] = CAPS;
  assert.equal(ringCaps(ring), CAPS);
  assert.equal(ringCaps(new Int32Array(ring)), CAPS);
  assert.equal((ringCaps(ring) >> CAP_WINDOW_PIECES_SHIFT) & 0xff, 2, "two window pieces in flight");
  assert.equal(ringCaps(null), 0);
  assert.equal(METER_NTT_MANY_COLS, 33);
  assert.equal(METER_WORDS, 34);
  assert.ok(!("caps" in readMeter(makeMeter())), "the meter carries no capability");
});

test("past the capacity, without the capability, or of a shape that is none: refused and counted, the ring untouched", () => {
  const { ring, words, meter, m } = setup();
  const imports = gpuNttManyImports(ring, () => m, "wait", meter);
  const cap = imports.capacity(N, LO);
  assert.equal(cap, 7);
  const seq = Atomics.load(words, IDX_SEQ);
  assert.equal(imports.open(cap + 1, N, OMEGA, TWIST, LO), -2);
  assert.equal(imports.open(1, 12, OMEGA, TWIST, LO), -2, "not a power of two");
  assert.equal(imports.open(0, N, OMEGA, TWIST, LO), -2, "no columns");
  assert.equal(readMeter(meter).nttRefused, 3);
  assert.deepEqual([Atomics.load(words, IDX_LOCK), Atomics.load(words, IDX_SEQ)], [0, seq], "the ring untouched");
  const old = setup(0);
  const oldImports = gpuNttManyImports(old.ring, () => old.m, "wait", old.meter);
  assert.equal(oldImports.open(2, N, OMEGA, TWIST, LO), -2, "an agent that does not serve the op is never sent one");
  assert.equal(Atomics.load(old.words, IDX_LOCK), 0);
  // The lock: held by another (busy policy "cpu"), poisoned.
  const cpu = gpuNttManyImports(ring, () => m, "cpu", meter);
  Atomics.store(words, IDX_LOCK, 1);
  assert.equal(cpu.open(2, N, OMEGA, TWIST, LO), -4);
  Atomics.store(words, IDX_LOCK, 2);
  assert.equal(cpu.open(2, N, OMEGA, TWIST, LO), -3);
  Atomics.store(words, IDX_LOCK, 0);
  assert.equal(gpuNttManyImports(null, () => m).open(2, N, OMEGA, TWIST, LO), -1);
});

test("a batch: the ring held from open to close, the instance's other requests busy, every column's answer taken", async () => {
  const { ring, words, u32, meter, m } = setup();
  const mem = new Uint32Array(m.buffer);
  const imports = gpuHostImports(ring, () => m, "wait", "wait", meter);
  const { elementsAt, rootAt, twistAt } = nttManySlots(N, K, LO);
  const a = agent(ring);
  try {
    await next(a);
    assert.equal(imports.pnpw_gpu_ntt_many_ready(), 1, "nothing submitted: a wait would not block");
    assert.equal(imports.pnpw_gpu_ntt_many_open(K, N, OMEGA, TWIST, LO), 0);
    assert.equal(Atomics.load(words, IDX_LOCK), 1, "held at the open");
    assert.deepEqual([...u32.subarray(rootAt, rootAt + 8)], [...mem.subarray(OMEGA / 4, OMEGA / 4 + 8)], "the root first");
    assert.deepEqual([...u32.subarray(twistAt, twistAt + TWIST_WORDS)], [...mem.subarray(TWIST / 4, TWIST / 4 + TWIST_WORDS)], "the twist after it");
    // Every other request of this instance answers GPU_BUSY at once.
    const seq = Atomics.load(words, IDX_SEQ);
    const t0 = Date.now();
    assert.equal(imports.pnpw_gpu_ntt(DATA, N, OMEGA, TWIST, LO), -4, "a one-call transform");
    assert.equal(imports.pnpw_gpu_ntt_submit(DATA, N, OMEGA), -4, "a transform flight");
    assert.equal(imports.pnpw_gpu_msm(0, 32, 1, 256), -4, "an MSM");
    assert.equal(imports.pnpw_gpu_msm_submit(0, 32, 1), -4, "an MSM flight");
    assert.equal(imports.pnpw_gpu_window_submit(2048, 2048, 2048, 2048, 2048), -4, "a window piece");
    assert.equal(imports.pnpw_gpu_ntt_many_open(K, N, OMEGA, TWIST, LO), -2, "a second batch");
    assert.ok(Date.now() - t0 < 1000, "none of them waited");
    assert.equal(Atomics.load(words, IDX_SEQ), seq, "none of them touched the ring");
    assert.equal(imports.pnpw_gpu_ntt_many_submit(), -2, "not every column is in");
    for (let j = 0; j < K; j++) assert.equal(imports.pnpw_gpu_ntt_many_put(j, DATA + j * COL), 0);
    assert.equal(imports.pnpw_gpu_ntt_many_put(K, DATA), -2, "a slot past the batch");
    for (let j = 0; j < K; j++) {
      assert.deepEqual([...u32.subarray(elementsAt + j * N * 8, elementsAt + (j + 1) * N * 8)], [...mem.subarray((DATA + j * COL) / 4, (DATA + j * COL) / 4 + N * 8)], `column ${j} in its slot`);
    }
    assert.throws(() => imports.pnpw_gpu_ntt_many_take(0, OUT), /without a landed batch/, "a take before the answer is the module's bug");
    assert.equal(imports.pnpw_gpu_ntt_many_submit(), 0);
    assert.deepEqual([IDX_STATE, IDX_N, IDX_JOBS, IDX_OP, IDX_OFFSET].map((i) => Atomics.load(words, i)), [1, N, K, OP_NTT_MANY, LO], "the batch's header");
    assert.equal(imports.pnpw_gpu_ntt_many_put(0, DATA), -2, "no put after the submit");
    assert.equal(imports.pnpw_gpu_ntt_many_ready(), 0, "not answered yet");
    a.postMessage("ok");
    assert.deepEqual(await next(a), { n: N, k: K, op: OP_NTT_MANY, lo: LO }, "what the agent read");
    assert.equal(imports.pnpw_gpu_ntt_many_ready(), 1);
    assert.equal(imports.pnpw_gpu_ntt_many_wait(), 0);
    assert.equal(Atomics.load(words, IDX_LOCK), 1, "still held after the wait: the takes are to come");
    assert.equal(here(imports), true);
    for (let j = 0; j < K; j++) {
      assert.equal(imports.pnpw_gpu_ntt_many_take(j, OUT + j * COL), undefined, "a take returns nothing");
      assert.equal(Atomics.load(words, IDX_LOCK), 1, "held through the takes");
    }
    for (let j = 0; j < K; j++) {
      const want = Array.from({ length: N * 8 }, (_, i) => 1000 * (j + 1) + i + 100000 * (j + 1));
      assert.deepEqual([...mem.subarray((OUT + j * COL) / 4, (OUT + j * COL) / 4 + N * 8)], want, `column ${j}'s answer`);
    }
    assert.equal(mem[(OUT + K * COL) / 4], 0, "nothing past the last column");
    imports.pnpw_gpu_ntt_many_close();
    assert.equal(Atomics.load(words, IDX_LOCK), 0, "given back at the close");
    assert.throws(() => imports.pnpw_gpu_ntt_many_take(0, OUT), /without a landed batch/, "the batch is gone");
    assert.equal(readMeter(meter).nttCalls, 1, "a batch is one request");
    imports.pnpw_gpu_ntt_many_close();
    assert.equal(Atomics.load(words, IDX_LOCK), 0, "a second close does nothing");
  } finally { await a.terminate(); }
});

// Whether the instance holds the ring, read through a request that answers
// GPU_BUSY only then. A transform flight on a ring the instance does not
// hold would take it and post a request: ask only where it is held.
function here(imports) {
  return imports.pnpw_gpu_ntt_submit(DATA, N, OMEGA) === -4;
}

// A host that gives nobody a meter (the extension, packages/web): the ring
// alone says the agent serves batches, and a batch runs.
test("a batch without a meter: the ring's word is enough", async () => {
  const { ring, words, m } = setup();
  const mem = new Uint32Array(m.buffer);
  const imports = gpuHostImports(ring, () => m, "wait", "wait", null);
  const a = agent(ring);
  try {
    await next(a);
    assert.equal(imports.pnpw_gpu_ntt_many_capacity(N, LO), 7);
    assert.equal(imports.pnpw_gpu_ntt_many_open(2, N, OMEGA, TWIST, LO), 0);
    assert.equal(imports.pnpw_gpu_ntt_many_put(0, DATA), 0);
    assert.equal(imports.pnpw_gpu_ntt_many_put(1, DATA + COL), 0);
    assert.equal(imports.pnpw_gpu_ntt_many_submit(), 0);
    a.postMessage("ok");
    await next(a);
    assert.equal(imports.pnpw_gpu_ntt_many_wait(), 0);
    imports.pnpw_gpu_ntt_many_take(1, OUT);
    imports.pnpw_gpu_ntt_many_close();
    assert.equal(mem[OUT / 4], 2000 + 200000, "column 1's answer");
    assert.equal(Atomics.load(words, IDX_LOCK), 0);
  } finally { await a.terminate(); }
});

test("a batch the agent refuses: the code at the wait, no take, the ring given back at the close", async () => {
  const { ring, words, meter, m } = setup();
  const imports = gpuNttManyImports(ring, () => m, "wait", meter, { held: false });
  const a = agent(ring);
  try {
    await next(a);
    assert.equal(imports.open(2, N, OMEGA, TWIST, LO), 0);
    assert.equal(imports.put(0, DATA), 0);
    assert.equal(imports.put(1, DATA + COL), 0);
    assert.equal(imports.submit(), 0);
    a.postMessage("fail");
    await next(a);
    assert.equal(imports.wait(), -2);
    assert.equal(Atomics.load(words, IDX_STATUS), -2);
    assert.throws(() => imports.take(0, OUT), /without a landed batch/, "nothing to take from a refused batch");
    assert.equal(imports.wait(), -2, "waited once");
    imports.close();
    assert.equal(Atomics.load(words, IDX_LOCK), 0, "answered: given back, not poisoned");
  } finally { await a.terminate(); }
});

test("a batch the agent never answers: the wait times out, the ring is poisoned, the next open answers GPU_TIMED_OUT", () => {
  const { ring, words, meter, m } = setup();
  const mem = new Uint32Array(m.buffer);
  const before = mem.slice(0, 4096);
  const h = { held: false };
  const imports = gpuNttManyImports(ring, () => m, "wait", meter, h, 50);
  assert.equal(imports.open(2, N, OMEGA, TWIST, LO), 0);
  assert.equal(imports.put(0, DATA), 0);
  assert.equal(imports.put(1, DATA + COL), 0);
  assert.equal(imports.submit(), 0);
  assert.equal(h.held, true);
  const t0 = Date.now();
  assert.equal(imports.wait(), -3);
  assert.ok(Date.now() - t0 < 5000, "at the timeout passed, not GPU_TIMEOUT_MS");
  assert.equal(Atomics.load(words, IDX_LOCK), 2, "poisoned: the agent may still write the batch");
  assert.equal(h.held, false, "the instance holds nothing");
  assert.throws(() => imports.take(0, OUT), /without a landed batch/);
  imports.close();
  assert.equal(Atomics.load(words, IDX_LOCK), 2, "a close after the timeout leaves the poison");
  assert.deepEqual(mem.slice(0, 4096), before, "the module's memory as it was");
  const seq = Atomics.load(words, IDX_SEQ);
  assert.equal(imports.open(2, N, OMEGA, TWIST, LO), -3, "a poisoned ring refuses the next open");
  assert.equal(Atomics.load(words, IDX_SEQ), seq, "and is not touched");
  assert.equal(readMeter(meter).nttCalls, 1, "the batch that timed out is one request");
});

// A proving call that throws leaves its batch in one of three states; the
// loader's `abandonRing` (through `gpuHostImports`) or the batch's own
// `abandon` gives the ring back, or poisons it when an answer may still come.
test("a batch abandoned: open and unsubmitted, submitted, landed — released or poisoned", async () => {
  // Open, nothing submitted: given back at once, nothing requested.
  {
    const { ring, words, meter, m } = setup();
    const imports = gpuHostImports(ring, () => m, "wait", "wait", meter);
    const seq = Atomics.load(words, IDX_SEQ);
    assert.equal(imports.pnpw_gpu_ntt_many_open(K, N, OMEGA, TWIST, LO), 0);
    assert.equal(imports.pnpw_gpu_ntt_many_put(0, DATA), 0);
    const t0 = Date.now();
    imports.abandonRing();
    assert.ok(Date.now() - t0 < 1000, "no wait: nothing was requested");
    assert.deepEqual([Atomics.load(words, IDX_LOCK), Atomics.load(words, IDX_SEQ)], [0, seq], "given back, never posted");
    assert.equal(imports.pnpw_gpu_ntt_many_submit(), -2, "the batch is forgotten");
    assert.equal(readMeter(meter).nttCalls, 0, "nothing was requested");
  }
  // Submitted, the agent answers: the abandon waits for it, then gives back.
  {
    const { ring, words, meter, m } = setup();
    const mem = new Uint32Array(m.buffer);
    const imports = gpuHostImports(ring, () => m, "wait", "wait", meter);
    const a = agent(ring);
    try {
      await next(a);
      assert.equal(imports.pnpw_gpu_ntt_many_open(K, N, OMEGA, TWIST, LO), 0);
      for (let j = 0; j < K; j++) assert.equal(imports.pnpw_gpu_ntt_many_put(j, DATA + j * COL), 0);
      assert.equal(imports.pnpw_gpu_ntt_many_submit(), 0);
      a.postMessage("ok");
      imports.abandonRing();
      assert.equal(Atomics.load(words, IDX_STATE), 3, "it waited for the answer");
      assert.equal(Atomics.load(words, IDX_LOCK), 0, "answered: given back");
      assert.equal(mem[OUT / 4], 0, "and nothing landed in the module: the call is gone");
      assert.equal(imports.pnpw_gpu_ntt_many_wait(), -2, "the batch is forgotten");
    } finally { await a.terminate(); }
  }
  // Submitted, never answered: poisoned at the timeout.
  {
    const { ring, words, meter, m } = setup();
    const h = { held: false };
    const imports = gpuNttManyImports(ring, () => m, "wait", meter, h, 50);
    assert.equal(imports.open(1, N, OMEGA, TWIST, LO), 0);
    assert.equal(imports.put(0, DATA), 0);
    assert.equal(imports.submit(), 0);
    const t0 = Date.now();
    imports.abandon();
    assert.ok(Date.now() - t0 < 5000, "at the timeout passed");
    assert.deepEqual([Atomics.load(words, IDX_LOCK), h.held], [2, false], "no answer: the agent may still write the ring");
    imports.abandon();
    assert.equal(Atomics.load(words, IDX_LOCK), 2, "once");
  }
  // Answered and not closed (the call threw among its takes): given back.
  {
    const { ring, words, meter, m } = setup();
    const imports = gpuHostImports(ring, () => m, "wait", "wait", meter);
    const a = agent(ring);
    try {
      await next(a);
      assert.equal(imports.pnpw_gpu_ntt_many_open(K, N, OMEGA, TWIST, LO), 0);
      for (let j = 0; j < K; j++) assert.equal(imports.pnpw_gpu_ntt_many_put(j, DATA + j * COL), 0);
      assert.equal(imports.pnpw_gpu_ntt_many_submit(), 0);
      a.postMessage("ok");
      await next(a);
      assert.equal(imports.pnpw_gpu_ntt_many_wait(), 0);
      imports.pnpw_gpu_ntt_many_take(0, OUT);
      imports.abandonRing();
      assert.equal(Atomics.load(words, IDX_LOCK), 0, "landed: given back");
      assert.equal(imports.pnpw_gpu_ntt_many_wait(), -2, "the batch is forgotten");
    } finally { await a.terminate(); }
  }
});

// The module's switch (`pnpw_gpu_ntt_many(on) -> 1 | 0`): true only when the
// export exists and answered 1; a module before it has no such export.
test("gpuNttMany: true only when the module has the switch and answered 1", async () => {
  const { gpuNttMany } = await import("@cardananium/prover-core/unstable");
  const calls = [];
  const fake = (answer) => ({ e: { pnpw_gpu_ntt_many: (on) => { calls.push(on); return answer(on); } } });
  assert.equal(gpuNttMany(fake((on) => on), true), true, "on, bridge installed");
  assert.equal(gpuNttMany(fake((on) => on), false), false, "off");
  assert.equal(gpuNttMany(fake(() => 0), true), false, "no bridge");
  assert.deepEqual(calls, [1, 0, 1], "the switch is told 1 or 0");
  assert.equal(gpuNttMany({ e: {} }, true), false, "a module before the switch");
});
