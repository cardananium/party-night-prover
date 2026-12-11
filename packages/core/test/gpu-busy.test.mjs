import assert from "node:assert/strict";
import { test } from "node:test";
import { Worker } from "node:worker_threads";
import { gpuMsmImport, gpuMsmFlightImports } from "@cardananium/prover-core";
import { makeRing, IDX_LOCK, IDX_STATE, IDX_SEQ, IDX_STATUS, IDX_JOBS, IDX_N, slots } from "@cardananium/prover-core/ring";

// Exercise the actual import, including reuse after contention, rather than a
// mock backend that assumes BUSY preserves the ring.
test("busy fallback leaves the holder's payload untouched and the next request succeeds", async () => {
  const ring = makeRing(1);
  const words = new Int32Array(ring);
  const memory = new WebAssembly.Memory({ initial: 1 });
  words.fill(42);
  Atomics.store(words, IDX_LOCK, 1);
  const before = words.slice();
  const call = gpuMsmImport(ring, () => memory, "cpu");
  assert.equal(call(0, 32, 1, 128), -4);
  assert.deepEqual(words, before);
  Atomics.store(words, IDX_LOCK, 2);
  assert.equal(call(0, 32, 1, 128), -3);
  Atomics.store(words, IDX_LOCK, 0);
  Atomics.store(words, IDX_STATE, 0);
  const { resultAt } = slots(1);
  const agent = new Worker(`
    const { workerData: { ring, resultAt }, parentPort } = require('node:worker_threads');
    const w = new Int32Array(ring);
    parentPort.postMessage('ready');
    while (Atomics.load(w, 0) !== 1) Atomics.wait(w, 0, 0);
    w.fill(17, resultAt, resultAt + 36);
    Atomics.store(w, 0, 3);
    Atomics.notify(w, 0);
  `, { eval: true, workerData: { ring, resultAt } });
  try {
    await new Promise((resolve, reject) => { agent.once("message", resolve); agent.once("error", reject); });
    assert.equal(call(0, 32, 1, 128), 0);
    assert.equal(Atomics.load(words, IDX_LOCK), 0);
    assert.equal(Atomics.load(words, IDX_SEQ), before[IDX_SEQ] + 1);
    assert.deepEqual(new Uint32Array(memory.buffer, 128, 36), new Uint32Array(36).fill(17));
  } finally { await agent.terminate(); }
});

test("busy policy rejects typos before attaching any ring", () => {
  assert.throws(() => gpuMsmImport(null, () => null, "cp"), /unknown GPU busy policy/);
});

// One MSM as two calls (`pnpw_gpu_msm_submit` / `pnpw_gpu_msm_wait`): the
// request is in the ring and the ring is the caller's from the submit to the
// wait, the caller's own memory is free in between, and the answer lands
// where the wait says.
test("a flight: submit posts and returns, the ring is held while it flies, wait collects and frees it", async () => {
  const ring = makeRing(1);
  const words = new Int32Array(ring);
  const memory = new WebAssembly.Memory({ initial: 1 });
  const mem = new Uint32Array(memory.buffer);
  for (let i = 0; i < 8 + 24; i++) mem[i] = 100 + i; // one scalar at byte 0, one base at byte 32
  const { scalarsAt, basesAt, resultAt } = slots(1);
  const { submit, wait } = gpuMsmFlightImports(ring, () => memory, "cpu");
  assert.equal(wait(512), -2, "nothing in flight is a refusal");
  // The agent answers a request only when it is told to: the flight is observable.
  const agent = (answer) => new Worker(`
    const { workerData: { ring, resultAt, answer }, parentPort } = require('node:worker_threads');
    const w = new Int32Array(ring);
    parentPort.postMessage('ready');
    parentPort.once('message', () => {
      while (Atomics.load(w, 0) !== 1) Atomics.wait(w, 0, 0);
      if (answer === 'fail') { Atomics.store(w, 8, -2); Atomics.store(w, 0, 4); }
      else { w.fill(23, resultAt, resultAt + 36); Atomics.store(w, 0, 3); }
      Atomics.notify(w, 0);
      parentPort.postMessage('answered');
    });
  `, { eval: true, workerData: { ring, resultAt, answer } });
  const next = (w) => new Promise((resolve, reject) => { w.once("message", resolve); w.once("error", reject); });

  let a = agent("ok");
  try {
    await next(a);
    const seq = Atomics.load(words, IDX_SEQ);
    assert.equal(submit(0, 32, 1), 0);
    assert.equal(Atomics.load(words, IDX_SEQ), seq + 1);
    assert.equal(Atomics.load(words, IDX_STATE), 1, "the request is posted");
    assert.equal(Atomics.load(words, IDX_LOCK), 1, "the ring is this thread's while the block flies");
    assert.deepEqual([...new Uint32Array(ring).subarray(scalarsAt, scalarsAt + 8)], [...mem.subarray(0, 8)]);
    assert.deepEqual([...new Uint32Array(ring).subarray(basesAt, basesAt + 24)], [...mem.subarray(8, 32)]);
    assert.equal(submit(0, 32, 1), -2, "one flight at a time");
    assert.equal(gpuMsmImport(ring, () => memory, "cpu")(0, 32, 1, 256), -4, "the one-call import finds the ring busy");
    // The caller's memory is its own again: the ring holds the request.
    mem.fill(0, 0, 32);
    a.postMessage("go");
    await next(a);
    assert.equal(wait(512), 0);
    assert.equal(Atomics.load(words, IDX_LOCK), 0, "the ring is free");
    assert.deepEqual(new Uint32Array(memory.buffer, 512, 36), new Uint32Array(36).fill(23));
    assert.equal(wait(512), -2, "the flight was collected");
  } finally { await a.terminate(); }

  // A refusal by the agent: the wait says so, and the ring is free for the next request.
  Atomics.store(words, IDX_STATE, 0);
  a = agent("fail");
  try {
    await next(a);
    assert.equal(submit(0, 32, 1), 0);
    a.postMessage("go");
    await next(a);
    assert.equal(wait(512), -2);
    assert.equal(Atomics.load(words, IDX_STATUS), -2);
    assert.equal(Atomics.load(words, IDX_LOCK), 0);
  } finally { await a.terminate(); }

  // A ring that is taken (busy policy "cpu"), a poisoned one, and no ring at all.
  Atomics.store(words, IDX_LOCK, 1);
  assert.equal(submit(0, 32, 1), -4);
  Atomics.store(words, IDX_LOCK, 2);
  assert.equal(submit(0, 32, 1), -3);
  const none = gpuMsmFlightImports(null, () => memory);
  assert.equal(none.submit(0, 32, 1), -1);
  assert.equal(none.wait(512), -1);
});

// A flight of two jobs over one base table (`pnp-wasm`'s K-column stream):
// both jobs' scalars and the one base table go up, the ring says two jobs,
// and the wait copies out both answers — no more.
test("a flight of two jobs: both jobs' scalars and one base table up, both answers out", async () => {
  const ring = makeRing(1);
  const words = new Int32Array(ring);
  const memory = new WebAssembly.Memory({ initial: 1 });
  const mem = new Uint32Array(memory.buffer);
  for (let i = 0; i < 2 * 8 + 24; i++) mem[i] = 200 + i; // two scalars at byte 0, one base at byte 64
  const { scalarsAt, basesAt, resultAt } = slots(1, 2);
  const { submit, wait } = gpuMsmFlightImports(ring, () => memory, "cpu");
  const agent = new Worker(`
    const { workerData: { ring, resultAt }, parentPort } = require('node:worker_threads');
    const w = new Int32Array(ring);
    parentPort.postMessage('ready');
    parentPort.once('message', () => {
      while (Atomics.load(w, 0) !== 1) Atomics.wait(w, 0, 0);
      w.fill(31, resultAt, resultAt + 36);
      w.fill(37, resultAt + 36, resultAt + 72);
      Atomics.store(w, 0, 3);
      Atomics.notify(w, 0);
      parentPort.postMessage('answered');
    });
  `, { eval: true, workerData: { ring, resultAt } });
  const next = () => new Promise((resolve, reject) => { agent.once("message", resolve); agent.once("error", reject); });
  try {
    await next();
    assert.equal(submit(0, 64, 1, 2), 0);
    assert.equal(Atomics.load(words, IDX_JOBS), 2);
    assert.equal(Atomics.load(words, IDX_N), 1);
    assert.equal(Atomics.load(words, IDX_LOCK), 1, "the ring is this thread's while the request flies");
    assert.deepEqual([...new Uint32Array(ring).subarray(scalarsAt, scalarsAt + 16)], [...mem.subarray(0, 16)]);
    assert.deepEqual([...new Uint32Array(ring).subarray(basesAt, basesAt + 24)], [...mem.subarray(16, 40)]);
    mem.fill(0, 0, 40);
    // The word after the two answers is the caller's: it must stay as it is.
    mem.fill(99, 128, 128 + 73);
    agent.postMessage("go");
    await next();
    assert.equal(wait(512), 0);
    assert.equal(Atomics.load(words, IDX_LOCK), 0, "the ring is free");
    assert.deepEqual([...new Uint32Array(memory.buffer, 512, 72)], [...new Uint32Array(36).fill(31), ...new Uint32Array(36).fill(37)]);
    assert.equal(mem[128 + 72], 99);
  } finally { await agent.terminate(); }
  // A shape the ring cannot carry is refused before the ring is touched.
  assert.throws(() => submit(0, 64, 1, 5), RangeError);
  assert.equal(Atomics.load(words, IDX_LOCK), 0);
});
