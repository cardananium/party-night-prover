import assert from "node:assert/strict";
import { test } from "node:test";
import { Worker } from "node:worker_threads";
import { gpuNttImport, gpuNttFlightImports, gpuMsmFlightImports, gpuHostImports } from "@cardananium/prover-core";
import { makeRing, makeMeter, readMeter, slots, IDX_LOCK, IDX_STATE, IDX_SEQ, IDX_STATUS, IDX_JOBS, IDX_N, IDX_OP, IDX_OFFSET, OP_NTT } from "@cardananium/prover-core/ring";

// One transform as two calls (`pnpw_gpu_ntt_submit` / `pnpw_gpu_ntt_wait`,
// `pnp_domain::device::Flight`): the request is `pnpw_gpu_ntt`'s, the ring
// is the caller's from the submit to the wait, the caller's memory is its
// own in between, and the answer lands over the elements submitted.

const N = 4; // elements of 8 words
const DATA = 0, OMEGA = 512, TWIST = 1024, LO = 1; // byte offsets; two tables of 2 entries
const TWIST_WORDS = ((1 << LO) + (1 << (2 - LO))) * 8;

function memory() {
  const m = new WebAssembly.Memory({ initial: 1 });
  const w = new Uint32Array(m.buffer);
  for (let i = 0; i < N * 8; i++) w[DATA / 4 + i] = 1000 + i;
  for (let i = 0; i < 8; i++) w[OMEGA / 4 + i] = 2000 + i;
  for (let i = 0; i < TWIST_WORDS; i++) w[TWIST / 4 + i] = 3000 + i;
  return m;
}

// The agent answers a request only when told to, so the flight is observable.
const agent = (ring, answer) => new Worker(`
  const { workerData: { ring, at, words, answer }, parentPort } = require('node:worker_threads');
  const w = new Int32Array(ring);
  parentPort.postMessage('ready');
  parentPort.once('message', () => {
    while (Atomics.load(w, 0) !== 1) Atomics.wait(w, 0, 0);
    if (answer === 'fail') { Atomics.store(w, 8, -2); Atomics.store(w, 0, 4); }
    else { w.fill(77, at, at + words); Atomics.store(w, 0, 3); }
    Atomics.notify(w, 0);
    parentPort.postMessage('answered');
  });
`, { eval: true, workerData: { ring, at: slots(N, 1, false).scalarsAt, words: N * 8, answer } });
const next = (w) => new Promise((resolve, reject) => { w.once("message", resolve); w.once("error", reject); });

test("an ntt flight: submit posts pnpw_gpu_ntt's request and returns, the ring is held, wait lands the answer and frees it", async () => {
  const ring = makeRing(1);
  const words = new Int32Array(ring);
  const ringU = new Uint32Array(ring);
  const m = memory();
  const mem = new Uint32Array(m.buffer);
  const meter = makeMeter();
  const here = { held: false };
  const { submit, wait } = gpuNttFlightImports(ring, () => m, "cpu", meter, here);
  assert.equal(wait(DATA), -2, "nothing in flight is a refusal");
  const { scalarsAt, basesAt } = slots(N, 1, false);
  const a = agent(ring, "ok");
  try {
    await next(a);
    const seq = Atomics.load(words, IDX_SEQ);
    assert.equal(submit(DATA, N, OMEGA, TWIST, LO), 0);
    assert.equal(Atomics.load(words, IDX_SEQ), seq + 1);
    assert.deepEqual([IDX_STATE, IDX_LOCK, IDX_N, IDX_JOBS, IDX_OP, IDX_OFFSET].map((i) => Atomics.load(words, i)), [1, 1, N, 1, OP_NTT, LO], "posted, held, pnpw_gpu_ntt's header");
    assert.equal(here.held, true, "the instance knows it holds the ring");
    assert.deepEqual([...ringU.subarray(scalarsAt, scalarsAt + N * 8)], [...mem.subarray(DATA / 4, DATA / 4 + N * 8)], "the elements in the scalars slot");
    assert.deepEqual([...ringU.subarray(basesAt, basesAt + 8)], [...mem.subarray(OMEGA / 4, OMEGA / 4 + 8)], "the root first in the bases slot");
    assert.deepEqual([...ringU.subarray(basesAt + 8, basesAt + 8 + TWIST_WORDS)], [...mem.subarray(TWIST / 4, TWIST / 4 + TWIST_WORDS)], "the twist's tables after it");
    const s2 = Atomics.load(words, IDX_SEQ);
    assert.equal(submit(DATA, N, OMEGA, TWIST, LO), -2, "one flight at a time");
    assert.equal(Atomics.load(words, IDX_SEQ), s2, "and the ring untouched");
    // The caller's memory is its own while the transform flies.
    mem.fill(5, DATA / 4, DATA / 4 + N * 8);
    mem[DATA / 4 + N * 8] = 99;
    a.postMessage("go");
    await next(a);
    assert.equal(wait(DATA), 0);
    assert.equal(Atomics.load(words, IDX_LOCK), 0, "the ring is free");
    assert.equal(here.held, false);
    assert.deepEqual([...mem.subarray(DATA / 4, DATA / 4 + N * 8)], new Array(N * 8).fill(77), "the answer over the elements");
    assert.equal(mem[DATA / 4 + N * 8], 99, "and nothing past them");
    assert.equal(wait(DATA), -2, "the flight was collected");
    assert.equal(readMeter(meter).nttCalls, 1, "a flight is one call");
  } finally { await a.terminate(); }
});

test("an ntt flight the agent refuses leaves the elements and frees the ring; a wait on other elements is refused", async () => {
  const ring = makeRing(1);
  const words = new Int32Array(ring);
  for (const [answer, at, want] of [["fail", DATA, -2], ["ok", DATA + 256, -2]]) {
    const m = memory();
    const mem = new Uint32Array(m.buffer);
    const before = mem.slice(0, 512);
    const here = { held: false };
    const { submit, wait } = gpuNttFlightImports(ring, () => m, "wait", null, here);
    Atomics.store(words, IDX_STATE, 0);
    const a = agent(ring, answer);
    try {
      await next(a);
      assert.equal(submit(DATA, N, OMEGA), 0);
      a.postMessage("go");
      await next(a);
      assert.equal(wait(at), want);
      if (answer === "fail") assert.equal(Atomics.load(words, IDX_STATUS), -2);
      assert.deepEqual(mem.slice(0, 512), before, "the module's memory as it was");
      assert.equal(Atomics.load(words, IDX_LOCK), 0, "the ring is free: the agent answered");
      assert.equal(here.held, false);
    } finally { await a.terminate(); }
  }
});

test("an ntt flight's refusals at the submit: a ring held by another, poisoned, too small, absent", () => {
  const ring = makeRing(1);
  const words = new Int32Array(ring);
  const m = memory();
  const meter = makeMeter();
  const { submit } = gpuNttFlightImports(ring, () => m, "cpu", meter);
  Atomics.store(words, IDX_LOCK, 1);
  assert.equal(submit(DATA, N, OMEGA), -4);
  assert.equal(readMeter(meter).nttBusy, 1);
  Atomics.store(words, IDX_LOCK, 2);
  assert.equal(submit(DATA, N, OMEGA), -3);
  Atomics.store(words, IDX_LOCK, 0);
  assert.equal(submit(DATA, 64, OMEGA), -2, "64 elements do not fit a ring sized for one point");
  assert.equal(readMeter(meter).nttRefused, 1);
  assert.equal(Atomics.load(words, IDX_LOCK), 0);
  const none = gpuNttFlightImports(null, () => m);
  assert.equal(none.submit(DATA, N, OMEGA), -1);
  assert.equal(none.wait(DATA), -1);
  assert.throws(() => gpuNttFlightImports(ring, () => m, "cp"), /unknown GPU busy policy/);
});

// The one-call import's timeout, on the flight's halves (a short one passed
// in): an agent that never answers leaves the ring poisoned, not free.
test("an ntt flight the agent never answers times out at the wait and poisons the ring; the next submit answers GPU_TIMED_OUT", () => {
  const ring = makeRing(1);
  const words = new Int32Array(ring);
  const m = memory();
  const mem = new Uint32Array(m.buffer);
  const before = mem.slice(0, 512);
  const meter = makeMeter();
  const here = { held: false };
  const { submit, wait } = gpuNttFlightImports(ring, () => m, "wait", meter, here, 50);
  assert.equal(submit(DATA, N, OMEGA, TWIST, LO), 0);
  assert.equal(here.held, true);
  const t0 = Date.now();
  assert.equal(wait(DATA), -3, "no answer: timed out");
  assert.ok(Date.now() - t0 < 5000, "at the timeout passed, not GPU_TIMEOUT_MS");
  assert.equal(Atomics.load(words, IDX_LOCK), 2, "poisoned: the agent may still write the request's result");
  assert.equal(here.held, false, "the instance holds nothing");
  assert.deepEqual(mem.slice(0, 512), before, "the module's memory as it was");
  assert.equal(wait(DATA), -2, "the flight was collected");
  const seq = Atomics.load(words, IDX_SEQ);
  assert.equal(submit(DATA, N, OMEGA), -3, "a poisoned ring refuses the next submit");
  assert.equal(Atomics.load(words, IDX_SEQ), seq, "and is not touched");
  assert.equal(readMeter(meter).nttCalls, 1, "the flight that timed out is one call");
  // A ring another instance holds, under "wait": the submit gives up at
  // its timeout and leaves that lock alone.
  const busyRing = makeRing(1);
  const busyWords = new Int32Array(busyRing);
  Atomics.store(busyWords, IDX_LOCK, 1);
  const other = gpuNttFlightImports(busyRing, () => m, "wait", null, null, 50);
  assert.equal(other.submit(DATA, N, OMEGA), -3);
  assert.equal(Atomics.load(busyWords, IDX_LOCK), 1, "another's lock as it was");
});

// The skeptic's case: a request made by the thread whose own transform holds
// the ring must not wait on itself (60 s, then the bridge given up) — every
// import of the instance answers GPU_BUSY at once, touches nothing, and the
// flight still lands. Under the "wait" policy, where a wait would happen.
test("a request on the instance whose transform is in flight answers GPU_BUSY at once and the flight still lands", async () => {
  const ring = makeRing(1);
  const words = new Int32Array(ring);
  const m = memory();
  const mem = new Uint32Array(m.buffer);
  const meter = makeMeter();
  const imports = gpuHostImports(ring, () => m, "wait", "wait", meter);
  const a = agent(ring, "ok");
  try {
    await next(a);
    assert.equal(imports.pnpw_gpu_ntt_submit(DATA, N, OMEGA, TWIST, LO), 0);
    const seq = Atomics.load(words, IDX_SEQ);
    const t0 = Date.now();
    assert.equal(imports.pnpw_gpu_ntt(DATA, N, OMEGA, TWIST, LO), -4, "the one-call transform");
    assert.equal(imports.pnpw_gpu_msm(0, 32, 1, 256), -4, "an MSM");
    assert.equal(imports.pnpw_gpu_msm_many(0, 32, 1, 2, 256), -4, "an MSM of two jobs");
    assert.equal(imports.pnpw_gpu_msm_submit(0, 32, 1), -4, "an MSM flight");
    assert.equal(imports.pnpw_gpu_window_submit(2048, 2048, 2048, 2048, 2048), -4, "a window piece");
    assert.equal(imports.pnpw_gpu_ntt_submit(DATA, N, OMEGA), -2, "a second transform flight");
    assert.ok(Date.now() - t0 < 1000, "none of them waited");
    assert.equal(Atomics.load(words, IDX_SEQ), seq, "none of them touched the ring");
    assert.equal(Atomics.load(words, IDX_LOCK), 1, "the flight still holds it");
    assert.equal(readMeter(meter).nttBusy, 1, "the transform counted busy");
    a.postMessage("go");
    await next(a);
    assert.equal(imports.pnpw_gpu_ntt_wait(DATA), 0, "the flight lands");
    assert.deepEqual([...mem.subarray(DATA / 4, DATA / 4 + N * 8)], new Array(N * 8).fill(77));
    assert.equal(Atomics.load(words, IDX_LOCK), 0);
  } finally { await a.terminate(); }
  // The ring free again, the instance's requests go to it as before: the
  // busy policy "wait" is not short-circuited when nothing is in flight.
  Atomics.store(words, IDX_STATE, 0);
  const b = agent(ring, "ok");
  try {
    await next(b);
    b.postMessage("go");
    assert.equal(imports.pnpw_gpu_ntt(DATA, N, OMEGA), 0, "a one-call transform after the flight");
  } finally { await b.terminate(); }
  // Another instance's import sees only the lock, as before.
  Atomics.store(words, IDX_LOCK, 1);
  assert.equal(gpuNttImport(ring, () => m, "cpu")(DATA, N, OMEGA), -4);
  Atomics.store(words, IDX_LOCK, 0);
});

// The same for an MSM in flight. Its flight took the ring between its two
// halves and did not say so: a
// request of its own thread — a transform, a table's registration, a window
// piece — would have waited the whole timeout on a lock that thread holds,
// and the bridge would then have given the agent up. Nothing in a proof
// makes such a request today; a batch of transforms or a second lane would.
test("a request on the instance whose MSM is in flight answers GPU_BUSY at once and the flight still lands", async () => {
  const ring = makeRing(1);
  const words = new Int32Array(ring);
  const m = memory();
  const mem = new Uint32Array(m.buffer);
  const meter = makeMeter();
  const imports = gpuHostImports(ring, () => m, "wait", "wait", meter);
  const OUT = 256; // a byte offset no other region of `memory()` uses
  const a = new Worker(`
    const { workerData: { ring, at }, parentPort } = require('node:worker_threads');
    const w = new Int32Array(ring);
    parentPort.postMessage('ready');
    parentPort.once('message', () => {
      while (Atomics.load(w, 0) !== 1) Atomics.wait(w, 0, 0);
      w.fill(77, at, at + 36);
      Atomics.store(w, 0, 3);
      Atomics.notify(w, 0);
      parentPort.postMessage('answered');
    });
  `, { eval: true, workerData: { ring, at: slots(1, 1, true).resultAt } });
  try {
    await next(a);
    assert.equal(imports.pnpw_gpu_msm_submit(0, 32, 1), 0);
    const seq = Atomics.load(words, IDX_SEQ);
    const t0 = Date.now();
    assert.equal(imports.pnpw_gpu_ntt(DATA, N, OMEGA, TWIST, LO), -4, "a one-call transform");
    assert.equal(imports.pnpw_gpu_ntt_submit(DATA, N, OMEGA), -4, "a transform flight");
    assert.equal(imports.pnpw_gpu_msm(0, 32, 1, OUT), -4, "a one-call MSM");
    assert.equal(imports.pnpw_gpu_msm_many(0, 32, 1, 2, OUT), -4, "an MSM of two jobs");
    assert.equal(imports.pnpw_gpu_register(32, 1, OUT), -4, "a table's registration");
    assert.equal(imports.pnpw_gpu_window_submit(2048, 2048, 2048, 2048, 2048), -4, "a window piece");
    assert.equal(imports.pnpw_gpu_msm_submit(0, 32, 1), -2, "a second MSM flight");
    assert.ok(Date.now() - t0 < 1000, "none of them waited");
    assert.equal(Atomics.load(words, IDX_SEQ), seq, "none of them touched the ring");
    assert.equal(Atomics.load(words, IDX_LOCK), 1, "the flight still holds it");
    assert.equal(readMeter(meter).nttBusy, 2, "the transforms counted busy");
    a.postMessage("go");
    await next(a);
    assert.equal(imports.pnpw_gpu_msm_wait(OUT), 0, "the flight lands");
    assert.deepEqual([...mem.subarray(OUT / 4, OUT / 4 + 36)], new Array(36).fill(77), "its answer where the module asked");
    assert.equal(Atomics.load(words, IDX_LOCK), 0);
  } finally { await a.terminate(); }
  // The ring free again, the instance's requests go to it as before.
  Atomics.store(words, IDX_STATE, 0);
  const b = agent(ring, "ok");
  try {
    await next(b);
    b.postMessage("go");
    assert.equal(imports.pnpw_gpu_ntt(DATA, N, OMEGA), 0, "a one-call transform after the flight");
  } finally { await b.terminate(); }
});

// A proving call that traps between the two halves never makes its wait
// (`Pnp`'s `#cancellable` calls `abandonRing`): the flight lands or times
// out, and the ring is given back or poisoned — never left this thread's.
test("a flight abandoned gives the ring back once the agent has answered, and poisons it when it does not", async () => {
  // The transform's flight, answered.
  const ring = makeRing(1);
  const words = new Int32Array(ring);
  const m = memory();
  const mem = new Uint32Array(m.buffer);
  const before = mem.slice(0, 512);
  const here = { held: false };
  const ntt = gpuNttFlightImports(ring, () => m, "wait", null, here);
  ntt.abandon();
  assert.equal(Atomics.load(words, IDX_LOCK), 0, "nothing in flight: nothing done");
  const a = agent(ring, "ok");
  try {
    await next(a);
    assert.equal(ntt.submit(DATA, N, OMEGA), 0);
    assert.deepEqual([Atomics.load(words, IDX_LOCK), here.held], [1, true]);
    a.postMessage("go");
    ntt.abandon();
    assert.deepEqual([Atomics.load(words, IDX_LOCK), here.held], [0, false], "answered: the ring is free");
    assert.equal(Atomics.load(words, IDX_STATE), 3, "it waited for the answer");
    assert.deepEqual(mem.slice(0, 512), before, "the answer is not landed: the call is gone");
    assert.equal(ntt.wait(DATA), -2, "the flight is forgotten");
  } finally { await a.terminate(); }
  // Never answered: poisoned at the timeout passed.
  for (const make of [
    (r, h) => { const f = gpuNttFlightImports(r, () => m, "wait", null, h, 50); return [f, () => f.submit(DATA, N, OMEGA)]; },
    (r, h) => { const f = gpuMsmFlightImports(r, () => m, "wait", null, h, 50); return [f, () => f.submit(0, 32, 1)]; },
  ]) {
    const silent = makeRing(1);
    const w = new Int32Array(silent);
    const h = { held: false };
    const [flight, submit] = make(silent, h);
    assert.equal(submit(), 0);
    const t0 = Date.now();
    flight.abandon();
    assert.ok(Date.now() - t0 < 5000, "at the timeout passed, not GPU_TIMEOUT_MS");
    assert.equal(Atomics.load(w, IDX_LOCK), 2, "no answer: the agent may still write the ring");
    assert.equal(h.held, false);
    flight.abandon();
    assert.equal(Atomics.load(w, IDX_LOCK), 2, "once");
  }
  // The MSM's flight, answered; and the loader's one hook over the three.
  Atomics.store(words, IDX_STATE, 0);
  const msm = gpuMsmFlightImports(ring, () => m, "wait");
  const b = agent(ring, "ok");
  try {
    await next(b);
    assert.equal(msm.submit(0, 32, 1), 0);
    assert.equal(Atomics.load(words, IDX_LOCK), 1);
    b.postMessage("go");
    msm.abandon();
    assert.equal(Atomics.load(words, IDX_LOCK), 0);
    assert.equal(msm.wait(256), -2, "the flight is forgotten");
  } finally { await b.terminate(); }
  Atomics.store(words, IDX_STATE, 0);
  const imports = gpuHostImports(ring, () => m, "wait");
  const c = agent(ring, "ok");
  try {
    await next(c);
    assert.equal(imports.pnpw_gpu_ntt_submit(DATA, N, OMEGA), 0);
    assert.equal(imports.pnpw_gpu_msm(0, 32, 1, 256), -4, "held by this instance");
    c.postMessage("go");
    imports.abandonRing();
    assert.equal(Atomics.load(words, IDX_LOCK), 0, "the transform's flight abandoned through the hook");
    imports.abandonRing();
    assert.equal(Atomics.load(words, IDX_LOCK), 0);
  } finally { await c.terminate(); }
});
