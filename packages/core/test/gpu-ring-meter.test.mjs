// The meter's ring copy words: the requesting thread's own copies of a
// request into the ring at its submit and of the answer out at its wait,
// by kind (MSM, transform, window piece), in both the one-call imports and
// the flights. A stand-in agent on a worker answers every request at once;
// the test's clock advances a quarter of a millisecond a reading, so each
// copy spans exactly one quarter and the words are exact.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Worker } from "node:worker_threads";
import { gpuMsmImport, gpuMsmFlightImports, gpuNttImport, gpuNttFlightImports, gpuWindowImports } from "@cardananium/prover-core";
import {
  makeMeter, readMeter, windowSlots, METER_WORDS, IDX_STATE, IDX_SEQ, IDX_OP, IDX_WIN_DONE, OP_WINDOW, REQUEST, DONE, TAKEN,
  METER_MSM_RING_IN_MS, METER_MSM_RING_OUT_MS, METER_NTT_RING_IN_MS, METER_NTT_RING_OUT_MS, METER_WIN_RING_IN_MS, METER_WIN_RING_OUT_MS,
} from "@cardananium/prover-core/ring";

const ROWS = 4;

// DONE for an MSM or a transform; a window piece TAKEN and complete at once.
const AGENT = `
  const { workerData: { ring, stop, k }, parentPort } = require('node:worker_threads');
  const w = new Int32Array(ring), s = new Int32Array(stop);
  parentPort.postMessage('ready');
  while (Atomics.load(s, 0) === 0) {
    if (Atomics.load(w, k.IDX_STATE) !== k.REQUEST) { Atomics.wait(w, k.IDX_STATE, Atomics.load(w, k.IDX_STATE), 1); continue; }
    if (Atomics.load(w, k.IDX_OP) === k.OP_WINDOW) {
      const seq = Atomics.load(w, k.IDX_SEQ);
      Atomics.store(w, k.IDX_STATE, k.TAKEN);
      Atomics.notify(w, k.IDX_STATE);
      Atomics.store(w, k.IDX_WIN_DONE, seq);
      Atomics.notify(w, k.IDX_WIN_DONE);
    } else {
      Atomics.store(w, k.IDX_STATE, k.DONE);
      Atomics.notify(w, k.IDX_STATE);
    }
  }
`;

async function setup() {
  const ring = new SharedArrayBuffer(4096 * 4);
  const stop = new SharedArrayBuffer(4);
  const memory = new WebAssembly.Memory({ initial: 1 });
  const k = { IDX_STATE, IDX_SEQ, IDX_OP, IDX_WIN_DONE, OP_WINDOW, REQUEST, DONE, TAKEN };
  const agent = new Worker(AGENT, { eval: true, workerData: { ring, stop, k } });
  await new Promise((resolve, reject) => { agent.once("message", resolve); agent.once("error", reject); });
  return { ring, memory, end: async () => { Atomics.store(new Int32Array(stop), 0, 1); await agent.terminate(); } };
}

// One window piece of ROWS rows over one band (the tail test's), its inputs
// in `memory`: the submit's arguments and where its output is in the ring.
function piece(memory) {
  const m = new Uint32Array(memory.buffer);
  const shape = [1, 1, 0, 1, ROWS, ROWS, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
  const { bandsAt, shapeAt } = windowSlots(shape);
  shape[11] = bandsAt + ROWS * 8 - shapeAt;
  m.set(shape, 0);
  m.set([1024], 192 / 4);
  m.set([2048, 2176, 2304, 2432], 256 / 4);
  return { args: [0, 64, 128, 192, 256], outWords: shape[11] };
}

// Every kind four times in each import, one copy in and one out a request.
function requests(ring, memory, meter) {
  const getMem = () => memory;
  const msm = gpuMsmImport(ring, getMem, "wait", meter);
  const msmFlight = gpuMsmFlightImports(ring, getMem, "wait", meter);
  const ntt = gpuNttImport(ring, getMem, "wait", meter);
  const nttFlight = gpuNttFlightImports(ring, getMem, "wait", meter);
  const win = gpuWindowImports(ring, getMem, meter);
  const { args, outWords } = piece(memory);
  const seen = [];
  const after = () => seen.push(meter ? readMeter(meter) : null);
  for (let i = 0; i < 4; i++) { assert.equal(msm(4096, 4608, 1, 8192), 0); after(); }
  for (let i = 0; i < 4; i++) { assert.equal(msmFlight.submit(4096, 4608, 1), 0); assert.equal(msmFlight.wait(8192), 0); }
  for (let i = 0; i < 4; i++) assert.equal(ntt(4096, 4, 4608), 0);
  for (let i = 0; i < 4; i++) { assert.equal(nttFlight.submit(4096, 4, 4608), 0); assert.equal(nttFlight.wait(4096), 0); }
  for (let i = 0; i < 4; i++) {
    const seq = win.submit(...args);
    assert.ok(seq > 0, `window piece ${seq}`);
    assert.equal(win.wait(seq, outWords, ROWS, 8192, 1), 0);
  }
  return seen;
}

// A clock that advances `tick` ms a reading, counting the readings.
function fakeClock(tick) {
  let now = 0;
  const clock = { reads: 0 };
  performance.now = () => { clock.reads++; return (now += tick); };
  return clock;
}

test("the ring copy words: a copy in at each submit and out at each wait, by kind, the fractions carried", async () => {
  const words = [METER_MSM_RING_IN_MS, METER_MSM_RING_OUT_MS, METER_NTT_RING_IN_MS, METER_NTT_RING_OUT_MS, METER_WIN_RING_IN_MS, METER_WIN_RING_OUT_MS];
  assert.equal(new Set(words).size, words.length, "six words of their own");
  assert.ok(words.every((w) => w < METER_WORDS), "inside the meter");
  const { ring, memory, end } = await setup();
  const meter = makeMeter();
  fakeClock(0.25);
  try {
    const seen = requests(ring, memory, meter);
    // The one-call MSM: three quarters carried, the fourth makes the word's
    // first millisecond.
    assert.deepEqual(seen.map((m) => [m.msmRingInMs, m.msmRingOutMs]), [[0, 0], [0, 0], [0, 0], [1, 1]]);
    const m = readMeter(meter);
    // Each import carries its own fractions: four one-call MSMs and four
    // flights are one millisecond each.
    assert.deepEqual(
      [m.msmRingInMs, m.msmRingOutMs, m.nttRingInMs, m.nttRingOutMs, m.winRingInMs, m.winRingOutMs],
      [2, 2, 2, 2, 1, 1],
      JSON.stringify(m),
    );
    assert.deepEqual([m.msmCalls, m.nttCalls, m.winCalls], [8, 8, 4], "the requests counted as before");
    // A window piece's two waits, each one reading of the clock after its
    // start: four pieces are one millisecond of each.
    assert.deepEqual([m.winTakeMs, m.winLandedMs], [1, 1], "a piece's wait to be taken and its wait to land");
    // The requests' own words carry their fractions too: a one-call MSM is
    // five readings (1.25 ms) and a flight six (1.5 ms) - 11 ms for the
    // eight, where rounding each would read 12; a one-call transform and a
    // flight are the same readings.
    assert.deepEqual([m.msmMs, m.nttMs], [11, 11], JSON.stringify(m));
    // A copy is inside its request's time.
    assert.ok(m.msmMs >= m.msmRingInMs + m.msmRingOutMs && m.nttMs >= m.nttRingInMs + m.nttRingOutMs, JSON.stringify(m));
  } finally {
    delete performance.now;
    await end();
  }
});

test("without a meter the imports read no clock", async () => {
  const { ring, memory, end } = await setup();
  const clock = fakeClock(0.25);
  try {
    requests(ring, memory, null);
    assert.equal(clock.reads, 0);
  } finally {
    delete performance.now;
    await end();
  }
});
