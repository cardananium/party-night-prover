// The window imports (`gpuWindowImports`) when the module leaves a window's
// last pieces with the agent (`pnpw_gpu_window_leave`): the ring's lock is
// held across the gap between the last submit and the final wait — two
// calls apart, the next window's bands read in between — `abandon()` gives
// it back when the call that would have made the final wait threw, and the
// meter's two tail words count what the gap hides and what it does not.
// A real ring, and a stand-in agent on a worker that takes each piece at
// once and lands them only when the test says, in order.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Worker } from "node:worker_threads";
import { gpuWindowImports, gpuMsmImport, gpuHostImports, Pnp, PnpCancelledError } from "@cardananium/prover-core";
import { IDX_LOCK, IDX_WIN_DONE, HEADER_WORDS, windowSlots, makeMeter, readMeter } from "@cardananium/prover-core/ring";

const ROWS = 4;

// The agent: TAKEN for every request; completes the oldest piece taken while
// fewer than ctrl[0] have completed, ctrl[1] ms after it may, writing the
// piece's sequence into its output rows; stops at ctrl[2].
const AGENT = `
  const { workerData: { ring, ctrl }, parentPort } = require('node:worker_threads');
  const w = new Int32Array(ring), u = new Uint32Array(ring), c = new Int32Array(ctrl);
  const pending = [];
  let landed = 0;
  parentPort.postMessage('ready');
  for (;;) {
    if (Atomics.load(c, 2) === 1) break;
    if (Atomics.load(w, 0) === 1) {
      const seq = Atomics.load(w, 1);
      pending.push({ seq, outAt: ${HEADER_WORDS} + u[${HEADER_WORDS} + 11], rows: u[${HEADER_WORDS} + 5] });
      Atomics.store(w, 0, 5);
      Atomics.notify(w, 0);
      continue;
    }
    if (pending.length && landed < Atomics.load(c, 0)) {
      const delay = Atomics.load(c, 1);
      if (delay) Atomics.wait(c, 3, 0, delay);
      const p = pending.shift();
      landed++;
      u.fill(p.seq, p.outAt, p.outAt + p.rows * 8);
      Atomics.store(w, ${IDX_WIN_DONE}, p.seq);
      Atomics.notify(w, ${IDX_WIN_DONE});
      continue;
    }
    Atomics.wait(w, 0, Atomics.load(w, 0), 1);
  }
`;

// One piece of ROWS rows over one band, its inputs in `memory`, its output
// in the ring's slot `slot` (0 or 1). Returns the submit's arguments.
function piece(memory, slot) {
  const m = new Uint32Array(memory.buffer);
  const shape = [1, 1, 0, 1, ROWS, ROWS, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
  const { bandsAt, shapeAt } = windowSlots(shape);
  shape[11] = bandsAt + ROWS * 8 - shapeAt + slot * ROWS * 8;
  m.set(shape, 0); // shape at byte 0
  m.set([1024], 192 / 4); // the band's pointer
  m.set([2048, 2176, 2304, 2432], 256 / 4); // the locals' pointers
  return [0, 64, 128, 192, 256];
}

async function setup() {
  const ring = new SharedArrayBuffer(4096 * 4);
  const ctrl = new SharedArrayBuffer(16);
  const memory = new WebAssembly.Memory({ initial: 1 });
  const meter = makeMeter();
  const agent = new Worker(AGENT, { eval: true, workerData: { ring, ctrl } });
  await new Promise((resolve, reject) => { agent.once("message", resolve); agent.once("error", reject); });
  const c = new Int32Array(ctrl);
  const stop = async () => { Atomics.store(c, 2, 1); await agent.terminate(); };
  return { ring, words: new Int32Array(ring), memory, meter, imports: gpuWindowImports(ring, () => memory, meter), land: (n, delay = 0) => { Atomics.store(c, 1, delay); Atomics.store(c, 0, n); }, stop };
}

const out = (memory, at) => [...new Uint32Array(memory.buffer, at, ROWS * 8)];
const spin = (ms) => { const t = performance.now(); while (performance.now() - t < ms); };

test("a window left: the ring stays locked across the gap, and the final wait lands both pieces and frees it", async () => {
  const { ring, words, memory, meter, imports, land, stop } = await setup();
  try {
    const s1 = imports.submit(...piece(memory, 0));
    const s2 = imports.submit(...piece(memory, 1));
    assert.ok(s1 > 0 && s2 === s1 + 1, `sequences ${s1} ${s2}`);
    const { bandsAt, shapeAt } = windowSlots([1, 1, 0, 1, ROWS, ROWS]);
    const slot0 = bandsAt + ROWS * 8 - shapeAt;
    // The gap: both pieces taken, none waited for; another request finds
    // the ring taken.
    assert.equal(Atomics.load(words, IDX_LOCK), 1);
    assert.equal(gpuMsmImport(ring, () => memory, "cpu")(0, 32, 1, 512), -4, "a request in the gap finds the ring busy");
    land(2);
    spin(30);
    assert.equal(imports.wait(s1, slot0, ROWS, 4096, 0), 0);
    assert.equal(Atomics.load(words, IDX_LOCK), 1, "held until the last wait");
    assert.equal(imports.wait(s2, slot0 + ROWS * 8, ROWS, 4096 + ROWS * 32, 1), 0);
    assert.equal(Atomics.load(words, IDX_LOCK), 0, "the last wait frees the ring");
    assert.deepEqual(out(memory, 4096), new Array(ROWS * 8).fill(s1));
    assert.deepEqual(out(memory, 4096 + ROWS * 32), new Array(ROWS * 8).fill(s2));
    // The tail: from the last submit to the final wait, the 30 ms gap in
    // it; the final wait alone found its piece complete.
    const m = readMeter(meter);
    assert.ok(m.winTailMs >= 29, `winTailMs ${m.winTailMs}`);
    assert.ok(m.winLastMs <= m.winTailMs, `winLastMs ${m.winLastMs}`);
  } finally { await stop(); }
});

test("the final wait alone: a piece that lands late counts in both tail words", async () => {
  const { memory, meter, imports, land, stop } = await setup();
  try {
    const s1 = imports.submit(...piece(memory, 0));
    const { bandsAt, shapeAt } = windowSlots([1, 1, 0, 1, ROWS, ROWS]);
    land(1, 40);
    assert.equal(imports.wait(s1, bandsAt + ROWS * 8 - shapeAt, ROWS, 4096, 1), 0);
    const m = readMeter(meter);
    assert.ok(m.winLastMs >= 35, `winLastMs ${m.winLastMs}`);
    assert.ok(m.winTailMs >= m.winLastMs, `winTailMs ${m.winTailMs}`);
  } finally { await stop(); }
});

test("abandon: what is in flight lands, the ring is given back, and the next request takes it", async () => {
  const { ring, words, memory, imports, land, stop } = await setup();
  try {
    imports.abandon();
    assert.equal(Atomics.load(words, IDX_LOCK), 0, "nothing held: a no-op");
    const s1 = imports.submit(...piece(memory, 0));
    imports.submit(...piece(memory, 1));
    assert.equal(Atomics.load(words, IDX_LOCK), 1);
    // The proving call threw in the gap: the loader abandons.
    land(2);
    imports.abandon();
    assert.equal(Atomics.load(words, IDX_LOCK), 0, "given back, not poisoned: both pieces landed");
    assert.equal(Atomics.load(words, IDX_WIN_DONE), s1 + 1, "the agent finished both before the ring went back");
    assert.equal(imports.wait(s1, 0, ROWS, 4096, 1), -2, "nothing is pending after an abandon");
    // The next window — this thread's or another's — takes the ring.
    const other = gpuWindowImports(ring, () => memory);
    land(3);
    const s3 = other.submit(...piece(memory, 0));
    assert.equal(s3, s1 + 2);
    assert.equal(Atomics.load(words, IDX_LOCK), 1);
    other.abandon();
    assert.equal(Atomics.load(words, IDX_LOCK), 0);
    // Held with nothing pending (between a window's waits, its last piece
    // already out): given back as it is.
    land(4);
    const s4 = imports.submit(...piece(memory, 0));
    const { bandsAt, shapeAt } = windowSlots([1, 1, 0, 1, ROWS, ROWS]);
    assert.equal(imports.wait(s4, bandsAt + ROWS * 8 - shapeAt, ROWS, 4096, 0), 0);
    assert.equal(Atomics.load(words, IDX_LOCK), 1);
    imports.abandon();
    assert.equal(Atomics.load(words, IDX_LOCK), 0);
  } finally { await stop(); }
});

test("no ring: abandon is a no-op beside the imports that answer UNAVAILABLE", () => {
  const none = gpuWindowImports(null, () => null);
  assert.equal(none.submit(0, 0, 0, 0, 0), -1);
  none.abandon();
});

// `load` keeps the window imports' `abandon` from the set it spreads into
// `pnpw_host`, where it must not appear: not an import of the module.
test("the host imports carry abandon for the loader, not for the module", () => {
  const imports = gpuHostImports(new SharedArrayBuffer(4096), () => null, "wait");
  assert.equal(typeof imports.abandonRing, "function");
  assert.ok(!("abandonRing" in { ...imports }), "left out of a spread");
  assert.ok(Object.keys(imports).every((k) => k.startsWith("pnpw_gpu_")));
});

// `Pnp`'s proving calls (`#cancellable`) over a stand-in instance whose
// proving export leaves a window's two pieces with the agent through the
// host imports `load` would give it, then throws as a trap or a cancelled
// checkpoint does: `abandonRing` — set as `load` sets it — gives the ring
// back before the error leaves the call, and the next request takes it.
function leavingInstance(host, memory, order, cancel = null) {
  return {
    exports: {
      pnpw_abi_version: () => 7,
      pnpw_prove: () => {
        host.pnpw_gpu_window_submit(...piece(memory, 0));
        host.pnpw_gpu_window_submit(...piece(memory, 1));
        order.push("left");
        if (cancel) Atomics.store(cancel, 0, 1);
        throw new WebAssembly.RuntimeError("unreachable");
      },
    },
  };
}

test("a proving call that throws with a window left gives the ring back before the error leaves", async () => {
  const { ring, words, memory, land, stop } = await setup();
  try {
    for (const cancelled of [false, true]) {
      const host = gpuHostImports(ring, () => memory, "wait");
      const order = [];
      const cancel = cancelled ? new Int32Array(new SharedArrayBuffer(4)) : null;
      const pnp = new Pnp(leavingInstance(host, memory, order, cancel), null);
      pnp.cancel = cancel;
      pnp.abandonRing = () => {
        order.push(`abandon ${Atomics.load(words, IDX_LOCK)}`);
        host.abandonRing();
        order.push(`abandoned ${Atomics.load(words, IDX_LOCK)}`);
      };
      land(cancelled ? 4 : 2);
      let caught = null;
      try {
        pnp.prove({ proverKind: "resident" });
      } catch (e) {
        caught = e;
        order.push(`caught ${Atomics.load(words, IDX_LOCK)}`);
      }
      assert.deepEqual(order, ["left", "abandon 1", "abandoned 0", "caught 0"], `cancelled ${cancelled}`);
      if (cancelled) {
        assert.ok(caught instanceof PnpCancelledError && caught.reason === "cancelled", String(caught));
        assert.equal(pnp.condemned, "cancelled");
      } else {
        assert.ok(caught instanceof WebAssembly.RuntimeError, String(caught));
        assert.equal(pnp.condemned, null);
      }
      assert.equal(Atomics.load(words, IDX_WIN_DONE), cancelled ? 4 : 2, "both pieces landed before the ring went back");
    }
  } finally { await stop(); }
});

test("a proving call that returns does not abandon", () => {
  let abandoned = 0;
  const pnp = new Pnp({ exports: { pnpw_abi_version: () => 7, pnpw_prove: () => -1 } }, null);
  pnp.abandonRing = () => { abandoned++; };
  assert.throws(() => pnp.prove({ proverKind: "resident" }), /prove failed with -1/);
  assert.equal(abandoned, 0, "a call that returned made its window's last wait");
});
