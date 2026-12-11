// The ring's canary script itself (dist/ring-canary.js), in a worker as the
// page starts it: it says it started, holds what it is asked for, answers
// after its hold, and refuses what is not a byte count without calling it
// the memory's. The page's side (verdicts, marker, limits) is ring.test.mjs'.
import test from "node:test";
import assert from "node:assert/strict";
import { nodeWorkerFactory } from "./node-worker.mjs";

const script = new URL("../dist/ring-canary.js", import.meta.url);

function ask(m) {
  const w = nodeWorkerFactory()(script, { type: "module", name: "pnp-ring-canary" });
  const seen = [];
  return new Promise((resolve, reject) => {
    w.onerror = (e) => { w.terminate(); reject(new Error(e.message)); };
    w.onmessage = (e) => {
      seen.push(e.data.canary);
      if (!e.data.canary.started) { w.terminate(); resolve(seen); }
    };
    w.postMessage(m);
  });
}

test("the canary holds what it is asked for, for its hold, and answers after it", async () => {
  const t0 = Date.now();
  const [started, done] = await ask({ cmd: "canary", bytes: 300 * 1048576 + 5, holdMs: 200 });
  assert.deepEqual(started, { started: true });
  assert.equal(done.ok, true);
  assert.equal(done.heldBytes, 300 * 1048576 + 5);
  assert.equal(done.check, 2, "two pieces, each written");
  assert.ok(done.holdMs >= 190, `held ${done.holdMs} ms`);
  assert.ok(Date.now() - t0 >= 200);
});

test("nothing to hold: answered at once; a count that is not one: refused, not the memory's", async () => {
  const [, zero] = await ask({ cmd: "canary", bytes: 0, holdMs: 0 });
  assert.deepEqual({ ok: zero.ok, heldBytes: zero.heldBytes }, { ok: true, heldBytes: 0 });
  for (const bytes of [Infinity, -1, NaN]) {
    const [only] = await ask({ cmd: "canary", bytes, holdMs: 0 });
    assert.deepEqual({ ok: only.ok, memory: only.memory }, { ok: false, memory: false }, String(bytes));
  }
});
