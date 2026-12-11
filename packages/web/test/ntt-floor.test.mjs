// `unstable.gpuNttMinLogN`'s three forms as the page hands them to the worker, and
// the device's answer coming back: no module, no device — a stand-in
// worker records each `{pnpInit}` and answers `{pnpReady}` with the caps a
// worker would. The floor rule itself is core's (`gpuNttFloor` of `@cardananium/prover-core/unstable`,
// packages/core/test/ntt-floor.test.mjs); the probe is the module's
// (pnp-wasm's lib tests).
import assert from "node:assert/strict";
import { test } from "node:test";
import { Prover } from "@cardananium/prover-web";

/** A worker that answers every init at once with `caps(init)` merged over a plain worker's caps, and every job with an empty result. */
function standInWorker(caps = () => ({})) {
  const inits = [];
  const workers = [];
  const factory = () => {
    const w = {
      onmessage: null, onerror: null, onmessageerror: null,
      terminated: false,
      terminate() { w.terminated = true; },
      postMessage(m) {
        // The GPU agent (`gpu: true`): a device, at once.
        if (m?.cmd === "attach") queueMicrotask(() => w.onmessage?.({ data: { ready: true, gpu: true, device: "stand-in" } }));
        if (m?.pnpTx) queueMicrotask(() => w.onmessage?.({ data: { pnpDone: true, id: m.pnpTx.id, ok: true, op: m.pnpTx.op, result: {} } }));
        if (!m?.pnpInit) return;
        inits.push({ ...m.pnpInit }); // a copy, as a real worker gets one
        const ready = {
          abi: 7, tx: true, moduleBytes: 0, compiled: "worker", ledger: null, ledgerReason: "none", maxPages: m.pnpInit.maxPages,
          threads: 1, threadsReason: null, gpu: false, ntt: false, cancelCell: false, storeKind: "opfs", attached: null, artefacts: null,
          ...caps(m.pnpInit),
        };
        queueMicrotask(() => w.onmessage?.({ data: { pnpReady: ready } }));
      },
    };
    workers.push(w);
    return w;
  };
  return { factory, inits, workers };
}

const create = (worker, extra = {}) => Prover.create({ network: "testnet-02", worker: worker.factory, fetch: false, compile: "worker", ledger: false, ...extra });

test('unstable.gpuNttMinLogN: absent is "auto", a number and "auto" go as given', async () => {
  for (const [given, sent] of [[undefined, "auto"], ["auto", "auto"], [15, 15], [0, 0]]) {
    const w = standInWorker();
    const prover = await create(w, given === undefined ? {} : { unstable: { gpuNttMinLogN: given } });
    try {
      assert.equal(w.inits.length, 1);
      assert.equal(w.inits[0].gpuNttMinLogN, sent, `given ${given}`);
      assert.equal(prover.caps.gpu.nttFloor, null, "no floor asked of a worker without a device");
    } finally {
      prover.close();
    }
  }
});

test("unstable.gpuNttProbe goes to the worker as given, and stays absent when it is not", async () => {
  for (const given of [undefined, { kept: 2, tie: "device" }, { tie: "pool" }]) {
    const w = standInWorker();
    const prover = await create(w, given === undefined ? {} : { unstable: { gpuNttProbe: given } });
    try {
      assert.deepEqual(w.inits[0].gpuNttProbe, given, JSON.stringify(given));
      // A worker respawned after a death is given the knobs again.
      w.workers[0].onerror({ message: "gone" });
      await prover.checkTransaction(new Uint8Array([1]));
      assert.equal(w.inits.length, 2);
      assert.deepEqual(w.inits[1].gpuNttProbe, given, `respawned, ${JSON.stringify(given)}`);
    } finally {
      prover.close();
    }
  }
});

test("the device's floor lands in caps.gpu.nttFloor, and a fresh worker is given it as a number", async () => {
  // Every round with its runs, as the module's probe reports them.
  const floor = {
    floor: 13, reason: "the device won at 2^13..2^15", asked: { kept: 2, tie: "device" },
    probes: [{
      logN: 15, round: 1, n: 32768, gpuMs: 1.1, cpuMs: 2.6, answered: true, agrees: true, kept: 2,
      gpuRuns: [1.0, 1.2, 1.1, 1.1], cpuRuns: [2.5, 2.7, 2.6, 2.6], gpuFirstMs: [1.7, 1.6], cpuFirstMs: [2.6, 2.7],
    }],
  };
  const w = standInWorker((init) => (init.gpuNttMinLogN === "auto" ? { gpu: true, ntt: true, nttFloor: floor } : { gpu: true, ntt: true }));
  const prover = await create(w);
  try {
    assert.deepEqual(prover.caps.gpu.nttFloor, floor);
    assert.equal(prover.caps.gpu.ntt, true);
    // The next worker (here after a death) installs the answer without
    // asking again: its init carries the number.
    w.workers[0].onerror({ message: "gone" });
    await prover.checkTransaction(new Uint8Array([1]));
    assert.deepEqual(w.inits.map((i) => i.gpuNttMinLogN), ["auto", 13]);
    assert.deepEqual(prover.caps.gpu.nttFloor, floor, "the caps keep the answer the probe gave");
  } finally {
    prover.close();
  }
});

test("an agent the transform probe found gone is let go, and caps say why", async () => {
  const floor = { floor: 16, reason: "the agent did not take the transform of 2^15", probes: [{ logN: 15, n: 32768, gpuMs: 0, cpuMs: 0, answered: false, agrees: false }] };
  const w = standInWorker(() => ({ gpu: false, ntt: false, nttFloor: floor }));
  const prover = await create(w, { gpu: true });
  try {
    const agent = w.workers[0]; // started before the prover's worker
    assert.equal(prover.caps.gpu.ring, true, "the agent started");
    assert.equal(prover.caps.gpu.installed, false);
    assert.equal(prover.caps.gpu.reason, "transform probe: the agent did not take the transform of 2^15");
    assert.equal(agent.terminated, true, "the agent is let go");
    assert.deepEqual(prover.caps.gpu.nttFloor, floor);
  } finally {
    prover.close();
  }
});

test("a transform probe the agent refused without going leaves the device kept", async () => {
  const floor = { floor: 16, reason: "the agent did not take the transform of 2^15", probes: [{ logN: 15, n: 32768, gpuMs: 0, cpuMs: 0, answered: false, agrees: false }] };
  const w = standInWorker(() => ({ gpu: true, ntt: true, nttFloor: floor }));
  const prover = await create(w, { gpu: true });
  try {
    assert.equal(prover.caps.gpu.installed, true);
    assert.equal(prover.caps.gpu.reason, null);
    assert.equal(w.workers[0].terminated, false, "the agent stays");
  } finally {
    prover.close();
  }
});

// -- the lists' floor (`gpuNttListMinLogN`): the size from which a class's
// lists go to the device in batches below the transforms' floor.

test("unstable.gpuNttListMinLogN: absent is the device's answer, null is none, and it goes as given", async () => {
  for (const [options, sent] of [
    [{}, "auto"],
    [{ gpuNttMinLogN: "auto" }, "auto"],
    [{ gpuNttMinLogN: 15 }, "auto"],
    [{ gpuNttListMinLogN: undefined }, "auto"],
    [{ gpuNttListMinLogN: "auto" }, "auto"],
    [{ gpuNttMinLogN: 15, gpuNttListMinLogN: "auto" }, "auto"],
    [{ gpuNttMinLogN: 15, gpuNttListMinLogN: 13 }, 13],
    [{ gpuNttListMinLogN: null }, null],
    [{ gpuNttListMinLogN: 14 }, 14],
  ]) {
    const w = standInWorker();
    const prover = await create(w, { unstable: options });
    try {
      assert.equal(w.inits[0].gpuNttListMinLogN, sent, JSON.stringify(options));
      assert.equal(prover.caps.gpu.nttListFloor, null, "nothing asked of a worker without a device");
      assert.equal(prover.caps.gpu.nttListMin, null);
    } finally {
      prover.close();
    }
  }
});

test("the device's answer for lists lands in caps.gpu, and a fresh worker is given it as a number — or none", async () => {
  const floor = { floor: 15, reason: "the device won at 2^15", asked: { kept: 0, tie: "device" }, probes: [] };
  const listFloor = {
    floor: 13, reason: "a batch won at 2^13..2^14", asked: { kept: 0, tie: "device", below: 15 },
    probes: [{ logN: 14, round: 1, n: 16384, gpuMs: 0.25, cpuMs: 0.9, answered: true, agrees: true, batch: 7 }, { logN: 13, round: 1, n: 8192, gpuMs: 0.12, cpuMs: 0.6, answered: true, agrees: true, batch: 11 }],
  };
  // The first worker probes; one given numbers installs them.
  let w = standInWorker((init) => (init.gpuNttListMinLogN === "auto"
    ? { gpu: true, ntt: true, nttMany: true, nttFloor: floor, nttListFloor: listFloor, nttListMin: 13 }
    : { gpu: true, ntt: true, nttMany: true, nttListMin: init.gpuNttListMinLogN }));
  let prover = await create(w, { unstable: { gpuNttListMinLogN: "auto" } });
  try {
    assert.deepEqual(prover.caps.gpu.nttListFloor, listFloor);
    assert.equal(prover.caps.gpu.nttListMin, 13);
    w.workers[0].onerror({ message: "gone" });
    await prover.checkTransaction(new Uint8Array([1]));
    assert.deepEqual(w.inits.map((i) => [i.gpuNttMinLogN, i.gpuNttListMinLogN]), [["auto", "auto"], [15, 13]]);
    assert.deepEqual(prover.caps.gpu.nttListFloor, listFloor, "the caps keep the answer the probe gave");
    assert.equal(prover.caps.gpu.nttListMin, 13);
  } finally {
    prover.close();
  }

  // A device whose batches won nowhere under the floor: the answer is
  // "none", and the next worker does not ask again.
  const none = { floor: 15, reason: "a batch lost at 2^14", asked: { kept: 0, tie: "device", below: 15 }, probes: [{ logN: 14, round: 1, n: 16384, gpuMs: 1.2, cpuMs: 0.9, answered: true, agrees: true, batch: 7 }] };
  w = standInWorker((init) => (init.gpuNttListMinLogN === "auto"
    ? { gpu: true, ntt: true, nttMany: true, nttFloor: floor, nttListFloor: none, nttListMin: null }
    : { gpu: true, ntt: true, nttMany: true, nttListMin: null }));
  prover = await create(w, { unstable: { gpuNttListMinLogN: "auto" } });
  try {
    assert.deepEqual(prover.caps.gpu.nttListFloor, none);
    assert.equal(prover.caps.gpu.nttListMin, null);
    w.workers[0].onerror({ message: "gone" });
    await prover.checkTransaction(new Uint8Array([1]));
    assert.deepEqual(w.inits.map((i) => [i.gpuNttMinLogN, i.gpuNttListMinLogN]), [["auto", "auto"], [15, null]]);
  } finally {
    prover.close();
  }
});

// -- the tuning options live under `unstable`; a top-level one is refused by name.

test("the moved tuning options are refused at the top level, by name, and every one is accepted under unstable", async () => {
  const moved = {
    gpuMinPoints: 4096, gpuNttMinLogN: 15, gpuNttProbe: { kept: 2 }, gpuNttListMinLogN: null, gpuNttFlight: false, gpuNttMany: false, gpuSplit: true, gpuWindows: false, txProverKind: "resident", keyIndexForms: "both",
  };
  for (const [name, value] of Object.entries(moved)) {
    const w = standInWorker();
    await assert.rejects(create(w, { [name]: value }), (e) => e instanceof TypeError && e.message.includes(name) && /unstable/.test(e.message), name);
    assert.equal(w.inits.length, 0, `${name}: no worker was asked`);
  }
  const w = standInWorker();
  const prover = await create(w, { unstable: moved });
  try {
    const init = w.inits[0];
    for (const [name, value] of Object.entries(moved)) assert.deepEqual(init[name], value, name);
  } finally {
    prover.close();
  }
});

test("the stand's seed goes to the worker from unstable.seed only, and a top-level seed is refused", async () => {
  const w = standInWorker();
  const prover = await create(w);
  const posted = [];
  const post = w.workers[0].postMessage;
  w.workers[0].postMessage = (m) => { if (m?.pnpTx) posted.push(m.pnpTx); post(m); };
  try {
    await prover.proveTransaction(new Uint8Array([1]), { unstable: { seed: 42 } });
    await prover.proveTransaction(new Uint8Array([1]));
    assert.deepEqual(posted.map((t) => t.seed), [42, null]);
    await assert.rejects(prover.proveTransaction(new Uint8Array([1]), { seed: 42 }), (e) => e instanceof TypeError && /seed/.test(e.message) && /unstable/.test(e.message));
    assert.equal(posted.length, 2, "the refused call was not sent");
    assert.equal("interim" in prover.caps.module, false, "there is no interim provider to report");
  } finally {
    prover.close();
  }
});
