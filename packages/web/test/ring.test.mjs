// The GPU ring as `Prover` sizes it: the create's for the deployed keys (2^15
// rows), and — when a transaction brings a larger circuit — a ring that holds
// that circuit's paged block, a new agent on it and a fresh worker, once; a
// registered key's size the worker finds and asks for; `gpuRing: "fixed"`
// keeps the create's. And what a fresh worker is given of what the page
// fetched. No module and no device: a stand-in worker records each
// `{pnpInit}` and `{pnpTx}`, a stand-in agent answers ready.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Prover, PnpCancelledError } from "@cardananium/prover-web";
import { browserVersion as browserTag } from "@cardananium/prover-web/unstable";
import { pagedMsmBlockRows } from "@cardananium/prover-core";

const enc = new TextEncoder();
/** A ZKIR 3 prover key's first bytes for a circuit of `k` (`midnight:prover-key[v7](ir-source[v3-generic]):`, a compact length, `k`). */
function v3Key(k) {
  const tag = enc.encode("midnight:prover-key[v7](ir-source[v3-generic]):");
  const out = new Uint8Array(tag.length + 1 + 8);
  out.set(tag);
  out[tag.length] = 8 << 2;
  out[tag.length + 1] = k;
  return out;
}
const material = (k) => ({ proverKey: v3Key(k), verifierKey: new Uint8Array([1]), irSource: new Uint8Array([2]) });

/**
 * `agentDelayMs`: how long an agent after the first takes to report ready;
 * `agentFailures`: how many agents after the first fail, `agentFail` how:
 * "error" (the worker does not load: its error event), "nogpu" (ready, no
 * device), "memory" (ready, the device refused the buffers). An agent
 * answers the liveness check unless `silent`. `answer(m, n)`, when given,
 * answers the n-th `{pnpTx}` (a done message, a promise of one, or null to
 * hold it).
 */
function standIn({ ringWantedOnce = null, agentDelayMs = 0, agentFailures = 0, agentFail = "nogpu", answer = null, prepare = null, canary = "pass", memBytes = 64 * 1048576 } = {}) {
  const inits = [], txs = [], agents = [], canaries = [];
  let asked = false, failures = agentFailures;
  const factory = (url) => {
    const w = {
      onmessage: null, onerror: null, onmessageerror: null, terminated: false, url: String(url),
      terminate() { w.terminated = true; },
      postMessage(m) {
        if (m?.cmd === "trim") return;
        if (m?.cmd === "canary") {
          // The ring's canary: "pass", "memory" (a RangeError), "die" (its worker gone once started), "unavailable" (its script did not load), "silent".
          canaries.push({ bytes: m.bytes, holdMs: m.holdMs, mark: globalThis.localStorage?.getItem?.("pnp-ring-mark:opfs:pnp-tx-") ?? null, worker: w });
          const how = typeof canary === "function" ? canary(m, canaries.length) : canary;
          if (how === "unavailable") return queueMicrotask(() => w.onerror?.({ message: "the canary's script did not load" }));
          queueMicrotask(() => w.onmessage?.({ data: { canary: { started: true } } }));
          if (how === "silent") return;
          if (how === "die") return setTimeout(() => w.onerror?.({ message: "" }), 0);
          setTimeout(() => w.onmessage?.({ data: { canary: how === "memory" ? { ok: false, memory: true, error: "RangeError: Array buffer allocation failed", heldBytes: 0 } : { ok: true, heldBytes: m.bytes } } }), 0);
          return;
        }
        if (m?.cmd === "ping") {
          w.pings = (w.pings ?? 0) + 1;
          if (!w.silent && !w.terminated) queueMicrotask(() => w.onmessage?.({ data: { pong: m.seq, lost: false } }));
          return;
        }
        if (m?.cmd === "attach") {
          w.ring = m.sab;
          w.profile = m.profile;
          w.probeBytes = m.probeBytes ?? 0;
          agents.push(w);
          const n = agents.length;
          const gpu = n === 1 || failures-- <= 0;
          setTimeout(() => {
            if (!gpu && agentFail === "error") return w.onerror?.({ message: "the agent's script did not load" });
            w.onmessage?.({ data: gpu ? { ready: true, gpu, device: `stand-in ${n}` } : { ready: true, gpu: false, device: `stand-in ${n}`, ...(agentFail === "memory" ? { reason: "the device refused 256 MiB of buffers: out of memory", memory: true } : {}) } });
          }, n === 1 ? 0 : agentDelayMs);
          return;
        }
        if (m?.pnpClose) return queueMicrotask(() => w.onmessage?.({ data: { pnpClosed: true } }));
        if (m?.pnpPrepare) {
          const done = { pnpDone: true, id: m.pnpPrepare.id, ok: true, op: "prepare", result: { locations: {} } };
          Promise.resolve(prepare ? prepare(m.pnpPrepare, w, done) : done).then((d) => d && w.onmessage?.({ data: d }));
          return;
        }
        if (m?.pnpTx && answer) {
          txs.push({ ...m.pnpTx, ring: inits.at(-1)?.ring?.byteLength ?? null, worker: w });
          const out = answer(m.pnpTx, txs.length, w);
          if (out) Promise.resolve(out).then((done) => done && w.onmessage?.({ data: done }));
          return;
        }
        if (m?.pnpTx) {
          txs.push({ ...m.pnpTx, ring: inits.at(-1)?.ring?.byteLength ?? null });
          const wanted = ringWantedOnce !== null && !asked && !m.pnpTx.ringFixed;
          if (wanted) asked = true;
          const done = wanted
            ? { pnpDone: true, id: m.pnpTx.id, ok: false, op: m.pnpTx.op, ringWanted: { k: ringWantedOnce }, error: "a larger ring" }
            : { pnpDone: true, id: m.pnpTx.id, ok: true, op: m.pnpTx.op, result: { bytes: new Uint8Array(1), len: 1 } };
          return queueMicrotask(() => w.onmessage?.({ data: done }));
        }
        if (m?.pnpFetch) {
          return queueMicrotask(() => w.onmessage?.({ data: { pnpDone: true, id: m.pnpFetch.id, ok: true, op: "fetch", result: { count: 1, present: 1, fetched: 0, resumed: 0, bytes: 1, transferred: 0, ms: 0, records: [], attached: null } } }));
        }
        if (!m?.pnpInit) return;
        inits.push({ ...m.pnpInit });
        const ready = { abi: 7, tx: true, moduleBytes: 0, compiled: "worker", ledger: null, ledgerReason: "none", maxPages: m.pnpInit.maxPages, memBytes, threads: 1, threadsReason: null, gpu: !!m.pnpInit.ring, ntt: false, cancelCell: false, storeKind: "opfs", attached: null, artefacts: null };
        queueMicrotask(() => w.onmessage?.({ data: { pnpReady: ready } }));
      },
    };
    return w;
  };
  return { factory, inits, txs, agents, canaries };
}

// Node does not say its memory (no navigator.deviceMemory): the page pins a budget for a larger ring, as a page that knows does.
const PINNED = { memoryBudgetBytes: 3072 * 1048576 };
const create = (w, extra = {}) => Prover.create({ network: "ledger-9", worker: w.factory, gpu: true, fetch: false, compile: "worker", ledger: false, profile: PINNED, ...extra });
const tx = new Uint8Array([1, 2, 3]);

test("a k=20 supplied circuit: the ring grows to its paged block before the worker sees it, once, on a fresh worker and a new agent", async () => {
  const w = standIn();
  const prover = await create(w);
  try {
    const total = w.inits[0].totalBytes;
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 15, "the create's ring: the deployed keys' 2^15");
    assert.equal(w.agents.length, 1);
    // A k=15 circuit is the create's ring's: nothing changes.
    await prover.proveTransaction(tx, { keys: { small: material(15) } });
    assert.equal(w.inits.length, 1);
    assert.equal(prover.caps.gpu.ringGrownForK, null);
    // k=20: the plan's block at the memory budget.
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    const rows = pagedMsmBlockRows({ k: 20, budgetBytes: total });
    assert.equal(rows, 1 << 20);
    assert.equal(w.agents.length, 2, "a new agent on the new ring");
    assert.ok(w.agents[0].terminated, "the old agent let go");
    assert.equal(w.inits.length, 2, "a fresh worker on the new ring");
    assert.equal(w.inits[1].profile.maxN, rows);
    assert.equal(w.inits[1].ring, w.agents[1].ring);
    assert.ok(w.inits[1].ring.byteLength > 150 * 1048576, `ring ${w.inits[1].ring.byteLength}`);
    assert.equal(prover.caps.gpu.ringMaxN, rows);
    assert.equal(prover.caps.gpu.ringGrownForK, 20);
    assert.equal(prover.caps.gpu.ringBytes, w.inits[1].profile.ringBytes + w.inits[1].profile.agentInputBytes);
    assert.equal(w.txs.at(-1).ringFixed, false, "the worker may still ask");
    // It stays: the next k=20 proof is on the same worker and ring.
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.inits.length, 2);
    assert.equal(w.agents.length, 2);
  } finally {
    prover.close();
  }
});

test("a registered key's size is the worker's to find: it asks once, the page grows the ring and asks again on the fresh worker", async () => {
  const w = standIn({ ringWantedOnce: 20 });
  const prover = await create(w);
  try {
    await prover.proveTransaction(tx, { keyIds: ["heavy:v1"] });
    assert.equal(w.txs.length, 2);
    assert.equal(w.txs[0].ringFixed, false);
    assert.equal(w.txs[1].ringFixed, true, "asked once");
    assert.equal(w.inits.length, 2);
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 20);
  } finally {
    prover.close();
  }
});

test('gpuRing: "fixed" keeps the create\'s ring, says why, and the proof runs on it without asking', async () => {
  const w = standIn({ ringWantedOnce: 20 });
  const prover = await create(w, { unstable: { gpuRing: "fixed" } });
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.inits.length, 1);
    assert.equal(w.agents.length, 1);
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 15);
    assert.match(prover.caps.gpu.ringReason, /^k=20: unstable.gpuRing is "fixed"/);
    assert.equal(w.txs.length, 1);
    assert.equal(w.txs[0].ringFixed, true);
  } finally {
    prover.close();
  }
});

test("without a device nothing is grown, and check and estimate never ask", async () => {
  const w = standIn();
  const prover = await create(w, { gpu: false });
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    await prover.checkTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.inits.length, 1);
    assert.equal(prover.caps.gpu.ringMaxN, null);
    assert.deepEqual(w.txs.map((t) => t.ringFixed), [true, true]);
  } finally {
    prover.close();
  }
});

test("what the page fetched is attached by a fresh worker too (a circuit's SRS after a grown ring)", async () => {
  const w = standIn();
  const prover = await create(w, { fetch: true });
  try {
    assert.equal(w.inits[0].paths, undefined, "the deployed set");
    await prover.fetchArtefacts({ paths: ["bls_midnight_2p20"] });
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.inits.length, 2);
    assert.equal(w.inits[1].fetch, true);
    assert.ok(w.inits[1].paths.includes("bls_midnight_2p20"), JSON.stringify(w.inits[1].paths));
    for (const p of prover.deployedPaths()) assert.ok(w.inits[1].paths.includes(p), p);
  } finally {
    prover.close();
  }
});

test("close() while the ring grows: the call rejects, nothing it started outlives the prover, no proof is posted", async () => {
  const w = standIn({ agentDelayMs: 200 });
  const prover = await create(w);
  const p = prover.proveTransaction(tx, { keys: { heavy: material(20) } });
  await new Promise((r) => setTimeout(r, 50));
  prover.close();
  await assert.rejects(p, /closed/);
  await new Promise((r) => setTimeout(r, 250));
  assert.equal(w.agents.length, 2);
  assert.ok(w.agents.every((a) => a.terminated), `agents terminated: ${w.agents.map((a) => a.terminated)}`);
  assert.equal(w.txs.length, 0);
  assert.equal(w.inits.length, 1, "no worker started on a closed prover");
});

test("cancel() from the call's first instruction: busy at once, answered, the call rejects as a cancel and nothing reaches the worker", async () => {
  const w = standIn({ agentDelayMs: 200 });
  const prover = await create(w);
  try {
    const p = prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.busy, true, "busy from the call's start");
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(prover.busy, true, "busy while the ring grows");
    assert.equal(prover.cancel(), "cancelled");
    const err = await p.then(() => null, (e) => e);
    assert.ok(err instanceof PnpCancelledError, String(err));
    assert.equal(err.reason, "cancelled");
    assert.equal(prover.busy, false);
    assert.equal(w.txs.length, 0, "no proof posted");
    await new Promise((r) => setTimeout(r, 250));
    assert.ok(w.agents[1].terminated, "the agent started for the cancelled call is let go");
    assert.equal(prover.cancel(), null, "nothing to cancel");
    // The prover is whole: the next call runs (and grows the ring itself).
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 20);
  } finally {
    prover.close();
  }
});

test("deadlineMs runs from the call's start: across the ring's growth, and what reaches the worker is what is left", async () => {
  const w = standIn({ agentDelayMs: 300 });
  const prover = await create(w);
  try {
    const err = await prover.proveTransaction(tx, { keys: { heavy: material(20) }, deadlineMs: 150 }).then(() => null, (e) => e);
    assert.ok(err instanceof PnpCancelledError, String(err));
    assert.equal(err.reason, "deadline");
    assert.equal(w.txs.length, 0);
    const w2 = standIn({ agentDelayMs: 120 });
    const prover2 = await create(w2);
    try {
      await prover2.proveTransaction(tx, { keys: { heavy: material(20) }, deadlineMs: 5000 });
      assert.equal(w2.txs.length, 1);
      assert.ok(w2.txs[0].deadlineMs <= 5000 - 100, `the worker's deadline is what is left: ${w2.txs[0].deadlineMs}`);
    } finally {
      prover2.close();
    }
  } finally {
    prover.close();
  }
});

test("a deadline that cuts the wait for the agent ends the call, even where the clock reads a little short of it when the timer fires", async () => {
  // Timers and Date.now() are different clocks: the agent's wait, set to what was left of the call, can fire while
  // Date.now() still reads a few milliseconds before the deadline. The call ends at its deadline all the same, with no proof.
  const w = standIn({ agentDelayMs: 300 });
  const prover = await create(w);
  const realNow = Date.now;
  Date.now = () => realNow() - (w.agents.length >= 2 ? 5 : 0);
  try {
    const err = await prover.proveTransaction(tx, { keys: { heavy: material(20) }, deadlineMs: 150 }).then(() => null, (e) => e);
    assert.ok(err instanceof PnpCancelledError, String(err));
    assert.equal(err.reason, "deadline");
    assert.equal(w.txs.length, 0, "no proof posted");
  } finally {
    Date.now = realNow;
    prover.close();
  }
});

test("a registered key where no ring can be made: the worker is not asked to find its size (ringFixed from the start)", async () => {
  // (A pinned GPU budget under every block's 256 B a point: no rung of the ladder can take it.)
  for (const extra of [{ unstable: { gpuRing: "fixed" } }, { profile: { ...PINNED, gpuMemoryBytes: 8 << 20 } }]) {
    const w = standIn({ ringWantedOnce: 20 });
    const prover = await create(w, extra);
    try {
      await prover.proveTransaction(tx, { keyIds: ["heavy:v1"] });
      assert.equal(w.txs.length, 1, JSON.stringify(extra));
      assert.equal(w.txs[0].ringFixed, true);
    } finally {
      prover.close();
    }
  }
});

test("an agent that does not start is tried again later, not at every call (a backoff), and caps.gpu says what the grown ring's agent is", async () => {
  const w = standIn({ agentFailures: 1, agentFail: "error" });
  const prover = await create(w);
  const now = Date.now;
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 15, "the first agent for the larger ring found no device");
    assert.match(prover.caps.gpu.ringReason, /^k=20: agent error: the agent's script did not load/);
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.agents.length, 2, "not tried again at once");
    assert.match(prover.caps.gpu.ringReason, /tried again after/);
    Date.now = () => now() + 31_000;
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 20, "tried again after the backoff, and made");
    assert.equal(prover.caps.gpu.ringReason, null);
    assert.equal(prover.caps.gpu.device, "stand-in 3");
    assert.equal(prover.caps.gpu.ring, true);
  } finally {
    Date.now = now;
    prover.close();
  }
});

test("close() while a proof runs in the worker: the call settles as terminated (how closed), busy goes false, a queued call settles too", async () => {
  const inits = [];
  let posted = 0;
  const factory = () => {
    const w = {
      onmessage: null, onerror: null, onmessageerror: null, terminated: false,
      terminate() { w.terminated = true; },
      postMessage(m) {
        if (m?.cmd === "attach") return queueMicrotask(() => w.onmessage?.({ data: { ready: true, gpu: true, device: "x" } }));
        if (m?.pnpTx) { posted++; return; } // never answered: a proof that runs on
        if (!m?.pnpInit) return;
        inits.push(m.pnpInit);
        queueMicrotask(() => w.onmessage?.({ data: { pnpReady: { abi: 7, tx: true, moduleBytes: 0, compiled: "worker", ledger: null, maxPages: 1, threads: 1, gpu: false, ntt: false, cancelCell: false, storeKind: "opfs", attached: null, artefacts: null } } }));
      },
    };
    return w;
  };
  const prover = await Prover.create({ network: "ledger-9", worker: factory, gpu: false, fetch: false, compile: "worker", ledger: false });
  const running = prover.proveTransaction(tx).then(() => null, (e) => e);
  const queued = prover.checkTransaction(tx).then(() => null, (e) => e);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(posted, 1);
  assert.equal(prover.busy, true);
  prover.close();
  const [a, b] = await Promise.all([running, queued]);
  for (const e of [a, b]) {
    assert.ok(e instanceof PnpCancelledError, String(e));
    assert.equal(e.reason, "terminated");
    assert.equal(e.how, "closed");
  }
  assert.equal(prover.busy, false);
});

test("deadlineMs is validated as before: a negative number or a string is a RangeError", async () => {
  const w = standIn();
  const prover = await create(w);
  try {
    await assert.rejects(prover.checkTransaction(tx, { deadlineMs: -1 }), RangeError);
    await assert.rejects(prover.checkTransaction(tx, { deadlineMs: "1" }), RangeError);
    assert.equal(prover.busy, false);
  } finally {
    prover.close();
  }
});

test("a pinned budget that holds no rung of the ladder: refused with the reasons in caps, the proof on the create's ring, not asked again", async () => {
  const w = standIn({ ringWantedOnce: 20 });
  const prover = await create(w, { profile: { memoryBudgetBytes: 640 * 1048576 } });
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.agents.length, 1);
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 15);
    assert.match(prover.caps.gpu.ringReason, /^k=20: 512 MiB: the pinned memory budget \(640 MiB\).*; then 319 MiB: the pinned memory budget \(640 MiB\)/);
    assert.deepEqual(w.txs.map((t) => t.ringFixed), [true]);
    assert.equal(w.canaries.length, 0, "no canary for a plan the rules refuse");
  } finally {
    prover.close();
  }
});

test("a pinned budget that holds half the block only (k=20): the full plan refused by the rule, the ring grows to 2^19 rows on a worker at the largest memory budget whose block that is (no 2^20 plan on less memory between)", async () => {
  const w = standIn();
  const prover = await create(w, { profile: { memoryBudgetBytes: 1024 * 1048576 } });
  try {
    const first = w.inits[0];
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 19);
    const next = w.inits.at(-1);
    assert.equal(next.profile.maxN, 1 << 19);
    assert.ok(next.totalBytes < first.totalBytes, `${next.totalBytes} < ${first.totalBytes}`);
    assert.equal(pagedMsmBlockRows({ k: 20, budgetBytes: next.totalBytes }), 1 << 19);
    assert.equal(pagedMsmBlockRows({ k: 20, budgetBytes: next.totalBytes + 1048576 }), 1 << 20, "the largest such memory budget (to the MiB)");
    assert.ok(next.maxPages < first.maxPages, "the ceiling follows the memory budget");
    assert.deepEqual({ ...prover.caps.gpu.ringPlan, footprintBytes: 0 }, { maxN: 1 << 19, totalBytes: next.totalBytes, maxPages: next.maxPages, footprintBytes: 0, step: 2, canaries: 1, remembered: false });
    assert.match(prover.caps.gpu.ringReason, /^k=20: at a 319 MiB memory budget \(512 MiB: the pinned memory budget \(1024 MiB\) does not hold [^;]*\)$/);
    assert.equal(w.canaries.length, 1, "one canary: the plans the rule refuses hold none");
    assert.equal(w.canaries[0].bytes, next.maxPages * 65536 + next.profile.ringBytes + next.profile.agentInputBytes - (64 << 20) - first.profile.ringBytes - first.profile.agentInputBytes);
  } finally {
    prover.close();
  }
});

test("cancel() aims at what runs, not at a call queued behind it", async () => {
  let release = null;
  const txs = [];
  const factory = () => {
    const w = {
      onmessage: null, onerror: null, onmessageerror: null,
      terminate() {},
      postMessage(m) {
        if (m?.pnpFetch) { release = () => w.onmessage?.({ data: { pnpDone: true, id: m.pnpFetch.id, ok: true, op: "fetch", result: { count: 0, present: 0, fetched: 0, resumed: 0, bytes: 0, transferred: 0, ms: 0, records: [], attached: null } } }); return; }
        if (m?.pnpTx) { txs.push(m.pnpTx); return queueMicrotask(() => w.onmessage?.({ data: { pnpDone: true, id: m.pnpTx.id, ok: true, op: m.pnpTx.op, result: {} } })); }
        if (m?.pnpInit) queueMicrotask(() => w.onmessage?.({ data: { pnpReady: { abi: 7, tx: true, moduleBytes: 0, compiled: "worker", ledger: null, maxPages: 1, threads: 1, gpu: false, ntt: false, cancelCell: false, storeKind: "opfs", attached: null, artefacts: null } } }));
      },
    };
    return w;
  };
  const prover = await Prover.create({ network: "ledger-9", worker: factory, gpu: false, fetch: false, compile: "worker", ledger: false });
  try {
    const fetching = prover.fetchArtefacts({ paths: [] });
    const queued = prover.checkTransaction(tx);
    await new Promise((r) => setTimeout(r, 20));
    // The fetch is the job in the worker: the cancel is its (no shared cell here, so the worker is terminated), the queued check is untouched.
    prover.cancel();
    await fetching.then(() => {}, () => {});
    const r = await queued;
    assert.deepEqual(r, {});
    assert.equal(txs.length, 1, "the queued call ran");
  } finally {
    prover.close();
  }
});

test("item 8: a location the worker put into the call is sent as bytes until the pool takes it again, then named by its digests", async () => {
  const states = ["framed", "framed", "written", "attached"];
  const txs = [];
  const factory = () => {
    const w = {
      onmessage: null, onerror: null, onmessageerror: null,
      terminate() {},
      postMessage(m) {
        if (m?.pnpTx) {
          txs.push({ sent: Object.keys(m.pnpTx.keys ?? {}), refs: Object.keys(m.pnpTx.keyRefs ?? {}) });
          const state = states[txs.length - 1];
          return queueMicrotask(() => w.onmessage?.({ data: { pnpDone: true, id: m.pnpTx.id, ok: true, op: m.pnpTx.op, result: { bytes: new Uint8Array(1), len: 1, suppliedKeys: { heavy: { state } } } } }));
        }
        if (m?.pnpInit) queueMicrotask(() => w.onmessage?.({ data: { pnpReady: { abi: 7, tx: true, moduleBytes: 0, compiled: "worker", ledger: null, maxPages: 1, threads: 1, gpu: false, ntt: false, cancelCell: false, storeKind: "opfs", attached: null, artefacts: null } } }));
      },
    };
    return w;
  };
  const prover = await Prover.create({ network: "ledger-9", worker: factory, gpu: false, fetch: false, compile: "worker", ledger: false, unstable: { suppliedKeyBlobMinBytes: 0 } });
  try {
    const keys = { heavy: { proverKey: new Uint8Array(64).fill(1), verifierKey: new Uint8Array([1]), irSource: new Uint8Array([2]) } };
    for (let i = 0; i < 4; i++) await prover.proveTransaction(tx, { keys });
    assert.deepEqual(txs.map((x) => (x.refs.includes("heavy") ? "ref" : x.sent.includes("heavy") ? "bytes" : "-")), ["ref", "bytes", "bytes", "ref"],
      "named by digest first; framed: sent as bytes; the pool took it again (written): named by digest from the next call");
  } finally {
    prover.close();
  }
});

test("close() during a job ends the page's thread workers too; close() while a fresh worker starts settles the call as terminated (how closed)", async () => {
  const threads = [];
  const saved = globalThis.Worker;
  globalThis.Worker = class StandInThread {
    constructor(url, opts) { this.url = String(url); this.opts = opts; this.terminated = false; threads.push(this); }
    postMessage() {}
    terminate() { this.terminated = true; }
  };
  try {
    for (const during of [false, true]) {
      threads.length = 0;
      const factory = () => {
        const w = {
          onmessage: null, onerror: null, onmessageerror: null, terminated: false,
          terminate() { w.terminated = true; },
          postMessage(m) {
            if (m?.pnpInit) {
              queueMicrotask(() => {
                w.onmessage?.({ data: { pnpThread: { start: 1 } } });
                w.onmessage?.({ data: { pnpThread: { start: 2 } } });
                w.onmessage?.({ data: { pnpReady: { abi: 7, tx: true, moduleBytes: 0, compiled: "worker", ledger: null, maxPages: 1, threads: 3, gpu: false, ntt: false, cancelCell: false, storeKind: "opfs", attached: null, artefacts: null } } });
              });
            }
            if (m?.pnpClose) queueMicrotask(() => w.onmessage?.({ data: { pnpClosed: true } }));
          },
        };
        return w;
      };
      const prover = await Prover.create({ network: "ledger-9", worker: factory, gpu: false, fetch: false, compile: "worker", ledger: false });
      assert.ok(threads.length >= 1, "thread workers spawned");
      const call = during ? prover.checkTransaction(new Uint8Array([1, 2, 3])).then(() => null, (e) => e) : null;
      if (during) await new Promise((r) => setTimeout(r, 20));
      prover.close();
      await new Promise((r) => setTimeout(r, 100));
      assert.ok(threads.every((x) => x.terminated), `${during ? "during a job" : "idle"}: every thread worker ended`);
      if (call) {
        const e = await call;
        assert.ok(e instanceof PnpCancelledError && e.how === "closed", String(e));
      }
    }
  } finally {
    globalThis.Worker = saved;
  }
  // A call waiting for a fresh worker (the last one ended by a cancel) when the prover closes.
  let n = 0;
  const factory2 = () => {
    const me = ++n;
    const w = {
      onmessage: null, onerror: null, onmessageerror: null, terminated: false,
      terminate() { w.terminated = true; },
      postMessage(m) {
        if (m?.pnpInit) {
          const ready = { abi: 7, tx: true, moduleBytes: 0, compiled: "worker", ledger: null, maxPages: 1, threads: 1, gpu: false, ntt: false, cancelCell: false, storeKind: "opfs", attached: null, artefacts: null };
          setTimeout(() => w.onmessage?.({ data: { pnpReady: ready } }), me === 1 ? 0 : 300);
        }
        if (m?.pnpTx) queueMicrotask(() => w.onmessage?.({ data: { pnpDone: true, id: m.pnpTx.id, ok: false, op: m.pnpTx.op, reason: "cancelled", error: "cancelled" } }));
        if (m?.pnpClose) queueMicrotask(() => w.onmessage?.({ data: { pnpClosed: true } }));
      },
    };
    return w;
  };
  const prover = await Prover.create({ network: "ledger-9", worker: factory2, gpu: false, fetch: false, compile: "worker", ledger: false });
  await prover.checkTransaction(new Uint8Array([1])).catch(() => {});
  const second = prover.checkTransaction(new Uint8Array([1])).then(() => null, (e) => e);
  await new Promise((r) => setTimeout(r, 100));
  prover.close();
  const e = await second;
  assert.ok(e instanceof PnpCancelledError, `${e?.constructor?.name}: ${e?.message}`);
  assert.equal(e.reason, "terminated");
  assert.equal(e.how, "closed");
  assert.equal(prover.busy, false);
});

// ---------------------------------------------------------------------------
// The ring's memory: a grown ring's agent lost, a memory trap, a kill's
// marker, and the limits remembered for the origin (a page's globals: a
// window, its localStorage, pagehide; Node's own Web Locks).
// ---------------------------------------------------------------------------
const IDX_STATE = 0, IDX_LOCK = 4, IDX_STATUS = 8, REQUEST = 1, FAILED = 4, POISONED = 2;
const MARK = "pnp-ring-mark:opfs:pnp-tx-";
const LIMITS = "pnp-ring-limits:opfs:pnp-tx-";

/** A page's globals for the ring's marks: `window`, a localStorage over `data`, pagehide through `fire`. */
function pageGlobals(t, data = new Map()) {
  const target = new EventTarget();
  const ls = { getItem: (k) => (data.has(k) ? data.get(k) : null), setItem: (k, v) => data.set(k, String(v)), removeItem: (k) => data.delete(k) };
  const saved = { window: Object.getOwnPropertyDescriptor(globalThis, "window"), localStorage: Object.getOwnPropertyDescriptor(globalThis, "localStorage"), add: globalThis.addEventListener, remove: globalThis.removeEventListener };
  Object.defineProperty(globalThis, "window", { value: globalThis, configurable: true, writable: true });
  Object.defineProperty(globalThis, "localStorage", { value: ls, configurable: true, writable: true });
  globalThis.addEventListener = target.addEventListener.bind(target);
  globalThis.removeEventListener = target.removeEventListener.bind(target);
  t.after(() => {
    for (const k of ["window", "localStorage"]) {
      if (saved[k]) Object.defineProperty(globalThis, k, saved[k]);
      else delete globalThis[k];
    }
    globalThis.addEventListener = saved.add;
    globalThis.removeEventListener = saved.remove;
  });
  return { data, fire: (type, extra = {}) => target.dispatchEvent(Object.assign(new Event(type), extra)) };
}
const ok = (m) => ({ pnpDone: true, id: m.id, ok: true, op: m.op, result: { bytes: new Uint8Array(1), len: 1 } });
const until = async (f, ms = 8000) => { const end = Date.now() + ms; while (!f()) { if (Date.now() > end) throw new Error("timed out waiting"); await new Promise((r) => setTimeout(r, 10)); } };

for (const [how, kill, limit] of [
  ["its worker fails (an error event)", (a) => a.onerror?.({ message: "the worker failed" }), "session"],
  ["it says its device is lost", (a) => a.onmessage?.({ data: { lost: "the device was lost" } }), "session"],
  ["it says its device ran out of memory", (a) => a.onmessage?.({ data: { lost: "the device ran out of memory", memory: true } }), "origin"],
  ["it leaves three pings in a row unanswered for 5 s (silence: no limit)", (a) => { a.silent = true; }, null],
]) {
  test(`a grown ring's agent lost mid-proof — ${how}: the request in flight is answered at once, the proof ends, the prover goes back to the create's ring with a new agent and a fresh worker; limit: ${limit ?? "none"}`, async (t) => {
    const g = pageGlobals(t);
    let release = null;
    const w = standIn({ answer: (m, n) => (n === 1 ? new Promise((r) => { release = () => r(ok(m)); }) : ok(m)) });
    const prover = await create(w);
    try {
      const proving = prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      await until(() => release);
      const grown = w.agents[1];
      assert.equal(grown.profile.maxN, 1 << 20);
      assert.ok(JSON.parse(g.data.get(MARK)).phase === "prove", "the proof's marker is down");
      // A request in flight on the grown ring: the module waits on its state word.
      const ring = new Int32Array(grown.ring);
      Atomics.store(ring, IDX_STATE, REQUEST);
      Atomics.store(ring, IDX_LOCK, 1);
      const t0 = Date.now();
      kill(grown);
      await until(() => Atomics.load(ring, IDX_STATE) === FAILED, 8000);
      assert.ok(Date.now() - t0 < 7000, "answered within the liveness window, not the 60 s timeout");
      assert.equal(Atomics.load(ring, IDX_STATUS), -1, "a permanent loss: the bridge proves the rest on the CPU");
      assert.equal(Atomics.load(ring, IDX_LOCK), POISONED, "no later request asks the agent that is gone");
      release();
      await proving;
      assert.equal(w.agents.length, 3, "a new agent");
      assert.equal(w.agents[2].profile.maxN, 1 << 15, "on the create's ring");
      assert.equal(prover.caps.gpu.ringMaxN, 1 << 15);
      assert.match(prover.caps.gpu.ringReason, /back on the create's ring/);
      assert.equal(g.data.has(MARK), false, "the marker cleared with the call");
      if (limit === null) {
        // Silence alone: no limit; the next call grows again, on a new agent.
        assert.equal(prover.caps.gpu.ringLimit, null);
        await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
        assert.equal(w.agents.length, 4);
        assert.equal(w.inits.at(-1).profile.maxN, 1 << 20);
        return;
      }
      assert.deepEqual({ maxN: prover.caps.gpu.ringLimit.maxN, scope: prover.caps.gpu.ringLimit.scope }, { maxN: 1 << 20, scope: limit });
      assert.equal(g.data.has(LIMITS), limit === "origin", "only a memory signal is kept for the origin");
      // Later calls work one step down the ladder: a ring of 2^19 rows on a worker at the smaller memory budget.
      await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      assert.equal(w.agents.length, 4);
      assert.equal(w.inits.at(-1).profile.maxN, 1 << 19);
      assert.ok(w.inits.at(-1).totalBytes < w.inits[0].totalBytes);
      // And stay there: the next call does not grow again.
      await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      assert.equal(w.agents.length, 4);
    } finally {
      prover.close();
    }
  });
}

test("a device lost again in a later session, without an out-of-memory: a session limit each time, never the origin's; the session after grows", async (t) => {
  const g = pageGlobals(t);
  for (const session of [1, 2]) {
    const w = standIn({ answer: (m, n) => { if (n === 1) queueMicrotask(() => w.agents[1].onmessage?.({ data: { lost: "the device was lost" } })); return new Promise((r) => setTimeout(() => r(ok(m)), 20)); } });
    const prover = await create(w);
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.caps.gpu.ringLimit.scope, "session", `session ${session}`);
    prover.close();
  }
  assert.equal(g.data.has(LIMITS), false, "nothing kept for the origin");
  const w = standIn();
  const prover = await create(w);
  try {
    assert.equal(prover.caps.gpu.ringLimit, null);
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.agents.length, 2, "grown");
  } finally {
    prover.close();
  }
});

test("a leftover marker at create (the last session killed while proving on a grown ring): no growth at that size, the reason says why, the proof on the create's ring", async (t) => {
  const g = pageGlobals(t);
  const at = Date.now() - 60_000;
  g.data.set(MARK, JSON.stringify({ id: "dead-1", phase: "prove", k: 20, maxN: 1 << 20, footprintBytes: null, deviceMemory: null, browser: browserTag(), at }));
  const w = standIn();
  const prover = await create(w);
  try {
    assert.equal(g.data.has(MARK), false, "the marker taken");
    const l = prover.caps.gpu.ringLimit;
    assert.equal(l.maxN, 1 << 20);
    assert.equal(l.scope, "origin");
    assert.ok(l.until > Date.now() + 6.9 * 86_400_000, "for 7 days");
    assert.match(prover.caps.gpu.ringReason, /ended without clearing its marker .*killed, probably for memory/);
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    // This load starts one step lower: 2^19 rows on a worker at the smaller memory budget, behind its canary.
    assert.equal(w.agents.length, 2);
    assert.equal(w.agents[1].profile.maxN, 1 << 19, "no growth to the size the last session was killed at");
    assert.equal(w.canaries.length, 1);
    assert.equal(JSON.parse(w.canaries[0].mark).maxN, 1 << 19);
    assert.ok(JSON.parse(g.data.get(LIMITS)).limit.maxN === 1 << 20, "remembered");
  } finally {
    prover.close();
  }
});

test("a marker a live context holds (another tab mid-proof, its Web Lock held) is not a leftover", async (t) => {
  const g = pageGlobals(t);
  g.data.set(MARK, JSON.stringify({ id: "live-1", phase: "prove", k: 20, maxN: 1 << 20, footprintBytes: null, deviceMemory: null, browser: browserTag(), at: Date.now() }));
  let unlock;
  const held = new Promise((r) => { unlock = r; });
  const locked = new Promise((r) => navigator.locks.request("pnp-ring-live:live-1", () => { r(); return held; }));
  await locked;
  const w = standIn();
  const prover = await create(w);
  try {
    assert.equal(prover.caps.gpu.ringLimit, null);
    assert.equal(g.data.has(MARK), true, "left to its owner");
  } finally {
    unlock();
    prover.close();
  }
});

test("the marker: down before growth and before each proof on a grown ring, cleared when the proof ends, on pagehide and on close()", async (t) => {
  const g = pageGlobals(t);
  const releases = [];
  const w = standIn({ answer: (m) => new Promise((r) => releases.push(() => r(ok(m)))) });
  const prover = await create(w);
  try {
    const p1 = prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    await until(() => releases.length === 1);
    const m1 = JSON.parse(g.data.get(MARK));
    assert.deepEqual({ phase: m1.phase, k: m1.k, maxN: m1.maxN }, { phase: "prove", k: 20, maxN: 1 << 20 });
    releases.shift()();
    await p1;
    assert.equal(g.data.has(MARK), false, "cleared when the proof ended");
    // A navigation mid-proof: pagehide clears it, synchronously.
    const p2 = prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    await until(() => releases.length === 1);
    assert.equal(g.data.has(MARK), true);
    g.fire("pagehide");
    assert.equal(g.data.has(MARK), false, "cleared on pagehide");
    releases.shift()();
    await p2;
    // close() mid-proof.
    const p3 = prover.proveTransaction(tx, { keys: { heavy: material(20) } }).catch(() => null);
    await until(() => releases.length === 1);
    assert.equal(g.data.has(MARK), true);
    prover.close();
    assert.equal(g.data.has(MARK), false, "cleared on close()");
    await p3;
  } finally {
    prover.close();
  }
  // And the next create finds nothing: no limit from a navigation or a close.
  const w2 = standIn();
  const again = await create(w2);
  try {
    assert.equal(again.caps.gpu.ringLimit, null);
    await again.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w2.agents.length, 2, "grows");
  } finally {
    again.close();
  }
});

test("a limit's period: held at create, expired by the clock (unstable.ringLimitNowMs past its 7 days), then the ring grows again", async (t) => {
  const g = pageGlobals(t);
  const now = Date.now();
  g.data.set(LIMITS, JSON.stringify({ limit: { maxN: 1 << 20, k: 20, reason: "test", at: now, until: now + 7 * 86_400_000, browser: browserTag(), deviceMemory: null } }));
  for (const [nowMs, grows] of [[undefined, false], [now + 8 * 86_400_000, true]]) {
    const w = standIn();
    const prover = await create(w, nowMs === undefined ? {} : { unstable: { ringLimitNowMs: nowMs } });
    try {
      assert.equal(prover.caps.gpu.ringLimit === null, grows);
      await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      // Held: one step down (2^19); expired: the plan the circuit needs (2^20).
      assert.equal(w.agents.length, 2);
      assert.equal(w.agents[1].profile.maxN, grows ? 1 << 20 : 1 << 19);
    } finally {
      prover.close();
    }
  }
});

test("a limit taken under another browser version or another device memory is not this one's: the ring grows", async (t) => {
  const g = pageGlobals(t);
  const now = Date.now();
  for (const other of [{ browser: "Chrome/150", deviceMemory: null }, { browser: browserTag(), deviceMemory: 4 }]) {
    g.data.set(LIMITS, JSON.stringify({ limit: { maxN: 1 << 20, k: 20, reason: "test", at: now, until: now + 7 * 86_400_000, ...other } }));
    const w = standIn();
    const prover = await create(w);
    try {
      assert.equal(prover.caps.gpu.ringLimit, null, JSON.stringify(other));
      await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      assert.equal(w.agents.length, 2);
    } finally {
      prover.close();
    }
  }
});

test("F1: the device refuses a grown ring's buffers at the agent's start: not ready, a memory signal remembered for the origin, the proof on the create's ring", async (t) => {
  const g = pageGlobals(t);
  const w = standIn({ agentFailures: 1, agentFail: "memory" });
  const prover = await create(w);
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.agents[1].probeBytes, w.agents[1].profile.gpuMemoryBytes, "the grown ring's agent asked its device for its budget");
    assert.equal(w.agents[0].probeBytes, 0, "the create's agent asks nothing (the default unchanged)");
    // Half the block in the same call: 2^19 rows, its agent asked for its own (smaller) budget. The device's refusal is
    // the ring's rows' (their GPU budget at any memory budget): the 2^20 plans at smaller memory budgets are not tried.
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 19);
    assert.equal(w.agents.length, 3, "no agent asked for 2^20 rows again");
    assert.equal(w.agents[2].probeBytes, w.agents[2].profile.gpuMemoryBytes);
    assert.ok(w.agents[2].probeBytes < w.agents[1].probeBytes);
    assert.match(prover.caps.gpu.ringReason, /^k=20: at a 319 MiB memory budget \(1048576 rows at a 512 MiB memory budget: .*refused 256 MiB of buffers: out of memory \(a memory signal/);
    assert.equal(prover.caps.gpu.ringLimit.scope, "origin");
    assert.equal(JSON.parse(g.data.get(LIMITS)).limit.maxN, 1 << 20);
    assert.equal(JSON.parse(g.data.get(LIMITS)).limit.footprintBytes, null, "by rows");
    assert.equal(g.data.has(MARK), false);
  } finally {
    prover.close();
  }
});

test("F3: the worker traps for its memory on a grown ring: the create's ring with a new agent, the call tried once more there, a limit for the origin", async (t) => {
  const g = pageGlobals(t);
  const w = standIn({ answer: (m, n) => (n === 1 ? { pnpDone: true, id: m.id, ok: false, op: m.op, error: "RuntimeError: unreachable", condemned: true, memoryTrap: true } : ok(m)) });
  const prover = await create(w);
  try {
    const r = await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(r.len, 1, "answered by the retry");
    assert.equal(w.txs.length, 2);
    assert.equal(w.inits.at(-1).profile.maxN, 1 << 15, "the retry on the create's ring");
    assert.equal(prover.caps.gpu.ringLimit.scope, "origin");
    assert.match(prover.caps.gpu.ringLimit.reason, /trapped for its memory/);
    assert.equal(JSON.parse(g.data.get(LIMITS)).limit.maxN, 1 << 20);
  } finally {
    prover.close();
  }
});

test("a trap that is not the memory's on a grown ring: no limit, the next call on a fresh worker as before", async (t) => {
  pageGlobals(t);
  const w = standIn({ answer: (m, n) => (n === 1 ? { pnpDone: true, id: m.id, ok: false, op: m.op, error: "RuntimeError: unreachable", condemned: true, memoryTrap: false } : ok(m)) });
  const prover = await create(w);
  try {
    await assert.rejects(prover.proveTransaction(tx, { keys: { heavy: material(20) } }), /unreachable/);
    assert.equal(prover.caps.gpu.ringLimit, null);
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.inits.at(-1).profile.maxN, 1 << 20, "still the grown ring");
  } finally {
    prover.close();
  }
});

// ---------------------------------------------------------------------------
// The liveness check against the page's own stalls, and what a loss retries.
// ---------------------------------------------------------------------------
const busy = (ms) => { const end = Date.now() + ms; while (Date.now() < end) { /* the page's thread busy */ } };

for (const [where, k, agentAt] of [["a grown ring (k=20)", 20, 1], ["the create's ring (k=15)", 15, 0]]) {
  test(`P1: the page's own thread busy 6 s during a proof on ${where}, the agent healthy: no loss, no limit, the ring untouched`, { timeout: 60_000 }, async (t) => {
    const g = pageGlobals(t);
    let release = null;
    const w = standIn({ answer: (m, n) => (n === 1 ? new Promise((r) => { release = () => r(ok(m)); }) : ok(m)) });
    const logs = [];
    const prover = await create(w, { log: (s) => logs.push(s) });
    try {
      const proving = prover.proveTransaction(tx, { keys: { heavy: material(k) } });
      await until(() => release);
      const agent = w.agents[agentAt];
      await new Promise((r) => setTimeout(r, 1500));
      busy(6000);
      await new Promise((r) => setTimeout(r, 2500));
      assert.equal(Atomics.load(new Int32Array(agent.ring), IDX_LOCK), 0, "the ring not aborted");
      release();
      await proving;
      assert.equal(agent.terminated, false, "the agent kept");
      assert.equal(w.agents.length, agentAt + 1, "no new agent");
      assert.equal(prover.caps.gpu.ringLimit, null);
      assert.ok(!logs.some((l) => /agent is gone/.test(l)), logs.filter((l) => /gone/.test(l)).join("; "));
      assert.equal(g.data.has(LIMITS), false);
    } finally {
      prover.close();
    }
  });
}

test("a page that comes back into view, from the back/forward cache or from being frozen starts the silence count again", { timeout: 30_000 }, async (t) => {
  const g = pageGlobals(t);
  let release = null;
  const w = standIn({ answer: (m, n) => (n === 1 ? new Promise((r) => { release = () => r(ok(m)); }) : ok(m)) });
  const prover = await create(w);
  try {
    const proving = prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    await until(() => release);
    const grown = w.agents[1];
    grown.silent = true;
    // Unanswered for 4 s, then the page is shown again: the count restarts, so 4 s more is still not 5 s of silence.
    await new Promise((r) => setTimeout(r, 4000));
    g.fire("pageshow");
    await new Promise((r) => setTimeout(r, 4000));
    assert.equal(Atomics.load(new Int32Array(grown.ring), IDX_LOCK), 0, "not taken for gone");
    grown.silent = false;
    release();
    await proving;
    assert.equal(w.agents.length, 2);
  } finally {
    prover.close();
  }
});

test("back from the back/forward cache with a proof on a grown ring still running: the marker pagehide cleared is written again", async (t) => {
  const g = pageGlobals(t);
  let release = null;
  const w = standIn({ answer: (m, n) => (n === 1 ? new Promise((r) => { release = () => r(ok(m)); }) : ok(m)) });
  const prover = await create(w);
  try {
    const proving = prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    await until(() => release);
    assert.equal(g.data.has(MARK), true);
    g.fire("pagehide");
    assert.equal(g.data.has(MARK), false);
    g.fire("pageshow", { persisted: true });
    await until(() => g.data.has(MARK));
    assert.equal(JSON.parse(g.data.get(MARK)).phase, "prove");
    assert.equal(JSON.parse(g.data.get(MARK)).sync, true, "a page with localStorage clears it synchronously");
    release();
    await proving;
    assert.equal(g.data.has(MARK), false);
  } finally {
    prover.close();
  }
});

test("P9: after a loss, a call that fails for its own reason (a witness rejected) is not posted again; one the loss caused (the bridge gave up, a proof that did not verify) is, once, on the create's ring", async (t) => {
  pageGlobals(t);
  for (const [txCode, retried] of [[-23, false], [-24, true]]) {
    let release = null;
    const failed = (m) => ({ pnpDone: true, id: m.id, ok: false, op: m.op, error: `pnp: proveTransaction failed with -3 (own ${txCode})`, txCode, gpuGaveUp: true });
    const w = standIn({ answer: (m, n) => (n === 1 ? new Promise((r) => { release = () => r(failed(m)); }) : ok(m)) });
    const prover = await create(w);
    try {
      const proving = prover.proveTransaction(tx, { keys: { heavy: material(20) } }).then(() => "proved", (e) => e.message);
      await until(() => release);
      w.agents[1].onerror?.({ message: "the worker failed" });
      release();
      const answer = await proving;
      assert.equal(w.txs.length, retried ? 2 : 1, `own code ${txCode}`);
      assert.equal(answer, retried ? "proved" : `pnp: proveTransaction failed with -3 (own ${txCode})`);
      if (retried) assert.equal(w.inits.at(-1).profile.maxN, 1 << 15, "the retry on the create's ring");
    } finally {
      prover.close();
    }
  }
});

test("a second loss during the retry is watched as the first was: answered at once, not after the bridge's 60 s", { timeout: 30_000 }, async (t) => {
  pageGlobals(t);
  const releases = [];
  const failed = (m) => ({ pnpDone: true, id: m.id, ok: false, op: m.op, error: "did not verify", txCode: -24, gpuGaveUp: true });
  const w = standIn({ answer: (m) => new Promise((r) => releases.push(() => r(failed(m)))) });
  const prover = await create(w);
  try {
    const proving = prover.proveTransaction(tx, { keys: { heavy: material(20) } }).catch((e) => e);
    await until(() => releases.length === 1);
    w.agents[1].onerror?.({ message: "first" });
    releases[0]();
    await until(() => releases.length === 2);
    // The retry runs on the create's ring with a new agent; that agent goes silent.
    const third = w.agents[2];
    const ring = new Int32Array(third.ring);
    Atomics.store(ring, IDX_STATE, REQUEST);
    Atomics.store(ring, IDX_LOCK, 1);
    third.silent = true;
    const t0 = Date.now();
    await until(() => Atomics.load(ring, IDX_STATE) === FAILED, 12_000);
    assert.ok(Date.now() - t0 < 10_000, `${Date.now() - t0} ms`);
    releases[1]();
    await proving;
  } finally {
    prover.close();
  }
});

test("a loss during prepareKeys is recovered in its own turn, before a call queued behind it starts", async (t) => {
  pageGlobals(t);
  let release = null;
  const w = standIn({ prepare: (m, worker, done) => new Promise((r) => { release = () => r(done); }) });
  const prover = await create(w);
  try {
    const preparing = prover.prepareKeys({ heavy: material(20) });
    await until(() => release);
    const queued = prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    w.agents[1].onmessage?.({ data: { lost: "the device was lost" } });
    release();
    await preparing;
    await queued;
    assert.equal(w.agents.length, 4, "a new agent before the queued call, then the queued call's ring one step down");
    assert.equal(w.agents[3].profile.maxN, 1 << 19);
    assert.equal(w.txs[0].ring, w.agents[3].ring.byteLength, "the queued call ran on a new agent's ring, not the aborted one");
  } finally {
    prover.close();
  }
});

test("a leftover marker of a context that could not clear it synchronously counts on its repeat", async (t) => {
  const g = pageGlobals(t);
  for (const [n, limited] of [[1, false], [2, true]]) {
    g.data.set(MARK, JSON.stringify({ id: `dead-${n}`, phase: "prove", k: 20, maxN: 1 << 20, footprintBytes: null, deviceMemory: null, browser: browserTag(), sync: false, at: Date.now() - 1000 }));
    const w = standIn();
    const prover = await create(w);
    try {
      assert.equal(prover.caps.gpu.ringLimit !== null, limited, `occurrence ${n}`);
      if (limited) assert.match(prover.caps.gpu.ringLimit.reason, /the 2nd such marker of a context that could not clear it synchronously/);
    } finally {
      prover.close();
    }
  }
});

test("F1: a grown agent that answers no device without the probe saying out of memory is not a memory signal", async (t) => {
  const g = pageGlobals(t);
  const w = standIn({ agentFailures: 1, agentFail: "nogpu" });
  const prover = await create(w);
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.caps.gpu.ringLimit, null);
    assert.equal(g.data.has(LIMITS), false);
    assert.match(prover.caps.gpu.ringReason, /the agent found no GPU device/);
  } finally {
    prover.close();
  }
});

test("L3: a grown agent silent a second time at that size in one session is a session limit there (never the origin's); the third call does not grow", { timeout: 60_000 }, async (t) => {
  const g = pageGlobals(t);
  const releases = [];
  const w = standIn({ answer: (m) => new Promise((r) => releases.push(() => r(ok(m)))) });
  const prover = await create(w);
  try {
    for (const call of [1, 2]) {
      const before = w.agents.length;
      const proving = prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      await until(() => w.agents.length > before && w.agents.at(-1).profile.maxN === 1 << 20 && releases.length === 1, 10_000);
      const grown = w.agents.at(-1);
      grown.silent = true;
      await until(() => Atomics.load(new Int32Array(grown.ring), IDX_LOCK) === POISONED, 12_000);
      releases.shift()();
      await proving;
      assert.equal(prover.caps.gpu.ringLimit === null, call === 1, `call ${call}`);
    }
    assert.deepEqual({ maxN: prover.caps.gpu.ringLimit.maxN, scope: prover.caps.gpu.ringLimit.scope }, { maxN: 1 << 20, scope: "session" });
    assert.equal(g.data.has(LIMITS), false, "never the origin's");
    const agents = w.agents.length;
    const third = prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    await until(() => releases.length === 1);
    releases.shift()();
    await third;
    assert.equal(w.agents.length, agents + 1, "one step down, not 2^20 again");
    assert.equal(w.agents.at(-1).profile.maxN, 1 << 19);
  } finally {
    prover.close();
  }
});

// ---------------------------------------------------------------------------
// The canary before a growth, and the public reset of the ring's limits.
// ---------------------------------------------------------------------------

test("the canary: before the first growth to a size, its marker (phase canary) down while it holds and cleared after; it holds the planned footprint less what the worker and the ring in use hold; once a size a session", async (t) => {
  const g = pageGlobals(t);
  const w = standIn({ answer: (m, n) => { if (n === 1) queueMicrotask(() => w.agents[1].onmessage?.({ data: { lost: "the device was lost" } })); return new Promise((r) => setTimeout(() => r(ok(m)), 20)); } });
  const prover = await create(w);
  try {
    const first = w.inits[0];
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.canaries.length, 1, "one canary, before the growth");
    const c = w.canaries[0];
    assert.equal(c.holdMs, 1000);
    const mark = JSON.parse(c.mark);
    assert.deepEqual({ phase: mark.phase, k: mark.k, maxN: mark.maxN }, { phase: "canary", k: 20, maxN: 1 << 20 });
    assert.ok(c.worker.terminated, "its worker let go");
    const next = w.inits[1].profile;
    const planned = first.maxPages * 65536 + next.ringBytes + next.agentInputBytes;
    const held = 64 * 1048576 + first.profile.ringBytes + first.profile.agentInputBytes;
    assert.equal(c.bytes, planned - held);
    assert.deepEqual(
      { ...prover.caps.gpu.ringCanary, ms: 0 },
      { maxN: 1 << 20, totalBytes: first.totalBytes, bytes: planned - held, plannedBytes: planned, heldBytes: held, ms: 0, verdict: "pass" },
    );
    // The device was lost mid-proof: a session limit. The public reset lifts it; the next call grows again, without a second canary.
    assert.equal(prover.caps.gpu.ringLimit.scope, "session");
    await prover.resetRingLimits();
    assert.equal(prover.caps.gpu.ringLimit, null);
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.inits.at(-1).profile.maxN, 1 << 20, "grown again");
    assert.equal(w.canaries.length, 1, "a pass holds for the session");
    assert.equal(g.data.has(MARK), false);
  } finally {
    prover.close();
  }
  // A new session holds its own canary.
  const w2 = standIn();
  const again = await create(w2);
  try {
    await again.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w2.canaries.length, 1);
  } finally {
    again.close();
  }
});

for (const [how, canary] of [["refuses the allocation (a RangeError)", "memory"], ["dies once it started holding", "die"]]) {
  test(`a canary that ${how}: a limit for this session at that plan's whole (never the origin's: a 32-bit renderer refuses what its device holds), half the block at once (2^19 rows at 319 MiB, no 2^20 plan on less memory) behind its own canary, remembered for the session only`, async (t) => {
    const g = pageGlobals(t);
    const w = standIn({ canary: (m, n) => (n === 1 ? canary : "pass") });
    const prover = await create(w);
    try {
      await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      assert.equal(w.canaries.length, 2, "the full plan's canary (the create's 512 MiB in Node), then half the block's");
      assert.deepEqual(w.canaries.map((c) => JSON.parse(c.mark).maxN), [1 << 20, 1 << 19]);
      assert.ok(w.canaries[1].bytes < w.canaries[0].bytes);
      assert.equal(w.agents.length, 2);
      assert.equal(prover.caps.gpu.ringMaxN, 1 << 19);
      assert.equal(w.inits.at(-1).totalBytes, 319 * 1048576);
      assert.deepEqual({ step: prover.caps.gpu.ringPlan.step, canaries: prover.caps.gpu.ringPlan.canaries }, { step: 2, canaries: 2 });
      assert.equal(prover.caps.gpu.ringCanary.verdict, "pass");
      assert.deepEqual({ maxN: prover.caps.gpu.ringLimit.maxN, scope: prover.caps.gpu.ringLimit.scope }, { maxN: 1 << 20, scope: "session" });
      assert.match(prover.caps.gpu.ringReason, /^k=20: at a 319 MiB memory budget \(.*the canary could not hold \d+ MiB/);
      const stored = JSON.parse(g.data.get(LIMITS));
      assert.equal(stored.limit ?? null, null, "no limit for the origin on a first refusal");
      assert.equal(stored.refusals.length, 1, "the refusal counted, for its repeat");
      assert.equal(stored.plans ?? null, null, "a first refusal is the session's: the smaller memory budget is not remembered for the origin");
      assert.equal(g.data.has(MARK), false, "its marker cleared");
      // Not tried again at every call.
      await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      assert.equal(w.canaries.length, 2);
    } finally {
      prover.close();
    }
  });
}

test("a canary that refuses on every plan: the full plan's, then half the block's (2^19 rows at 319 MiB), two canaries in all, no growth, session limits only, the proof on the create's ring", async (t) => {
  const g = pageGlobals(t);
  const w = standIn({ canary: "memory" });
  const prover = await create(w);
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.deepEqual(w.canaries.map((c) => JSON.parse(c.mark).maxN), [1 << 20, 1 << 19]);
    assert.equal(JSON.parse(g.data.get(LIMITS)).plans ?? null, null, "nothing remembered where nothing took");
    assert.equal(w.agents.length, 1);
    assert.equal(w.txs[0].ringFixed, true);
    assert.deepEqual({ maxN: prover.caps.gpu.ringLimit.maxN, scope: prover.caps.gpu.ringLimit.scope }, { maxN: 1 << 19, scope: "session" });
    assert.equal(JSON.parse(g.data.get(LIMITS) ?? "{}").limit ?? null, null);
  } finally {
    prover.close();
  }
});

test("a canary that does not answer in time: a session limit at that plan's whole, nothing for the origin's limits, half the block at once", async (t) => {
  const g = pageGlobals(t);
  const w = standIn({ canary: (m, n) => (n === 1 ? "silent" : "pass") });
  const prover = await create(w, { unstable: { ringCanary: { timeoutMs: 100 } } });
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.agents.length, 2);
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 19);
    assert.equal(w.inits.at(-1).totalBytes, 319 * 1048576);
    assert.match(prover.caps.gpu.ringReason, /the canary did not answer in time/);
    assert.deepEqual({ maxN: prover.caps.gpu.ringLimit.maxN, scope: prover.caps.gpu.ringLimit.scope }, { maxN: 1 << 20, scope: "session" });
    assert.equal(JSON.parse(g.data.get(LIMITS) ?? "{}").limit ?? null, null);
    assert.ok(w.canaries[0].worker.terminated);
  } finally {
    prover.close();
  }
});

test("a canary whose worker does not start (its script not served): the ring grows without it, and the caps say so", async (t) => {
  pageGlobals(t);
  const w = standIn({ canary: "unavailable" });
  const prover = await create(w);
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 20);
    assert.equal(prover.caps.gpu.ringCanary.verdict, "unavailable");
    assert.equal(prover.caps.gpu.ringLimit, null);
  } finally {
    prover.close();
  }
});

test("unstable.ringCanary: false grows without a canary", async (t) => {
  pageGlobals(t);
  const w = standIn();
  const prover = await create(w, { unstable: { ringCanary: false } });
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.canaries.length, 0);
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 20);
    assert.equal(prover.caps.gpu.ringCanary, null);
  } finally {
    prover.close();
  }
});

test("a canary's marker left at create (the tab killed while it held the memory): a limit for the origin", async (t) => {
  const g = pageGlobals(t);
  g.data.set(MARK, JSON.stringify({ id: "dead-c", phase: "canary", k: 20, maxN: 1 << 20, footprintBytes: null, deviceMemory: null, browser: browserTag(), sync: true, at: Date.now() - 1000 }));
  const w = standIn();
  const prover = await create(w);
  try {
    assert.deepEqual({ maxN: prover.caps.gpu.ringLimit.maxN, scope: prover.caps.gpu.ringLimit.scope }, { maxN: 1 << 20, scope: "origin" });
    assert.match(prover.caps.gpu.ringReason, /holding the canary of a 1048576-row ring/);
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.canaries.length, 1, "no canary at the size the limit refuses: the next load starts one step lower");
    assert.equal(JSON.parse(w.canaries[0].mark).maxN, 1 << 19);
    assert.equal(w.agents.length, 2);
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 19);
  } finally {
    prover.close();
  }
});

test("resetRingLimits(): the origin's limit and leftovers for this store forgotten, the next call grows again (after its canary)", async (t) => {
  const g = pageGlobals(t);
  const now = Date.now();
  g.data.set(LIMITS, JSON.stringify({ limit: { maxN: 1 << 20, k: 20, reason: "test", at: now, until: now + 7 * 86_400_000, browser: browserTag(), deviceMemory: null }, leftovers: [{ maxN: 1 << 20, at: now }] }));
  const w = standIn();
  const lines = [];
  const prover = await create(w, { log: (l) => lines.push(l) });
  try {
    assert.equal(prover.caps.gpu.ringLimit.scope, "origin");
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 19, "held at 2^20: one step down");
    await prover.resetRingLimits();
    assert.equal(prover.caps.gpu.ringLimit, null);
    assert.equal(prover.caps.gpu.ringReason, null);
    assert.equal(g.data.has(LIMITS), false, "forgotten for the origin");
    // The next k=20 call grows back up the ladder to the plan the circuit needs, at the create's memory budget, after its canary.
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(w.canaries.length, 2, `${prover.caps.gpu.ringReason} | ${lines.slice(-6).join(" | ")}`);
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 20, "grown");
    assert.equal(w.inits.at(-1).totalBytes, w.inits[0].totalBytes, "back at the create's memory budget");
    assert.equal(w.inits.at(-1).maxPages, w.inits[0].maxPages);
  } finally {
    prover.close();
  }
  // A later session finds nothing either.
  const w2 = standIn();
  const again = await create(w2);
  try {
    assert.equal(again.caps.gpu.ringLimit, null);
  } finally {
    again.close();
  }
});

test("close() while the canary holds its memory: its worker let go at once, the call settles, no ring grown", async (t) => {
  const g = pageGlobals(t);
  const w = standIn({ canary: "silent" });
  const prover = await create(w);
  const p = prover.proveTransaction(tx, { keys: { heavy: material(20) } }).then(() => null, (e) => e);
  await until(() => w.canaries.length === 1);
  assert.equal(JSON.parse(g.data.get(MARK)).phase, "canary");
  const t0 = Date.now();
  prover.close();
  assert.ok(w.canaries[0].worker.terminated, "let go with the prover");
  const err = await p;
  assert.ok(err instanceof PnpCancelledError, String(err));
  assert.ok(Date.now() - t0 < 2000);
  assert.equal(w.agents.length, 1, "no ring grown");
  assert.equal(g.data.has(MARK), false);
  assert.equal(g.data.has(LIMITS), false, "a close is no memory signal");
});

// ---------------------------------------------------------------------------
// The ladder: what a circuit needs, taken exactly; one step down; no deviceMemory.
// ---------------------------------------------------------------------------

test("the plan follows the circuit: k=15 holds on the create's ring (no canary), k=17 grows to exactly its 2^17 block at the create's memory budget, its canary that plan less what is held", async (t) => {
  pageGlobals(t);
  const w = standIn();
  const prover = await create(w);
  try {
    const first = w.inits[0];
    await prover.proveTransaction(tx, { keys: { small: material(15) } });
    assert.equal(w.canaries.length, 0, "k=15: no growth, no canary");
    assert.equal(w.inits.length, 1);
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 17, "exactly the block k=17 needs");
    const next = w.inits.at(-1);
    assert.equal(next.profile.maxN, 1 << 17);
    assert.equal(next.totalBytes, first.totalBytes, "at the create's memory budget");
    assert.equal(next.maxPages, first.maxPages);
    assert.equal(prover.caps.gpu.ringPlan.step, 0);
    assert.equal(w.canaries.length, 1);
    const planned = first.maxPages * 65536 + next.profile.ringBytes + next.profile.agentInputBytes;
    const held = (64 << 20) + first.profile.ringBytes + first.profile.agentInputBytes;
    assert.equal(w.canaries[0].bytes, planned - held);
    // The ring and its copy follow the need; the GPU budget never goes under the create's.
    assert.ok(next.profile.ringBytes < first.profile.ringBytes * 8, `${next.profile.ringBytes}`);
    assert.equal(next.profile.gpuMemoryBytes, Math.max(first.profile.gpuMemoryBytes, (1 << 17) * 256));
    console.log(`k=17 plan: ring ${next.profile.ringBytes} + copy ${next.profile.agentInputBytes} B, GPU budget ${next.profile.gpuMemoryBytes} B, ceiling ${next.maxPages} pages; canary ${w.canaries[0].bytes} B (planned ${planned}, held ${held})`);
  } finally {
    prover.close();
  }
});

test("a browser that does not say its memory (no pinned budget): k=20 grows to half its block (2^19 rows) behind its canary, never to 2^20 at any memory budget; k=17 to its own block", async (t) => {
  pageGlobals(t);
  for (const [k, rows] of [[20, 1 << 19], [17, 1 << 17]]) {
    const w = standIn();
    const prover = await create(w, { profile: {} });
    try {
      await prover.proveTransaction(tx, { keys: { heavy: material(k) } });
      assert.equal(prover.caps.gpu.ringMaxN, rows, `k=${k}`);
      assert.equal(w.canaries.length, 1, "one canary: the rung the rules allow");
      assert.equal(JSON.parse(w.canaries[0].mark).maxN, rows);
      if (k === 20) {
        assert.equal(prover.caps.gpu.ringPlan.step, 2);
        assert.match(prover.caps.gpu.ringReason, /does not say the device's memory.*no ring above 524288 rows/);
      }
    } finally {
      prover.close();
    }
  }
});

test("a loss on the ring one step down: back on the create's ring at the create's memory budget and ceiling", async (t) => {
  pageGlobals(t);
  const w = standIn({ answer: (m, n) => { if (n === 1) queueMicrotask(() => w.agents.at(-1).onmessage?.({ data: { lost: "the device was lost" } })); return new Promise((r) => setTimeout(() => r(ok(m)), 20)); } });
  const prover = await create(w, { profile: {} });
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.ok(w.inits.some((i) => i.profile?.maxN === 1 << 19 && i.totalBytes < w.inits[0].totalBytes), "it ran one step down");
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 15);
    assert.equal(prover.caps.gpu.ringPlan, null);
    await prover.proveTransaction(tx, { keys: { small: material(15) } });
    assert.equal(w.inits.at(-1).totalBytes, w.inits[0].totalBytes, "the create's memory budget again");
    assert.equal(w.inits.at(-1).maxPages, w.inits[0].maxPages);
  } finally {
    prover.close();
  }
});

test("close() while the canary's marker is written: no canary worker is started after it", async (t) => {
  const g = pageGlobals(t);
  const w = standIn({ canary: "silent" });
  const prover = await create(w, { unstable: { ringCanary: { timeoutMs: 1500 } } });
  const ls = globalThis.localStorage;
  const orig = ls.setItem;
  let closed = false;
  ls.setItem = (k, v) => { orig(k, v); if (k === MARK && String(v).includes('"phase":"canary"') && !closed) { closed = true; prover.close(); } };
  const err = await prover.proveTransaction(tx, { keys: { heavy: material(20) } }).then(() => null, (e) => e);
  assert.ok(closed);
  assert.ok(err instanceof PnpCancelledError, String(err));
  assert.equal(w.canaries.length, 0, "none started once the prover is closed");
  assert.equal(g.data.has(MARK), false);
});

for (const how of ["cancel()", "the call's signal"]) {
  test(`a cancel by ${how} while the canary holds: its worker let go at once, the call rejects as cancelled, no limit is recorded`, async (t) => {
    const g = pageGlobals(t);
    const w = standIn({ canary: "silent" });
    const prover = await create(w, { unstable: { ringCanary: { timeoutMs: 5000 } } });
    try {
      const ac = new AbortController();
      const p = prover.proveTransaction(tx, { keys: { heavy: material(20) }, signal: ac.signal }).then(() => null, (e) => e);
      await until(() => w.canaries.length === 1);
      const t0 = Date.now();
      if (how === "cancel()") prover.cancel(); else ac.abort();
      const err = await p;
      assert.ok(Date.now() - t0 < 500, `settled ${Date.now() - t0} ms after the cancel`);
      assert.ok(err instanceof PnpCancelledError && err.reason === "cancelled", String(err));
      assert.ok(w.canaries[0].worker.terminated);
      assert.equal(prover.caps.gpu.ringLimit, null, "a cancel is no memory signal");
      assert.equal(g.data.has(MARK), false);
      assert.equal(w.agents.length, 1);
    } finally {
      prover.close();
    }
  });
}

test("the grown agent's start has what is left of the call after its canary: a deadline is kept", async (t) => {
  pageGlobals(t);
  const w = standIn({ agentDelayMs: 2500, canary: () => "silent" });
  const prover = await create(w, { unstable: { ringCanary: { timeoutMs: 1900 } } });
  try {
    const t0 = Date.now();
    const p = prover.proveTransaction(tx, { keys: { heavy: material(20) }, deadlineMs: 2000 }).then(() => null, (e) => e);
    await until(() => w.canaries.length === 1);
    setTimeout(() => w.canaries[0].worker.onmessage?.({ data: { canary: { ok: true, heldBytes: w.canaries[0].bytes } } }), 1500);
    const err = await p;
    const ms = Date.now() - t0;
    assert.ok(ms < 2400, `ran ${ms - 2000} ms past its deadline`);
    assert.ok(err instanceof PnpCancelledError && err.reason === "deadline", String(err));
  } finally {
    prover.close();
  }
});

test("unstable.ringCanary.refuseRows (a test hook): the full plan's 2^20 canary held as any other, taken as refused, the ring on 2^19 rows at once behind its own canary", async (t) => {
  pageGlobals(t);
  const w = standIn();
  const prover = await create(w, { unstable: { ringCanary: { refuseRows: 1 << 20 } } });
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.deepEqual(w.canaries.map((c) => JSON.parse(c.mark).maxN), [1 << 20, 1 << 19]);
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 19);
    assert.match(prover.caps.gpu.ringReason, /refused by unstable\.ringCanary\.refuseRows/);
    assert.equal(prover.caps.gpu.ringLimit.scope, "session");
  } finally {
    prover.close();
  }
});

// ---------------------------------------------------------------------------
// The second review: a plan is its circuit's; k ≤ 19 steps down by memory budget; limits by the plan's whole; refusals
// kept for the origin on a repeat; no network after create.
// ---------------------------------------------------------------------------

for (const k of [17, 18, 19, 20]) {
  test(`k=${k} whose block's canaries are refused at every memory budget: none taken (k ≤ 19) or half the block (k=20: 2^19 rows), and a later k ≤ 15 call runs on the plan in force, nothing restarted`, async (t) => {
    pageGlobals(t);
    const w = standIn();
    const prover = await create(w, { profile: {}, unstable: { ringCanary: { refuseRows: k >= 20 ? 1 << 20 : 1 << k, ...(k <= 19 ? {} : {}) } } });
    try {
      // (For k ≤ 19 the step down keeps the block, so the hook would refuse it too: its canary passes on a smaller whole.)
      await prover.proveTransaction(tx, { keys: { heavy: material(k) } });
      const plan = prover.caps.gpu.ringPlan;
      if (k <= 19) {
        // The hook refuses every canary of that many rows: no rung takes, and the create's plan stays.
        assert.equal(plan, null);
      } else {
        assert.equal(plan.maxN, 1 << 19);
        assert.equal(plan.step, 2);
      }
      const before = { agents: w.agents.length, inits: w.inits.length };
      await prover.proveTransaction(tx, { keys: { small: material(15) } });
      await prover.proveTransaction(tx);
      assert.deepEqual({ agents: w.agents.length, inits: w.inits.length }, before, "the k=15 calls on the plan in force: no agent, no worker started");
      assert.equal(w.txs.at(-1).ring, w.inits.at(-1).ring.byteLength);
    } finally {
      prover.close();
    }
  });
}

test("k=17 whose full plan is refused: the same 2^17-row block on a worker at the largest smaller memory budget whose canary passes (half the create's first), its canary that smaller plan", async (t) => {
  pageGlobals(t);
  const w = standIn({ canary: (m, n) => (n === 1 ? "memory" : "pass") });
  const prover = await create(w, { profile: {} });
  try {
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    const next = w.inits.at(-1);
    assert.equal(next.profile.maxN, 1 << 17, "the circuit's own block");
    assert.equal(pagedMsmBlockRows({ k: 17, budgetBytes: next.totalBytes }), 1 << 17);
    assert.equal(next.totalBytes, w.inits[0].totalBytes / 2, "half the create's memory budget: the grid's largest");
    assert.ok(next.maxPages < w.inits[0].maxPages, "the ceiling follows the memory budget");
    assert.deepEqual({ step: prover.caps.gpu.ringPlan.step, canaries: prover.caps.gpu.ringPlan.canaries }, { step: 1, canaries: 2 });
    assert.equal(w.canaries.length, 2);
    assert.ok(w.canaries[1].bytes < w.canaries[0].bytes * 0.6, `${w.canaries[1].bytes} against ${w.canaries[0].bytes}`);
    // The k=17 circuit again: its plan stays (no restart).
    const inits = w.inits.length;
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(w.inits.length, inits);
  } finally {
    prover.close();
  }
});

test("a k=17 plan at a smaller memory budget, then a k=20 call: the k=20 circuit's own ladder (2^19 rows at 319 MiB where the device does not say its memory), never the k=17 plan's memory budget", async (t) => {
  pageGlobals(t);
  const w = standIn({ canary: (m, n) => (n === 1 ? "memory" : "pass") });
  const prover = await create(w, { profile: {} });
  try {
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(prover.caps.gpu.ringPlan.maxN, 1 << 17);
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    const last = w.inits.at(-1);
    assert.equal(last.profile.maxN, 1 << 19, prover.caps.gpu.ringReason);
    assert.equal(pagedMsmBlockRows({ k: 20, budgetBytes: last.totalBytes }), 1 << 19);
    assert.ok(last.totalBytes > 300 * 1048576, `${last.totalBytes}`);
    assert.equal(w.txs.at(-1).ring, last.ring.byteLength);
  } finally {
    prover.close();
  }
});

test("a canary refused at the same plans in two sessions: session limits the first time, a limit for the origin the second (the third session holds no canary there)", async (t) => {
  const g = pageGlobals(t);
  for (let session = 1; session <= 3; session++) {
    const w = standIn({ canary: "memory" });
    const prover = await create(w);
    try {
      await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      assert.equal(prover.caps.gpu.ringMaxN, 1 << 15, `session ${session}`);
      const held = w.canaries.map((c) => JSON.parse(c.mark).maxN);
      // Nothing took, so nothing is remembered: each session holds the same canaries (the full plan's, then 2^19 rows').
      if (session < 3) assert.deepEqual(held, [1 << 20, 1 << 19], `session ${session}`);
      else assert.deepEqual(held, [], "the origin's limit (the least whole refused twice) skips every canary");
      const stored = JSON.parse(g.data.get(LIMITS));
      assert.equal(!!stored.limit, session >= 2, `session ${session}`);
      if (session >= 2) assert.equal(stored.limit.maxN, 1 << 19, "the lowest of them");
      assert.equal(stored.plans ?? null, null);
    } finally {
      prover.close();
    }
  }
});

test("a ring the page cannot allocate (a RangeError): a session limit and a smaller plan, kept for the origin only on its repeat", async (t) => {
  const g = pageGlobals(t);
  const Real = globalThis.SharedArrayBuffer;
  // A renderer that refuses a buffer of more than 200 MiB: the 2^20 ring (160 MiB with its jobs) and up.
  globalThis.SharedArrayBuffer = class extends Real {
    constructor(n) {
      if (n > 150 * 1048576) throw new RangeError("Array buffer allocation failed");
      super(n);
    }
  };
  t.after(() => { globalThis.SharedArrayBuffer = Real; });
  for (const session of [1, 2, 3]) {
    const w = standIn();
    const prover = await create(w, { unstable: { ringCanary: false } });
    try {
      await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      assert.equal(prover.caps.gpu.ringMaxN, 1 << 19, `session ${session}`);
      // The 2^20 ring refused when made, then 2^19 rows: the first session's refusals
      // are its own (nothing remembered for the origin), the second's repeat them (the origin's limit, and the 2^19 plan
      // remembered behind it), the third goes to that plan at once.
      assert.equal(w.agents.length, 2, `session ${session}: the create's agent and the 2^19 one (a refused ring starts none)`);
      assert.equal(prover.caps.gpu.ringPlan.remembered, session === 3, `session ${session}`);
      const stored = JSON.parse(g.data.get(LIMITS));
      assert.equal(!!stored.limit, session >= 2, `session ${session}: the origin's on the repeat`);
      assert.equal(stored.plans?.["20"]?.totalBytes ?? null, session >= 2 ? 319 * 1048576 : null, `session ${session}`);
    } finally {
      prover.close();
    }
  }
});

import { createServer } from "node:http";
import { readFileSync as readFile } from "node:fs";
test("a page-compiled single-threaded module: a step down and the fall back compile from the bytes kept at create, nothing fetched after it", async (t) => {
  pageGlobals(t);
  const hits = [];
  let up = true;
  const out = new URL("../../../web/out/", import.meta.url);
  const server = createServer((req, res) => {
    hits.push(req.url);
    if (!up) { res.writeHead(503); return res.end(); }
    try {
      const body = readFile(new URL("." + req.url.split("?")[0], out));
      res.writeHead(200, { "content-type": "application/wasm", "content-length": body.length });
      res.end(body);
    } catch { res.writeHead(404); res.end(); }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}/`;
  const w = standIn({ answer: (m, n) => { if (n === 1) queueMicrotask(() => w.agents.at(-1).onmessage?.({ data: { lost: "the device was lost" } })); return new Promise((r) => setTimeout(() => r(ok(m)), 20)); } });
  const lines = [];
  const prover = await create(w, { profile: {}, compile: "page", threads: 1, assets: { base, wasmSimd: null, wasmThreadsSimd: null }, log: (l) => lines.push(l), unstable: { ringCanary: { refuseRows: 1 << 20 } } });
  try {
    assert.ok(lines.some((l) => /module compiled on the page/.test(l)), lines.filter((l) => /compil/.test(l)).join(" | "));
    const atCreate = hits.length;
    up = false;
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(hits.length, atCreate, `fetched after create: ${hits.slice(atCreate).join(", ")}`);
    assert.ok(w.inits.some((i) => i.profile?.maxN === 1 << 19), "it stepped down");
    for (const i of w.inits) assert.ok(i.module, `every worker started from the page's module (${i.totalBytes / 1048576} MiB)`);
  } finally {
    prover.close();
  }
});

test("unstable.ringCanary.refuseBytes (a test hook): a k=17 plan's canary of that many bytes or more taken as refused; the search bisects to the largest memory budget under it (the create's 512 MiB, 256 MiB, 64 MiB, 128 MiB: 128 MiB)", async (t) => {
  pageGlobals(t);
  const w = standIn();
  const prover = await create(w, { profile: {}, unstable: { ringCanary: { refuseBytes: 256 << 20 } } });
  try {
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(w.canaries.length, 4);
    const [full, half, eighth, quarter] = w.canaries.map((c) => c.bytes);
    assert.ok(full >= 256 << 20 && half >= 256 << 20 && quarter < 256 << 20 && eighth < 256 << 20, `${[full, half, eighth, quarter]}`);
    assert.ok(full > half && half > quarter && quarter > eighth);
    assert.deepEqual({ maxN: prover.caps.gpu.ringPlan.maxN, totalBytes: prover.caps.gpu.ringPlan.totalBytes, step: prover.caps.gpu.ringPlan.step, canaries: prover.caps.gpu.ringPlan.canaries }, { maxN: 1 << 17, totalBytes: 128 << 20, step: 1, canaries: 4 });
  } finally {
    prover.close();
  }
});

test("the search's canaries per growth: at most three below the refused plan, the last at the least memory budget where none passed yet", async (t) => {
  const g = pageGlobals(t);
  // The create's 512 MiB in Node; the grid below it 256, 128, 64, 40 MiB (the least that holds 2^17 rows); their canaries
  // hold about 619, 299, 139, 59 and 29 MiB.
  for (const [limit, chosen, count] of [[Infinity, 512, 1], [600, 256, 2], [200, 128, 4], [100, 64, 4], [50, 40, 4], [20, null, 4]]) {
    g.data.clear(); // each a first session: nothing remembered
    const w = standIn({ canary: (m) => (m.bytes >= limit * 1048576 ? "memory" : "pass") });
    const prover = await create(w, { profile: {} });
    try {
      await prover.proveTransaction(tx, { keys: { mid: material(17) } });
      assert.equal(w.canaries.length, count, `under ${limit} MiB: ${w.canaries.map((c) => (c.bytes / 1048576).toFixed(0))}`);
      assert.equal(prover.caps.gpu.ringPlan?.totalBytes ?? null, chosen === null ? null : chosen * 1048576, `under ${limit} MiB`);
    } finally {
      prover.close();
    }
  }
});

test("a plan whose memory budget the transaction's floor refuses (the module's budget code): raised, doubled, remembered for the origin with the plan, the call tried again and proved; the next session goes straight there", async (t) => {
  const g = pageGlobals(t);
  let answered = 0;
  const floor = 70 * 1048576;
  const answer = (w) => (m) => {
    // The module's estimate at a memory budget: refused under the floor, as the proof is.
    if (m.op === "estimate") return m.totalBytes < floor ? { pnpDone: true, id: m.id, ok: false, op: m.op, error: "floor", txCode: -27 } : { pnpDone: true, id: m.id, ok: true, op: "estimate", result: { fits: true } };
    answered++;
    const init = w.inits.at(-1);
    if (init.profile?.maxN === 1 << 17 && init.totalBytes < floor) {
      return { pnpDone: true, id: m.id, ok: false, op: m.op, error: "pnp: proveTransaction failed: transaction proof floor exceeds memory budget", txCode: -27 };
    }
    return ok(m);
  };
  // A plan an earlier session settled on for k=17 (a transaction with a lower floor): 40 MiB.
  const now = Date.now();
  g.data.set(LIMITS, JSON.stringify({ plans: { 17: { k: 17, totalBytes: 40 * 1048576, floorBytes: null, at: now, until: now + 86_400_000, browser: browserTag(), deviceMemory: null } } }));
  const w1 = standIn({ answer: (m) => answer(w1)(m) });
  const prover = await create(w1, { profile: {} });
  try {
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    const last = w1.inits.at(-1);
    assert.equal(last.profile.maxN, 1 << 17);
    assert.equal(last.totalBytes, 80 * 1048576, "40 MiB doubled to 80 MiB, over the floor");
    assert.equal(prover.caps.gpu.ringPlan.step, 1);
    assert.deepEqual(w1.canaries.map((c) => JSON.parse(c.mark).maxN), [1 << 17, 1 << 17], "40 MiB's canary, then 80 MiB's");
    assert.equal(w1.agents.length, 2, "the raise kept the 2^17 ring's agent: only the worker started again");
    const plan = JSON.parse(g.data.get(LIMITS)).plans["17"];
    // The floor is the transaction's own, kept for the origin; the memory budget stays the one the origin remembered (a raise
    // refuses nothing above it), and the next growth starts at the larger of the two.
    assert.deepEqual({ totalBytes: plan.totalBytes, floorBytes: plan.floorBytes }, { totalBytes: 40 * 1048576, floorBytes: 80 * 1048576 });
    // The next k=17 call proves at once.
    const before = answered;
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(answered, before + 1);
  } finally {
    prover.close();
  }
  // A new session: straight to 80 MiB, one canary, proved at once.
  const w2 = standIn({ answer: (m) => answer(w2)(m) });
  const again = await create(w2, { profile: {} });
  try {
    const before = answered;
    await again.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(answered, before + 1, "no budget refusal");
    assert.equal(w2.canaries.length, 1);
    assert.equal(w2.inits.at(-1).totalBytes, 80 * 1048576);
    assert.equal(again.caps.gpu.ringPlan.remembered, true);
  } finally {
    again.close();
  }
});

test("a remembered plan whose canary is refused now: the search goes on below it (not from the full plan); what it settles on is the session's on a first refusal, the origin's on the repeat", async (t) => {
  const g = pageGlobals(t);
  const now = Date.now();
  g.data.set(LIMITS, JSON.stringify({ plans: { 17: { k: 17, totalBytes: 256 * 1048576, floorBytes: null, at: now, until: now + 86_400_000, browser: browserTag(), deviceMemory: null } } }));
  for (const session of [1, 2]) {
    const w = standIn({ canary: (m) => (m.bytes >= 200 * 1048576 ? "memory" : "pass") });
    const prover = await create(w, { profile: {} });
    try {
      await prover.proveTransaction(tx, { keys: { mid: material(17) } });
      assert.equal(w.canaries.length, 2, "256 MiB's canary, then 128 MiB's: the full plan's never held");
      assert.ok(w.canaries[0].bytes < 400 * 1048576, "the first canary is the remembered plan's, not the full plan's");
      assert.equal(w.inits.at(-1).totalBytes, 128 * 1048576);
      assert.equal(JSON.parse(g.data.get(LIMITS)).plans["17"].totalBytes, (session === 1 ? 256 : 128) * 1048576, `session ${session}`);
    } finally {
      prover.close();
    }
  }
});

test("a plan remembered for the origin: the next session starts at it (one canary); not under another browser version or device memory, nor past its 7 days; resetRingLimits() forgets it", async (t) => {
  const g = pageGlobals(t);
  // The full plan's canary refused in two sessions: the second refusal is the origin's (a limit), and the memory budget the
  // search settles on behind it is remembered with it.
  const refuseFull = (m, n) => (n === 1 ? "memory" : "pass");
  for (const n of [1, 2]) {
    const w = standIn({ canary: refuseFull });
    const first = await create(w, { profile: {} });
    try {
      await first.proveTransaction(tx, { keys: { mid: material(17) } });
      assert.equal(w.inits.at(-1).totalBytes, 256 << 20);
      assert.equal(JSON.parse(g.data.get(LIMITS)).plans?.["17"]?.totalBytes ?? null, n === 2 ? 256 << 20 : null, `session ${n}`);
    } finally {
      first.close();
    }
  }
  const session = async (extra = {}) => {
    const w = standIn();
    const prover = await create(w, { profile: {}, ...extra });
    try {
      await prover.proveTransaction(tx, { keys: { mid: material(17) } });
      return { held: w.canaries.length, totalBytes: w.inits.at(-1).totalBytes, remembered: prover.caps.gpu.ringPlan?.remembered ?? null, prover };
    } finally {
      prover.close();
    }
  };
  const straight = await session();
  assert.deepEqual({ held: straight.held, totalBytes: straight.totalBytes, remembered: straight.remembered }, { held: 1, totalBytes: 256 << 20, remembered: true });
  // Another browser version: neither the limit nor the plan is this one's.
  const d = JSON.parse(g.data.get(LIMITS));
  g.data.set(LIMITS, JSON.stringify({ ...d, limit: { ...d.limit, browser: "Other/1" }, plans: { 17: { ...d.plans["17"], browser: "Other/1" } } }));
  const other = await session();
  assert.deepEqual({ held: other.held, totalBytes: other.totalBytes }, { held: 1, totalBytes: 512 << 20 }, "the full plan again (the create's 512 MiB in Node)");
  // Its period over.
  g.data.set(LIMITS, JSON.stringify(d));
  const later = await session({ unstable: { ringLimitNowMs: Date.now() + 8 * 86_400_000 } });
  assert.equal(later.totalBytes, 512 << 20);
  // Reset.
  g.data.set(LIMITS, JSON.stringify(d));
  const w4 = standIn();
  const reset = await create(w4, { profile: {} });
  try {
    await reset.resetRingLimits();
    assert.equal(JSON.parse(g.data.get(LIMITS) ?? "null")?.plans ?? null, null);
    await reset.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(w4.inits.at(-1).totalBytes, 512 << 20);
  } finally {
    reset.close();
  }
});

// ---------------------------------------------------------------------------
// The third review: a plan serves every circuit it holds; registered keys' sizes; device signals by rows; the floor
// from the module's estimate; the same ring kept at another memory budget; the kept modules.
// ---------------------------------------------------------------------------

const MB = 1048576;
const estimateOk = (m) => ({ pnpDone: true, id: m.id, ok: true, op: "estimate", result: { proofs: 1, kMax: 17, threads: 1, gpu: true, totalBytes: m.totalBytes, peakBytes: 1, concurrency: 1, ioBytes: 0, diskIoBytes: 0, wallMs: 1, wallMsLo: 1, wallMsHi: 1, bandLo: 1, bandHi: 1, bandAssumed: true, fits: true, scratchBytes: 0, scratchLimitBytes: 0 } });
const budgetRefused = (m) => ({ pnpDone: true, id: m.id, ok: false, op: m.op, error: "pnp: proveTransaction failed: transaction proof floor exceeds memory budget", txCode: -27 });

test("R1: a k=17 plan at a smaller memory budget, then transfers (deployed keys) and the k=17 contract in turn: every call on the plan in force, nothing restarted", async (t) => {
  pageGlobals(t);
  const w = standIn();
  const prover = await create(w, { profile: {}, unstable: { ringCanary: { refuseBytes: 300 * MB } } });
  try {
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(prover.caps.gpu.ringPlan.step, 1);
    const before = { agents: w.agents.length, inits: w.inits.length };
    for (let i = 0; i < 3; i++) {
      await prover.proveTransaction(tx);
      await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    }
    assert.deepEqual({ agents: w.agents.length, inits: w.inits.length }, before);
    assert.ok(w.txs.slice(-6).every((x) => !x.ringFixed || x.ring === w.inits.at(-1).ring.byteLength));
  } finally {
    prover.close();
  }
});

test("R1: a k=16 call after a k=17 plan at a smaller memory budget runs on it (its block held there); a k=20 call grows its own plan, and the k=17 contract after it runs on that one", async (t) => {
  pageGlobals(t);
  const w = standIn();
  // Canaries of 600 MiB or more refused: k=17 lands at 256 MiB, k=20 on half its block (2^19 rows at 319 MiB).
  const prover = await create(w, { unstable: { ringCanary: { refuseBytes: 600 * MB } } });
  try {
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    const before = { agents: w.agents.length, inits: w.inits.length };
    await prover.proveTransaction(tx, { keys: { small: material(16) } });
    assert.deepEqual({ agents: w.agents.length, inits: w.inits.length }, before, "k=16 on the k=17 plan");
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.caps.gpu.ringGrownForK, 20);
    assert.equal(w.agents.length, before.agents + 1, "one agent for the k=20 plan, no step back to the create's first");
    const after = { agents: w.agents.length, inits: w.inits.length };
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.deepEqual({ agents: w.agents.length, inits: w.inits.length }, after, "k=17 on the k=20 plan (2^19 rows hold its block)");
  } finally {
    prover.close();
  }
});

test("R1: a registered key (keyIds) the worker sizes once: the first call grows when the worker asks, later calls plan the ring before the worker sees them and restart nothing", async (t) => {
  pageGlobals(t);
  const w = standIn({ answer: (m) => {
    const init = w.inits.at(-1);
    if (!m.ringFixed && (init?.profile?.maxN ?? 0) < 1 << 17) return { pnpDone: true, id: m.id, ok: false, op: m.op, ringWanted: { k: 17 }, error: "a larger ring", keyKs: { "reg:v1": 17 } };
    return { ...ok(m), keyKs: { "reg:v1": 17 } };
  } });
  const prover = await create(w, { profile: {}, unstable: { ringCanary: { refuseBytes: 300 * MB } } });
  try {
    await prover.proveTransaction(tx, { keyIds: ["reg:v1"] });
    assert.equal(prover.caps.gpu.ringGrownForK, 17);
    const before = { agents: w.agents.length, inits: w.inits.length, txs: w.txs.length };
    for (let i = 0; i < 3; i++) await prover.proveTransaction(tx, { keyIds: ["reg:v1"] });
    assert.deepEqual({ agents: w.agents.length, inits: w.inits.length, txs: w.txs.length }, { ...before, txs: before.txs + 3 }, "one worker job a call, nothing restarted");
    // A new prover of the same page knows nothing yet: it learns the size from the worker's answer as the first did.
  } finally {
    prover.close();
  }
});

test("R2: the device out of memory mid-proof on a k=17 plan: a limit by rows (its GPU budget is the rows'), so the next k=17 call does not grow 2^17 rows at a smaller memory budget", async (t) => {
  const g = pageGlobals(t);
  const w = standIn({ answer: (m, n) => { if (n === 1) queueMicrotask(() => w.agents.at(-1).onmessage?.({ data: { lost: "the device ran out of memory", memory: true } })); return new Promise((r) => setTimeout(() => r(ok(m)), 20)); } });
  const prover = await create(w, { profile: {} });
  try {
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(prover.caps.gpu.ringMaxN, 1 << 15, "back on the create's ring");
    const limit = JSON.parse(g.data.get(LIMITS)).limit;
    assert.deepEqual({ maxN: limit.maxN, footprintBytes: limit.footprintBytes }, { maxN: 1 << 17, footprintBytes: null });
    const agents = w.agents.length, canaries = w.canaries.length;
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(w.agents.length, agents, "no 2^17 ring again, at any memory budget");
    assert.equal(w.canaries.length, canaries);
    assert.match(prover.caps.gpu.ringReason, /no ring of 131072 rows or more/);
  } finally {
    prover.close();
  }
});

test("R4: a transaction whose floor is over the create's memory budget: the module's estimate says so after the first refusal, and the call fails at once (no more workers, agents or canaries)", async (t) => {
  pageGlobals(t);
  const asked = [];
  const w = standIn({ answer: (m) => {
    if (m.op === "estimate") { asked.push(m.totalBytes); return budgetRefused(m); }
    return budgetRefused(m);
  } });
  const prover = await create(w, { profile: {}, unstable: { ringCanary: { refuseBytes: 300 * MB } } });
  try {
    const err = await prover.proveTransaction(tx, { keys: { mid: material(17) } }).then(() => null, (e) => e);
    assert.equal(err?.txCode, -27);
    assert.deepEqual(asked, [512 * MB], "one estimate: the create's memory budget is the first step up from 256 MiB");
    assert.deepEqual({ agents: w.agents.length, inits: w.inits.length, canaries: w.canaries.length, proofs: w.txs.filter((x) => x.op === "prove").length }, { agents: 2, inits: 2, canaries: 2, proofs: 1 });
  } finally {
    prover.close();
  }
});

test("R4: a floor raised over a plan's memory budget keeps its agent and ring (the same rows): only the worker starts again, within the call's deadline; the evictions of the refused attempt are the call's", async (t) => {
  const g = pageGlobals(t);
  const now = Date.now();
  g.data.set(LIMITS, JSON.stringify({ plans: { 17: { k: 17, totalBytes: 40 * MB, floorBytes: null, at: now, until: now + 86_400_000, browser: browserTag(), deviceMemory: null } } }));
  const w = standIn({ agentDelayMs: 1500, answer: (m) => {
    if (m.op === "estimate") return m.totalBytes < 70 * MB ? budgetRefused(m) : estimateOk(m);
    const init = w.inits.at(-1);
    if (init.profile?.maxN === 1 << 17 && init.totalBytes < 70 * MB) return { ...budgetRefused(m), evicted: [{ location: "old", bytes: 5 }] };
    return { ...ok(m), result: { ...ok(m).result, evicted: [{ location: "newer", bytes: 7 }] } };
  } });
  const prover = await create(w, { profile: {} });
  try {
    const t0 = Date.now();
    const r = await prover.proveTransaction(tx, { keys: { mid: material(17) }, deadlineMs: 4000 });
    assert.ok(Date.now() - t0 < 4000);
    assert.equal(w.inits.at(-1).totalBytes, 80 * MB);
    assert.equal(w.agents.length, 2, "the create's agent and the 2^17 one: the raise started none");
    assert.deepEqual(r.evicted.map((e) => e.location).sort(), ["newer", "old"]);
  } finally {
    prover.close();
  }
});

test("R3: a page-compiled single-threaded module keeps the create's module and the one in use only", async (t) => {
  pageGlobals(t);
  const out = new URL("../../../web/out/", import.meta.url);
  const server = createServer((req, res) => {
    try {
      const body = readFile(new URL("." + req.url.split("?")[0], out));
      res.writeHead(200, { "content-type": "application/wasm", "content-length": body.length });
      res.end(body);
    } catch { res.writeHead(404); res.end(); }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}/`;
  // Canaries of 600 MiB or more refused: k=17 at 256 MiB, k=20 on 2^19 rows at 319 MiB (the device not saying its memory).
  const w = standIn({ canary: (m) => (m.bytes >= 600 * MB ? "memory" : "pass") });
  const prover = await create(w, { profile: {}, compile: "page", threads: 1, assets: { base, wasmSimd: null, wasmThreadsSimd: null } });
  try {
    const kept = prover["compiledAt"];
    const createPages = w.inits[0].maxPages;
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    const first = w.inits.at(-1).maxPages;
    assert.notEqual(first, createPages);
    assert.deepEqual([...kept.keys()].sort(), [createPages, first].sort());
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    const second = w.inits.at(-1).maxPages;
    assert.notEqual(second, first);
    assert.deepEqual([...kept.keys()].sort(), [createPages, second].sort(), "the k=17 plan's module let go");
    for (const i of w.inits) assert.ok(i.module, "every worker started from a page-compiled module");
  } finally {
    prover.close();
  }
});

// The fourth review: what is remembered for the origin, and whose floor a refusal raises.

test("Q2: the device lost (not for its memory) on the full k=20 plan: the smaller plan is the session's, and the next session tries the full plan again", async (t) => {
  const g = pageGlobals(t);
  let lost = false;
  let w = standIn({ answer: (m) => {
    const agent = w.agents.at(-1);
    if (!lost && agent.profile?.maxN === 1 << 20) { lost = true; queueMicrotask(() => agent.onmessage?.({ data: { lost: "the device was lost" } })); return new Promise((r) => setTimeout(() => r(ok(m)), 20)); }
    return ok(m);
  } });
  let prover = await create(w);
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.equal(prover.caps.gpu.ringPlan.maxN, 1 << 19, "this session: below the 2^20 rows its loss limits");
    assert.equal(JSON.parse(g.data.get(LIMITS) ?? "{}").plans ?? null, null, "nothing remembered for the origin");
  } finally {
    prover.close();
  }
  w = standIn();
  prover = await create(w);
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.deepEqual({ maxN: prover.caps.gpu.ringPlan.maxN, step: prover.caps.gpu.ringPlan.step }, { maxN: 1 << 20, step: 0 });
  } finally {
    prover.close();
  }
});

test("Q4: a transfer refused by its floor on a k=17 plan below the full one goes back to the create's plan for that call; nothing is recorded as the k=17 circuit's floor", async (t) => {
  const g = pageGlobals(t);
  const estimates = [];
  const w = standIn({ canary: (m, n) => (n === 1 ? "memory" : "pass"), answer: (m) => {
    const init = w.inits.at(-1);
    const transfer = !m.keys || Object.keys(m.keys).length === 0;
    if (m.op === "estimate") { estimates.push(m.totalBytes); return estimateOk(m); }
    if (transfer && init.totalBytes < 400 * MB) return budgetRefused(m);
    return ok(m);
  } });
  const prover = await create(w, { profile: {} });
  try {
    await prover.proveTransaction(tx, { keys: { mid: material(17) } });
    assert.equal(w.inits.at(-1).totalBytes, 256 * MB);
    await prover.proveTransaction(tx);
    assert.equal(w.inits.at(-1).totalBytes, w.inits[0].totalBytes, "the transfer proved on the create's plan");
    assert.equal(prover.caps.gpu.ringPlan, null);
    assert.deepEqual(estimates, [], "no floor searched for another circuit's plan");
    assert.equal(JSON.parse(g.data.get(LIMITS) ?? "{}").plans?.["17"]?.floorBytes ?? null, null);
  } finally {
    prover.close();
  }
});

// For k ≥ 20 the ladder goes from the full plan to half the block at once: 2^20 rows on less memory read the same scratch, took the same time and held more.

test("k=20, full plan refused: half the block at once — two canaries, never a 2^20 plan on less memory", async (t) => {
  const g = pageGlobals(t);
  for (const refuse of [{ refuseRows: 1 << 20 }, { refuseBytes: 600 * MB }]) {
    g.data.clear();
    const w = standIn();
    const prover = await create(w, { unstable: { ringCanary: refuse } });
    try {
      await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
      const held = w.canaries.map((c) => JSON.parse(c.mark));
      assert.deepEqual(held.map((m) => m.maxN), [1 << 20, 1 << 19], JSON.stringify(refuse));
      assert.deepEqual({ maxN: prover.caps.gpu.ringPlan.maxN, totalBytes: prover.caps.gpu.ringPlan.totalBytes, step: prover.caps.gpu.ringPlan.step, canaries: prover.caps.gpu.ringPlan.canaries }, { maxN: 1 << 19, totalBytes: 319 * MB, step: 2, canaries: 2 });
      assert.ok(w.inits.every((i) => i.profile?.maxN !== 1 << 20 || i.totalBytes === w.inits[0].totalBytes), "no worker started for 2^20 rows below the create's memory budget");
    } finally {
      prover.close();
    }
  }
});

test("k=20: an older version's remembered 2^20 plan below the full one is honoured as half the block — no full-plan canary — and the origin's record is rewritten to it", async (t) => {
  const g = pageGlobals(t);
  const now = Date.now();
  const w = standIn();
  // Node's create is 512 MiB: a remembered 384 MiB stands for any memory budget between half the block's and the full plan's
  // (an older version's 512 or 320 MiB under a 1 GiB create).
  g.data.set(LIMITS, JSON.stringify({ plans: { 20: { k: 20, totalBytes: 384 * MB, floorBytes: null, at: now, until: now + 86_400_000, browser: browserTag(), deviceMemory: null } } }));
  const prover = await create(w);
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.deepEqual(w.canaries.map((c) => JSON.parse(c.mark).maxN), [1 << 19], "straight to half the block");
    assert.deepEqual({ maxN: prover.caps.gpu.ringPlan.maxN, totalBytes: prover.caps.gpu.ringPlan.totalBytes, remembered: prover.caps.gpu.ringPlan.remembered }, { maxN: 1 << 19, totalBytes: 319 * MB, remembered: true });
    assert.equal(JSON.parse(g.data.get(LIMITS)).plans["20"].totalBytes, 319 * MB, "the record now names the plan taken");
  } finally {
    prover.close();
  }
  // The next session: at once, one canary, the record as it is.
  const w2 = standIn();
  const again = await create(w2);
  try {
    await again.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.deepEqual(w2.canaries.map((c) => JSON.parse(c.mark).maxN), [1 << 19]);
    assert.equal(again.caps.gpu.ringPlan.totalBytes, 319 * MB);
  } finally {
    again.close();
  }
});

test("k=20 with a floor a transaction raised over half the block's memory budget: the plan at that floor, not half the block", async (t) => {
  const g = pageGlobals(t);
  const now = Date.now();
  g.data.set(LIMITS, JSON.stringify({ plans: { 20: { k: 20, totalBytes: 319 * MB, floorBytes: 400 * MB, at: now, until: now + 86_400_000, browser: browserTag(), deviceMemory: null } } }));
  const w = standIn();
  const prover = await create(w);
  try {
    await prover.proveTransaction(tx, { keys: { heavy: material(20) } });
    assert.deepEqual({ maxN: prover.caps.gpu.ringPlan.maxN, totalBytes: prover.caps.gpu.ringPlan.totalBytes }, { maxN: 1 << 20, totalBytes: 400 * MB });
    assert.deepEqual(w.canaries.map((c) => JSON.parse(c.mark).maxN), [1 << 20], "one canary, at the floor");
  } finally {
    prover.close();
  }
});
