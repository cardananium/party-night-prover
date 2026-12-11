// The offscreen document: a real extension PAGE, so it can construct a Worker.
//
// It does not prove either. It spawns the dedicated worker that does, because
// `FileSystemFileHandle.prototype.createSyncAccessHandle` is
// `[Exposed=DedicatedWorker]` — measured absent on the prototype here and in the
// service worker, and present in the worker. This document was measured alive
// at 150 s with a worker doing 120 s of unbroken synchronous work, which is the
// runway a k=15 proof needs and the service worker does not have.

const REPORT = "http://127.0.0.1:8951/report";
const T0 = Date.now();
const post = (s) => fetch(REPORT, { method: "POST", body: s }).catch(() => {});

post(
  [
    "## OFFSCREEN DOCUMENT context",
    `crossOriginIsolated = ${crossOriginIsolated}`,
    `typeof Worker       = ${typeof Worker}`,
    `createSyncAccessHandle on prototype = ${
      typeof FileSystemFileHandle !== "undefined"
        ? typeof FileSystemFileHandle.prototype.createSyncAccessHandle !== "undefined"
        : "n/a"
    }  (false on a document is expected — the worker is what matters)`,
  ].join("\n")
);

// The GPU, if this profile has one.
//
// Three agents, and this document is the only one that can arrange them: the
// service worker has WebGPU but no `Worker` constructor, and the prover blocks
// on `Atomics.wait` inside one synchronous wasm call so it cannot be the agent
// that owns the device — `mapAsync` resolves on the calling agent's event loop.
//
// Everything here is best-effort. A profile with no adapter, or no
// cross-origin isolation, gets `ring = null`, the module answers UNAVAILABLE
// once, and every MSM goes to blst. That is a supported configuration.
let gpuAgent = null;
async function startGpu() {
  try {
    const { makeRing } = await import("./pnp-ring.mjs");
    // Sized for the largest MSM a k=15 proof issues, with headroom: the
    // extended domain pushes the biggest MSM above 2^k.
    const ring = makeRing(profile.maxN, profile.maxBatch);
    const gpu = gpuAgent = new Worker("gpu-agent.js", { type: "module" });
    const ready = await new Promise((resolve) => {
      const t = setTimeout(() => resolve(null), 15000);
      gpu.onmessage = (e) => {
        if (e.data.ready) {
          clearTimeout(t);
          resolve(e.data);
        }
      };
      gpu.onerror = (e) => {
        clearTimeout(t);
        post(`[offscreen] gpu agent error: ${e.message}`);
        resolve(null);
      };
      gpu.postMessage({ cmd: "attach", sab: ring, verify: false, profile });
    });
    if (!ready || !ready.gpu) {
      post(`[offscreen] no GPU agent; proving on blst${ready ? "" : " (agent did not report ready)"}`);
      gpu.terminate(); gpuAgent = null;
      return null;
    }
    post(`[offscreen] GPU agent ready: ${ready.device}`);
    return ring;
  } catch (err) {
    post(`[offscreen] GPU unavailable, proving on blst: ${err}`);
    return null;
  }
}

// Threads: the prover worker asks for a pool of this size on the threads
// build and this document creates the workers — a nested worker would start
// through the prover worker's event loop, which is blocked inside the proof.
//
// The GPU bridge and the pool are composed: the loader hands the ring to
// every thread worker it spawns and the threads serialise their MSMs on the
// ring's lock word, so with a pool AND a ready GPU agent the ring stays on.
// Either half alone is a supported configuration — no agent, and the pool
// proves on blst; THREADS = 1, and the bridge runs alone.
const { ThreadWorkerSupervisor, executionProfile, probeBrowser, pagedMsmBlockRows, pickModule } = await import("./pnp-loader.mjs");
const browser = await probeBrowser("offscreen-document");
// The paged run's configuration is read BEFORE the profile is built, because
// the ring the GPU agent serves is sized from the profile (`maxN`) and the
// paged prover's MSM block is not the resident k=15 default (with a ring of 2^15
// points, only 8 of 150 MSMs reached the GPU at k=22). `paged.json` in the
// bundle: `{budgetMiB}` pins a budget, `{k}` names the key's k,
// `false` switches the paged run off; absent means the auto budget at k=15.
const paged = await fetch(chrome.runtime.getURL("paged.json"))
  .then((r) => (r.ok ? r.json() : { auto: true, witnessBytes: 512 }))
  .catch(() => ({ auto: true, witnessBytes: 512 }));
// The ring is sized for the paged MSM block (`pagedMsmBlockRows`, the
// transcription of `Budget::msm_block_rows_for(n, 1)`): the block the budget
// gives the key's k, or `min(n, 2^20)` under the auto budget (the split
// saturates the blocks before it fills the tier). The ring and the agent's
// input copy live OUTSIDE the module, so `memoryBudgetBytes` grows by exactly
// their growth over the resident default and the prover's own share
// (`profile.maxPages`) is what it always was; the agent's GPU budget covers
// one block's bases, scalars and buckets (256 B a point, never under the
// 96 MiB default). At the shipped default (k=15, auto) nothing changes.
function pagedProfile(options = {}) {
  const base = executionProfile(browser, options);
  if (!paged) return base;
  const k = Number.isInteger(paged.k) ? paged.k : 15;
  const budgetBytes = paged.budgetMiB ? paged.budgetMiB * 1048576 : 0;
  const msmBlockRows = pagedMsmBlockRows({ k, budgetBytes });
  if (msmBlockRows <= base.maxN) return base;
  const probe = executionProfile(browser, { ...options, msmBlockRows, memoryBudgetBytes: 0xffffffff });
  const gpuMemoryBytes = Math.max(base.gpuMemoryBytes, msmBlockRows * 256);
  const memoryBudgetBytes = base.memoryBudgetBytes
    + (probe.ringBytes + probe.agentInputBytes) - (base.ringBytes + base.agentInputBytes)
    + (gpuMemoryBytes - base.gpuMemoryBytes);
  const p = executionProfile(browser, { ...options, msmBlockRows, memoryBudgetBytes, gpuMemoryBytes, baseCacheBytes: base.baseCacheBytes });
  if (p.maxPages !== base.maxPages) throw new Error(`pnp: the paged ring changed the prover's share (${p.maxPages} vs ${base.maxPages} pages)`);
  return p;
}
const profile = pagedProfile();
const THREADS = profile.threads;
post(`[offscreen] profile: threads ${THREADS}, ring maxN 2^${Math.log2(profile.maxN)} (msmBlockRows ${profile.msmBlockRows}), ring ${(profile.ringBytes / 1048576).toFixed(1)} MiB + agent copy ${(profile.agentInputBytes / 1048576).toFixed(1)} MiB, gpu ${(profile.gpuMemoryBytes / 1048576).toFixed(0)} MiB, prover maxPages ${profile.maxPages} (${(profile.maxPages * 65536 / 1048576).toFixed(0)} MiB)`);
document.addEventListener("visibilitychange", () => gpuAgent?.postMessage({cmd: "profile",
  profile: pagedProfile({mode: document.hidden ? "sustained" : "interactive"})}));
window.addEventListener("pagehide", () => gpuAgent?.postMessage({cmd: "trim"}));
const ring = await startGpu();
if (THREADS > 1) post(`[offscreen] threads: ${THREADS}, GPU bridge ${ring ? "on (composed with the pool)" : "off"}`);
// A k sweep instead of the gate, when one has been asked for.
//
// The switch is a FILE IN THE BUNDLE, `k-sweep.json`, written by
// `e2e/browser/run-ext.mjs` before the extension is loaded; absent means run
// the gate. A file and not `chrome.storage`, because the service worker opens
// this document as soon as it starts and there is no moment between the two in
// which a harness could reliably write storage first — a switch with a race in
// it is a switch that sometimes runs the wrong thing.
//
// One FRESH worker per k. A trap kills the worker and this document survives,
// which is what makes the ceiling readable at all — see k-sweep-worker.js.
const sweep = await fetch(chrome.runtime.getURL("k-sweep.json"))
  .then((r) => (r.ok ? r.json() : null))
  .catch(() => null);
if (sweep) {
  const { from = 13, to = 23, maxMib = 0, timeoutMs = 900000 } = sweep;
  post(`## K SWEEP in the offscreen document, k=${from}..${to}${maxMib ? `, capped at ${maxMib} MiB` : ""}`);
  post(`## narrow control circuit; its bytes match no golden and are not meant to`);
  const url = chrome.runtime.getURL("pnp_wasm_stand.wasm");
  let ceiling = null;
  for (let k = from; k <= to; k++) {
    const r = await new Promise((resolve) => {
      const kw = new Worker("k-sweep-worker.js", { type: "module" });
      // Three ways this ends, and all three are answers: a report, an error
      // event (the worker died), or the timeout (it is still going, which at
      // these sizes is its own kind of no).
      const done = (v) => { clearTimeout(t); kw.terminate(); resolve(v); };
      const t = setTimeout(() => done({ k, phase: "timeout" }), timeoutMs);
      kw.onmessage = (ev) => done(ev.data);
      kw.onerror = (ev) => done({ k, phase: "died", error: ev.message || "worker error" });
      kw.postMessage({ wasm: url, k, maxMib });
    });
    const MiB = (b) => (b == null ? "—" : `${(b / 1048576).toFixed(1)} MiB`);
    post(
      `k=${String(k).padStart(2)}  ${String(r.phase).padEnd(7)}  setup ${MiB(r.setup_peak_live).padStart(10)}` +
        `  proof ${MiB(r.proof_peak_live).padStart(10)}  linear ${MiB(r.proof_linear).padStart(10)}` +
        `  ${r.ms ?? "—"} ms${r.error ? `  ${r.error}` : ""}`
    );
    if (r.phase !== "ok") { ceiling = k; break; }
  }
  post(ceiling === null
    ? `## K SWEEP: no ceiling up to k=${to}`
    : `## K SWEEP: ceiling k=${ceiling}; the largest that completes in this extension is k=${ceiling - 1}`);
} else {

// The paged prover runs after the gate in the same worker: the k=15 proof
// (witness 512), its bytes compared to the resident path's, plus the k=13
// goldens through the paged path. The DEFAULT is the auto budget: none is
// pinned — the worker derives the total from the profile's ceiling
// (`autoBudget`), the module splits it between the body and a RAM tier in
// linear memory, the index goes into memory when the spare holds it, and the
// report says how many bytes reached OPFS (zero, when the tier covers the
// scratch). A `paged.json` in the bundle pins a budget instead
// (`{budgetMiB: 256}`), overrides the witness size, or switches the run off
// with `false`.
// (`paged` was read above, before the profile: the ring is sized from it.)
const w = new Worker("prover-worker.js", { type: "module" });
const supervisor = new ThreadWorkerSupervisor(w, (err) => post(`[offscreen] worker error: ${err}`));
// Progress and events (module ABI 6 and later): the worker's loader
// `postMessage`s `{pnpProgress}` / `{pnpEvent}` out of the proof — a message
// SENT from a blocked worker is delivered — and this document relays them to
// whoever asked: every extension context that listens on
// `chrome.runtime.onMessage` (a popup, the service worker) gets each one as
// it comes, and the harness report gets every event and one progress line per
// second (the channel runs at ~100 ms, more than a log wants).
// `relayProgress` is the whole relay; a page that embeds the prover replaces
// it with its own sink.
let progressLogged = 0;
function relayProgress(msg) {
  try {
    chrome.runtime.sendMessage(msg).catch(() => {});
  } catch {
    // No listener, or no runtime (the harness page): the report still gets it.
  }
  const p = msg.pnpProgress;
  if (p) {
    const at = Date.now();
    if (at - progressLogged >= 1000 || p.phase === p.phases - 1) {
      progressLogged = at;
      const pct = p.bytesPlanned > 0 ? `${((100 * p.bytesDone) / p.bytesPlanned).toFixed(1)}%` : "—";
      post(`[progress +${p.ms}ms] phase ${p.phase}/${p.phases} ${p.phaseName}: ${(p.bytesDone / 1048576).toFixed(1)} of ${(p.bytesPlanned / 1048576).toFixed(1)} MiB (${pct}), ${p.blocksDone} blocks`);
    }
  } else if (msg.pnpEvent) {
    const ev = msg.pnpEvent;
    post(`[event +${ev.ms}ms] ${ev.name}${ev.phaseName ? ` ${ev.phaseName}` : ""}${ev.route ? ` ${ev.route}` : ""} a=${ev.a} b=${ev.b}`);
  }
}
// The transaction leg: `tx.json` in the bundle names what to run —
// `{"names": ["shielded-transfer", …], "source": "<base URL the artefacts are
// fetched from>", "seed": 42, "maxPages": 16384}` (the fixtures and their
// goldens are `tx/<name>.unproven` and `tx/goldens.txt`, packaged by
// scripts/build-wasm.sh; the artefacts are NOT in the bundle — a local mirror
// of the zk-params cache serves `source`, or the network's bucket does).
// Absent, or `false`: no transaction leg. It runs AFTER the goldens worker's
// `pnpDone`, in a second worker over the transaction module, so the two
// instances never share the ceiling.
const txConfig = await fetch(chrome.runtime.getURL("tx.json"))
  .then((r) => (r.ok ? r.json() : null))
  .catch(() => null);
function startTxLeg() {
  if (!txConfig) return;
  const tw = new Worker("prover-worker.js", { type: "module" });
  const tsup = new ThreadWorkerSupervisor(tw, (err) => post(`[offscreen] tx worker error: ${err}`));
  tw.onmessage = (e) => {
    if (tsup.handle(e.data)) return;
    if (e.data?.pnpProgress || e.data?.pnpEvent) {
      relayProgress(e.data);
      return;
    }
    if (e.data?.pnpDone) {
      post(e.data.ok ? "[offscreen] transaction leg finished" : `[offscreen] transaction leg failed: ${e.data.error ?? e.data.reason ?? "gate failed"}`);
      try { chrome.runtime.sendMessage({ pnpTxDone: e.data }).catch(() => {}); } catch {}
      tsup.dispose();
      return;
    }
    post(e.data);
  };
  try {
    tw.postMessage({
      // The stand build of the host module: it carries the transaction and the
      // seeded entry point the goldens' leg proves through.
      wasm: chrome.runtime.getURL("pnp_wasm_stand.wasm"),
      tx: {
        network: txConfig.network ?? "testnet-02",
        source: txConfig.source,
        fixtures: chrome.runtime.getURL("tx"),
        goldens: chrome.runtime.getURL("tx/goldens.txt"),
        names: txConfig.names ?? ["shielded-transfer"],
        seed: txConfig.seed ?? 42,
        maxPages: txConfig.maxPages ?? 16384,
      },
    });
  } catch (err) {
    tsup.fail(err);
  }
}
w.onmessage = (e) => {
  if (supervisor.handle(e.data)) return;
  if (e.data?.pnpProgress || e.data?.pnpEvent) {
    relayProgress(e.data);
    return;
  }
  if (e.data?.pnpDone) {
    post(e.data.ok ? "[offscreen] prover finished" : `[offscreen] prover failed: ${e.data.error ?? "proof gate failed"}`);
    supervisor.dispose();
    gpuAgent?.postMessage({cmd: "trim"});
    startTxLeg();
    return;
  }
  post(e.data);
};
try {
  w.postMessage({
    // The best variant this engine runs that the bundle carries (the `_simd`
    // build where WebAssembly SIMD validates, the plain one elsewhere), of the
    // stand modules: this extension runs the golden circuits (`scripts/build-wasm.sh
    // stand`, `stand-threads`).
    wasm: (await pickModule((name) => chrome.runtime.getURL(name.replace(/^(pnp_wasm(?:_threads)?)/, "$1_stand")), { threads: THREADS })).url,
    goldens: chrome.runtime.getURL("goldens.txt"),
    ring,
    threads: THREADS, profile, paged,
  });
} catch (err) {
  supervisor.fail(err);
}
}

let n = 0;
setInterval(() => post(`[offscreen +${Date.now() - T0}ms] alive, beat ${++n}`), 10000);
