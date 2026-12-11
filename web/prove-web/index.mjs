// A dapp's page proving a transaction with `@cardananium/prover-web` (Prover.create,
// caps, estimateTransaction, proveTransaction) on the page itself — the host a
// tab the user may leave gives the prover. Driven by e2e/browser/run-web.mjs,
// which lays the published packages out under web/out/prove-web/pnp/
// (pnp-copy-assets: a module worker resolves no bare specifier) and the
// fixture under web/out/prove-web/fixtures/, and serves web/ with COOP/COEP.
//
// Settings in the query: THREADS (0), GPU (auto|true|false), NTT (log2),
// RUNS (3), FIXTURE (shielded-transfer), SEED (42), SOURCE (the artefact
// mirror; the network's bucket without it).
//
// Lines, as the example extension's page prints them (packages/chrome/example/page.js):
//
//   PNP-VIS <json>       {state, atMs} at load and on every visibilitychange
//   PNP-CAPS <json>      the prover's caps (+ openMs)
//   PNP-WORKER <json>    the prover worker answered its init: it runs, before the first run
//   PNP-LOG <text>       the worker's own lines
//   PNP-ESTIMATE <json>  estimateTransaction's answer
//   PNP-DONE <json>      {run (0 is the cold one), fixture, seed, len, ms, roundTripMs, digest, golden, same,
//                        proofs, memMiB, peakMiB, events, txProofEvents, progress, visStart, visEnd, hiddenMs, atMs}
//   PNP-PIP <json>       the progress window: {opened, crossOriginIsolated, pipCrossOriginIsolated, atMs} | {opened: false, error} | {closed}
//   PNP-ERROR <text>
//   PNP-REPORT <json>    the whole session, once, at the end
//
// Progress and events are counted, not printed: a dapp's tab does not log
// ten lines a second, and this one is measured hidden.
import { T0, since, settings, say, trackVisibility, visEvents, runWindow, fixtureBytes, goldenOf, doneLine } from "./common.mjs";

trackVisibility();
const s = settings();
const $ = (id) => document.getElementById(id);
const report = { page: "web", settings: s, caps: null, estimate: null, runs: [], vis: visEvents, pip: null, errors: [] };

// The progress window (Document Picture-in-Picture): a window of its own,
// always on top, in this page's process; it needs a user's activation, which
// the harness gives with a real click over CDP (`run-web.mjs --pip`).
let pip = null;
const counter = () => `run ${report.runs.length}/${s.runs}${report.runs.length ? `, last ${report.runs[report.runs.length - 1].ms} ms` : ""}`;
const showCounter = () => {
  $("status").textContent = counter();
  if (pip) pip.document.getElementById("n").textContent = counter();
};
$("pip").onclick = async () => {
  try {
    if (!("documentPictureInPicture" in window)) throw new Error("no documentPictureInPicture in this browser");
    const w = await window.documentPictureInPicture.requestWindow({ width: 280, height: 80 });
    w.document.body.innerHTML = `<div id="n" style="font: 15px ui-monospace, Menlo, monospace; margin: 12px"></div>`;
    w.addEventListener("pagehide", () => {
      say("PNP-PIP", { closed: true, atMs: since() });
      pip = null;
    });
    pip = w;
    report.pip = { opened: true, crossOriginIsolated: self.crossOriginIsolated, pipCrossOriginIsolated: w.crossOriginIsolated, atMs: since() };
    showCounter();
  } catch (err) {
    report.pip = { opened: false, error: `${err?.name ?? "Error"}: ${err?.message ?? err}`, atMs: since() };
  }
  say("PNP-PIP", report.pip);
};

try {
  const { Prover } = await import("../out/prove-web/pnp/web/index.js");
  const t0 = performance.now();
  const prover = await Prover.create({
    network: "testnet-02",
    source: s.source,
    threads: s.threads,
    gpu: s.gpu,
    unstable: { gpuNttMinLogN: s.ntt },
    log: (line) => say("PNP-LOG", line),
  });
  report.caps = prover.caps;
  say("PNP-CAPS", { ...prover.caps, openMs: Math.round(performance.now() - t0) });
  // `caps.module.abi` is the worker's answer to its init: the worker that proves is running.
  say("PNP-WORKER", { running: prover.caps.module.abi > 0, abi: prover.caps.module.abi, threads: prover.caps.threads.running, compiled: prover.caps.module.compiled, gpu: prover.caps.gpu.installed });
  const tx = await fixtureBytes(s.fixture);
  const golden = await goldenOf(s.fixture);
  report.estimate = await prover.estimateTransaction(tx);
  say("PNP-ESTIMATE", report.estimate);
  for (let run = 0; run < s.runs; run++) {
    const counts = { events: 0, txProofEvents: 0, progress: 0 };
    const w = runWindow();
    const t0 = performance.now();
    const r = await prover.proveTransaction(tx, {
      unstable: { seed: s.seed },
      onProgress: () => counts.progress++,
      onEvent: (e) => {
        counts.events++;
        if (e.kind === 9) counts.txProofEvents++;
      },
    });
    const done = doneLine({ run, fixture: s.fixture, seed: s.seed, golden, r, roundTripMs: Math.round(performance.now() - t0), counts, vis: w.end() });
    report.runs.push(done);
    say("PNP-DONE", done);
    showCounter();
  }
  prover.close();
} catch (err) {
  report.errors.push(String(err?.message ?? err));
  say("PNP-ERROR", String(err?.stack ?? err));
}
report.wallMs = Math.round(performance.now() - T0);
say("PNP-REPORT", report);
