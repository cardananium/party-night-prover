// A dapp's page that proves through the example extension
// (packages/chrome/example): content script -> the service worker's relay ->
// the offscreen document, which hosts `@cardananium/prover-web`'s prover in the
// extension's process. The page speaks the content script's protocol
// (example/content.js): `window.postMessage({pnpContent: {op, tx (base64),
// seed, id}})` and back `{pnpContentEvent}`, `{pnpContentDone: {id, ok,
// result | error}}`. `open` carries the prover's config (`{prover}`), so the
// offscreen document proves from the mirror the harness serves.
//
// Driven by `e2e/browser/run-web.mjs --relay`, which loads the example with
// `auto: false` (its own page neither opens nor proves) and serves this page
// on 127.0.0.1, where the content script runs. The settings and the lines are
// index.mjs's (THREADS, GPU, NTT, RUNS, FIXTURE, SEED, SOURCE; PNP-VIS, -CAPS,
// -ESTIMATE, -DONE, -ERROR, -REPORT); `ms` is the module's time in the
// offscreen document's worker, `roundTripMs` this page's.
import { T0, settings, say, trackVisibility, visEvents, runWindow, fixtureBytes, goldenOf, doneLine } from "./common.mjs";

// Listening before anything is awaited: the content script runs at
// document_idle, after this module's first turn, and says it is ready once.
const pending = new Map();
let ready;
const contentReady = new Promise((r) => (ready = r));
window.addEventListener("message", (e) => {
  if (e.source !== window) return;
  const d = e.data;
  if (d?.pnpContentReady) ready(true);
  if (d?.pnpContentEvent) pending.get(d.pnpContentEvent.id)?.onEvent(d.pnpContentEvent);
  if (d?.pnpContentDone) {
    const job = pending.get(d.pnpContentDone.id);
    if (!job) return;
    pending.delete(d.pnpContentDone.id);
    if (d.pnpContentDone.ok) job.resolve(d.pnpContentDone.result);
    else job.reject(new Error(`${d.pnpContentDone.error}${d.pnpContentDone.reason ? ` (${d.pnpContentDone.reason})` : ""}`));
  }
});
let nextId = 0;
const call = (op, fields = {}, onEvent = () => {}) =>
  new Promise((resolve, reject) => {
    const id = `dapp-${++nextId}`;
    pending.set(id, { resolve, reject, onEvent });
    window.postMessage({ pnpContent: { op, id, ...fields } }, "*");
  });

const toBase64 = (bytes) => {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};

trackVisibility();
const s = settings();
const report = { page: "relay", settings: s, caps: null, estimate: null, runs: [], vis: visEvents, errors: [] };
try {
  const seen = await Promise.race([contentReady, new Promise((r) => setTimeout(() => r(false), 20000))]);
  if (!seen) throw new Error("no content script answered in 20 s: is the example extension loaded, and is this page under http://127.0.0.1/*?");
  const t0 = performance.now();
  report.caps = await call("open", { prover: { network: "testnet-02", source: s.source, threads: s.threads, gpu: s.gpu, unstable: { gpuNttMinLogN: s.ntt } } });
  say("PNP-CAPS", { ...report.caps, openMs: Math.round(performance.now() - t0) });
  const bytes = await fixtureBytes(s.fixture);
  const tx = toBase64(bytes);
  const golden = await goldenOf(s.fixture);
  report.estimate = await call("estimate", { tx });
  say("PNP-ESTIMATE", report.estimate);
  for (let run = 0; run < s.runs; run++) {
    const counts = { events: 0, txProofEvents: 0, progress: 0 };
    const w = runWindow();
    const t1 = performance.now();
    const r = await call("prove", { tx, seed: s.seed }, (ev) => {
      if (ev.kind === "progress") counts.progress++;
      if (ev.kind === "event") {
        counts.events++;
        if (ev.event?.kind === 9) counts.txProofEvents++;
      }
    });
    const done = doneLine({ run, fixture: s.fixture, seed: s.seed, golden, r, roundTripMs: Math.round(performance.now() - t1), counts, vis: w.end() });
    report.runs.push(done);
    say("PNP-DONE", done);
    document.getElementById("status").textContent = `run ${report.runs.length}/${s.runs}, last ${r.ms} ms`;
  }
} catch (err) {
  report.errors.push(String(err?.message ?? err));
  say("PNP-ERROR", String(err?.stack ?? err));
}
report.wallMs = Math.round(performance.now() - T0);
say("PNP-REPORT", report);
