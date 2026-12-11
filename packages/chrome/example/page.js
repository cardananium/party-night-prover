// The example's page: an extension page (crossOriginIsolated by the
// manifest's COOP/COEP keys), so `PnpClient` takes the direct path — it
// opens the offscreen document itself and hears its broadcasts. It reads
// `config.json` (`{source, network, fixture, seed, maxPages, threads, gpu,
// auto, runs, cancelAfterMs}`), proves `fixtures/<fixture>.unproven` at
// `seed`, compares the digest with `fixtures/goldens.txt`, and shows
// progress.
//
// Everything it learns goes to the console as one line per fact, prefixed
// so a CDP driver (e2e/browser/run-ext.mjs, tx mode) can read the run off
// `Runtime.consoleAPICalled` without touching the DOM:
//
//   PNP-CAPS <json>                        the offscreen prover's ProverCaps (+ openMs)
//   PNP-CHECK <json>                       checkTransaction's answer
//   PNP-ESTIMATE <json>                    estimateTransaction's answer
//   PNP-PROGRESS <json>                    one line per progress broadcast (~100 ms; every one, not sampled)
//   PNP-EVENT <json>                       one line per event (kind 9 = tx_proof: a = done, b = total)
//   PNP-LOG <text>                         every {kind: "log"} broadcast of the offscreen document, whatever job
//                                          it names (the worker's own lines: the module loaded, the artefacts
//                                          present or fetched, the keys attached, "starting a fresh worker")
//   PNP-STORAGE <json>                     navigator.storage.estimate(): {when, usage, quota, usageDetails}
//   PNP-MEMORY <json>                      performance.measureUserAgentSpecificMemory() in THIS page (the
//                                          offscreen document, where the worker lives, is the driver's to sample)
//   PNP-OPFS <json>                        the origin's OPFS root: {files: [{name, size}], bytes, locked: [{name, error}]}
//   PNP-DONE <json>                        {run, fixture, seed, len, ms, roundTripMs, digest, golden, same, proofs,
//                                          memMiB, peakMiB, events, txProofEvents, progress, proofStats, gpu}:
//                                          proofStats one row per proof in walk order ({location, k, proverKind, ms,
//                                          diskRead, diskWritten, ramTier}: the bytes its RAM tier held), gpu the
//                                          bridge's counters over this transaction; null where the worker gave none
//   PNP-CANCELLED <json>                   {fixture, reason, how, afterMs, cancelAtMs, latencyMs, events, progress}
//   PNP-ERROR <text>
//   PNP-REPORT <json>                      the whole run, once, at the end (auto mode)
//
// Auto mode's order (the extension gate):
// storage → open → check → estimate → [cancel leg: prove aborted
// `cancelAfterMs` after it starts, open again] → prove × `runs` (the first
// on a fresh worker: the cold one) → close (the worker's OPFS handles
// released) → storage, the OPFS listing → report.
//
// With `config.request` (`run-ext.mjs --request`: a saved contract call, its
// transaction and its keys copied into `fixtures/request/`): storage → open →
// the circuits' SRS fetched → prove × `runs`, each run reading the dApp's
// keys from the bundle and passing them as bytes, as a dApp does — the
// client uploads a key too large for a message in pieces the first time and
// finds it in the pool after; `PNP-DONE` carries each location's last
// upload progress (`upload`), when the first piece went and when the upload
// ended (`firstPieceMs`, `uploadedMs`, from the call's start) → close →
// storage, the OPFS listing → report.
import { PnpClient, PnpCancelledError } from "./pnp/chrome/client.js";

const $ = (id) => document.getElementById(id);
const log = (line) => {
  $("log").textContent += line + "\n";
  console.log(line);
};
const say = (tag, payload) => log(`${tag} ${typeof payload === "string" ? payload : JSON.stringify(payload)}`);

const config = await fetch(chrome.runtime.getURL("config.json")).then((r) => (r.ok ? r.json() : {})).catch(() => ({}));
const fixture = config.fixture ?? "shielded-transfer";
const seed = config.seed ?? 42;
$("status").textContent = `${fixture} @ seed ${seed}${config.source ? ` from ${config.source}` : " from the bucket"}`;

const client = new PnpClient({
  offscreenUrl: "pnp/chrome/offscreen.html",
  prover: {
    network: config.network ?? "testnet-02",
    source: config.source ?? undefined,
    maxPages: config.maxPages ?? 16384,
    threads: config.threads ?? 0,
    // true / false pin it; absent is the package's default ("auto": the device where it wins its probe).
    gpu: config.gpu ?? undefined,
    // The A/B knobs of the harness, in the package's `unstable` option (outside its semantic versioning): `run-ext.mjs --body paged --windows --ntt 15 --no-ntt-flight`; `--ntt auto` is the default's probe, `--ntt-kept 2 --ntt-tie device` its knobs.
    unstable: {
      txProverKind: config.body ?? undefined,
      gpuWindows: config.windows ?? undefined,
      gpuNttMinLogN: config.ntt ?? undefined,
      gpuNttFlight: config.nttFlight ?? undefined,
      // `run-ext.mjs --ntt-many 0|1`: a class's transforms several to a request; absent, the package's default (on).
      gpuNttMany: config.nttMany ?? undefined,
      // `run-ext.mjs --split`: the agent and the pool on every MSM at once; absent, the package's default (off).
      gpuSplit: config.split ?? undefined,
      // `run-ext.mjs --ntt-list auto|off|<log2>`: the size from which a class's lists go in batches below the transforms' floor; absent, the package's default ("auto": the device's answer); null (`off`) is none.
      gpuNttListMinLogN: config.nttList,
      gpuNttProbe: config.nttProbe ?? undefined,
    },
    // `run-ext.mjs --base-cache-mib`: overrides of the execution profile (plain numbers).
    profile: config.profile ?? undefined,
    // While the transaction prover is a separate build (pnp_wasm_tx.wasm), build.mjs names it here; absent, the host module.
    wasm: config.wasm ?? undefined,
    wasmThreads: config.wasmThreads ?? undefined,
  },
});

// The offscreen document's log broadcasts, whatever job id they carry: the
// client's own listener is per job, and the worker's lines about a fresh
// worker (after a cancel) arrive under the job that created the prover.
chrome.runtime.onMessage.addListener((m) => {
  if (m && m.target === "pnp-event" && m.kind === "log") say("PNP-LOG", String(m.line));
  return false;
});

async function bytesOf(name) {
  const r = await fetch(chrome.runtime.getURL(`fixtures/${name}.unproven`));
  if (!r.ok) throw new Error(`no fixture ${name} (run node example/build.mjs)`);
  return new Uint8Array(await r.arrayBuffer());
}
async function goldenOf(name) {
  const r = await fetch(chrome.runtime.getURL("fixtures/goldens.txt"));
  if (!r.ok) return null;
  for (const line of (await r.text()).split("\n")) {
    if (!line.trim() || line.startsWith("#")) continue;
    const [n, s, proofs, sha] = line.trim().split(/\s+/);
    if (n === name) return { seed: Number(s), proofs: Number(proofs), sha };
  }
  return null;
}

// The quota: what the origin holds and may hold,
// before the artefacts land and after. `usageDetails` is Chrome's own
// breakdown when it gives one (`fileSystem` is OPFS).
async function storage(when) {
  const e = await navigator.storage.estimate();
  const out = { when, usage: e.usage, quota: e.quota, usageDetails: e.usageDetails ?? null, atMs: Date.now() - T_PAGE };
  say("PNP-STORAGE", out);
  return out;
}

// The OPFS root, entry by entry. A file the worker holds a sync access
// handle on cannot be read here (Chrome's exclusive lock): those are listed
// under `locked` with the error's name, which is itself a fact about the pool.
async function opfs(when) {
  const root = await navigator.storage.getDirectory();
  const files = [];
  const locked = [];
  let bytes = 0;
  for await (const [name, handle] of root.entries()) {
    if (handle.kind !== "file") {
      files.push({ name, kind: handle.kind });
      continue;
    }
    try {
      const f = await handle.getFile();
      files.push({ name, size: f.size });
      bytes += f.size;
    } catch (err) {
      files.push({ name, size: null });
      locked.push({ name, error: err?.name ?? String(err) });
    }
  }
  files.sort((a, b) => a.name.localeCompare(b.name));
  const out = { when, count: files.length, bytes, files, locked };
  say("PNP-OPFS", out);
  return out;
}

// This page's own agent cluster, for the record; the worker that proves is
// the offscreen document's, which the driver samples over CDP. Never
// awaited by the run: the promise resolves at the page's next garbage
// collection, which Chrome forces within about a minute (measured: ~60 s
// on this idle page), and the line is logged whenever it arrives.
async function memory(when) {
  if (typeof performance.measureUserAgentSpecificMemory !== "function") {
    say("PNP-MEMORY", { when, unavailable: "performance.measureUserAgentSpecificMemory is not a function here" });
    return null;
  }
  try {
    const m = await performance.measureUserAgentSpecificMemory();
    const out = { when, bytes: m.bytes, breakdown: m.breakdown.map((b) => ({ bytes: b.bytes, types: b.types, attribution: b.attribution.map((a) => ({ url: a.url, scope: a.scope })) })) };
    say("PNP-MEMORY", out);
    return out;
  } catch (err) {
    say("PNP-MEMORY", { when, error: `${err?.name ?? "Error"}: ${err?.message ?? err}` });
    return null;
  }
}

const T_PAGE = Date.now();
const report = { fixture, seed, config, caps: null, ringReset: null, prepared: null, check: null, estimate: null, done: null, runs: [], cancelled: null, storage: [], opfs: null, errors: [] };
let running = null;
let cancelAt = null;

async function open() {
  const t0 = Date.now();
  report.caps = await client.caps();
  say("PNP-CAPS", { ...report.caps, openMs: Date.now() - t0 });
  $("caps").textContent = JSON.stringify(report.caps, null, 2);
  // The two calls a dApp makes around the proof: forget the ring's remembered limits, and prepare its keys (none here: the
  // fixtures use the built-in keys), each through the offscreen prover.
  report.ringReset = await client.resetRingLimits();
  let prepareLogLines = 0;
  report.prepared = await client.prepareKeys({}, { onLog: () => { prepareLogLines++; } });
  report.prepared.logLines = prepareLogLines;
  say("PNP-PREPARED", { ringReset: report.ringReset, prepared: report.prepared });
}
async function check() {
  report.check = await client.checkTransaction(await bytesOf(fixture));
  say("PNP-CHECK", report.check);
}
async function estimate() {
  report.estimate = await client.estimateTransaction(await bytesOf(fixture));
  say("PNP-ESTIMATE", report.estimate);
}
async function prove(run = report.runs.length + 1) {
  const tx = await bytesOf(fixture);
  const golden = await goldenOf(fixture);
  const ac = new AbortController();
  running = ac;
  cancelAt = null;
  let events = 0;
  let logLines = 0;
  let txProofEvents = 0;
  let progress = 0;
  const t0 = Date.now();
  try {
    const r = await client.proveTransaction(tx, {
      unstable: { seed: golden?.seed ?? seed },
      signal: ac.signal,
      onProgress: (p) => {
        progress++;
        say("PNP-PROGRESS", p);
        const f = p.bytesPlanned > 0 ? p.bytesDone / p.bytesPlanned : 0;
        $("fill").style.width = `${Math.round(100 * f)}%`;
        $("status").textContent = `proof ${p.proofs?.done ?? 0}/${p.proofs?.total ?? "?"} · ${p.phaseName ?? ""} ${(100 * f).toFixed(0)}%`;
      },
      onEvent: (e) => {
        events++;
        if (e.kind === 9) txProofEvents++;
        say("PNP-EVENT", e);
      },
      // The offscreen prover's log lines of this job (tagged with its id, not the opener's).
      onLog: () => { logLines++; },
    });
    const done = {
      run, fixture, seed: golden?.seed ?? seed, len: r.len, ms: r.ms, roundTripMs: Date.now() - t0, digest: r.digest,
      golden: golden?.sha ?? null, same: golden ? r.digest === golden.sha : null, proofs: r.proofs, memMiB: r.memMiB, peakMiB: r.peakMiB, events, txProofEvents, progress, logLines,
      // The worker's verbose line's fields, the location beside them.
      proofStats: r.proofStats ? r.proofStats.map((q) => ({ location: q.location, k: q.k, proverKind: q.proverKind, ms: q.proveMs, diskRead: q.diskRead, diskWritten: q.diskWritten, ramTier: q.ramTierUsed })) : null,
      gpu: r.gpu ?? null,
    };
    report.done = done;
    report.runs.push(done);
    say("PNP-DONE", done);
    $("status").textContent = `${r.len} bytes in ${r.ms} ms — ${done.same === null ? "no golden" : done.same ? "IDENTICAL to the golden" : "DIFFERENT from the golden"}`;
  } catch (err) {
    if (err instanceof PnpCancelledError) {
      const now = Date.now();
      report.cancelled = { fixture, reason: err.reason, how: err.how, afterMs: now - t0, cancelAtMs: cancelAt == null ? null : cancelAt - t0, latencyMs: cancelAt == null ? null : now - cancelAt, events, txProofEvents, progress };
      say("PNP-CANCELLED", report.cancelled);
      $("status").textContent = `cancelled (${err.reason})`;
    } else throw err;
  } finally {
    running = null;
  }
}

// A saved contract call: the dApp's keys read from the bundle each run and passed as bytes.
async function proveRequest(run) {
  const req = config.request;
  const fileBytes = async (path) => {
    const r = await fetch(chrome.runtime.getURL(path));
    if (!r.ok) throw new Error(`${path}: HTTP ${r.status} (run-ext.mjs --request copies it into the bundle)`);
    return new Uint8Array(await r.arrayBuffer());
  };
  const tx = await fileBytes(req.tx);
  const t0 = Date.now();
  const keys = {};
  for (const c of req.calls) keys[c.location] = { proverKey: await fileBytes(c.prover), verifierKey: await fileBytes(c.verifier), irSource: await fileBytes(c.ir) };
  const readMs = Date.now() - t0;
  const upload = {};
  let firstPieceMs = null;
  let uploadedMs = null;
  let events = 0, txProofEvents = 0, progress = 0, logLines = 0;
  const t1 = Date.now();
  const r = await client.proveTransaction(tx, {
    keys,
    unstable: { seed },
    onKeyUpload: (u) => {
      upload[u.location] = u;
      if (u.chunks === 1 && !u.done) firstPieceMs ??= Date.now() - t1;
      if (u.done) uploadedMs = Date.now() - t1;
      say("PNP-LOG", `page: key upload ${JSON.stringify(u)}`);
    },
    onProgress: (p) => { progress++; say("PNP-PROGRESS", p); },
    onEvent: (e) => { events++; if (e.kind === 9) txProofEvents++; say("PNP-EVENT", e); },
    onLog: () => { logLines++; },
  });
  const done = {
    run, fixture: req.label, seed, len: r.len, ms: r.ms, roundTripMs: Date.now() - t1, readMs, digest: r.digest, golden: null, same: null, proofs: r.proofs,
    memMiB: r.memMiB, peakMiB: r.peakMiB, events, txProofEvents, progress, logLines, upload, firstPieceMs, uploadedMs,
    proofStats: r.proofStats ? r.proofStats.map((q) => ({ location: q.location, k: q.k, proverKind: q.proverKind, ms: q.proveMs, diskRead: q.diskRead, diskWritten: q.diskWritten, ramTier: q.ramTierUsed })) : null,
    gpu: r.gpu ?? null, suppliedKeys: r.suppliedKeys ?? null,
  };
  report.done = done;
  report.runs.push(done);
  say("PNP-DONE", done);
  $("status").textContent = `${req.label}: ${r.len} bytes in ${r.ms} ms`;
}

const guard = (fn) => async () => {
  try {
    await fn();
  } catch (err) {
    report.errors.push(String(err?.message ?? err));
    say("PNP-ERROR", String(err?.stack ?? err));
  }
};
$("open").onclick = guard(open);
$("check").onclick = guard(check);
$("estimate").onclick = guard(estimate);
$("prove").onclick = guard(() => prove());
$("cancel").onclick = () => {
  if (running) {
    cancelAt = Date.now();
    running.abort();
  } else log("nothing running");
};

// Auto mode: the whole run, then one report line. A `cancelAfterMs` in the
// config aborts the proof that long after it starts (the harness's cancel
// leg) and proves again after — the fresh worker over the same pool. `runs`
// proves that many times in a row (the first on a fresh worker).
if (config.auto && config.request) {
  const runs = Number.isInteger(config.runs) && config.runs > 0 ? config.runs : 1;
  report.storage.push(await storage("before"));
  await guard(open)();
  await guard(async () => {
    const f = await client.fetchArtefacts({ paths: config.request.srsPaths });
    say("PNP-LOG", `page: the circuits' SRS ${JSON.stringify(config.request.srsPaths)}: ${JSON.stringify(f)}`);
  })();
  for (let i = 1; i <= runs; i++) await guard(() => proveRequest(i))();
  report.storage.push(await storage("after-prove"));
  await opfs("before-close");
  try {
    say("PNP-LOG", `page: client.close() -> ${JSON.stringify(await client.close())}`);
  } catch (err) {
    say("PNP-ERROR", `close: ${err?.message ?? err}`);
  }
  await new Promise((r) => setTimeout(r, 300));
  report.opfs = await opfs("after-close");
  report.storage.push(await storage("after-close"));
  say("PNP-REPORT", report);
} else if (config.auto) {
  const runs = Number.isInteger(config.runs) && config.runs > 0 ? config.runs : 1;
  void memory("before");
  report.storage.push(await storage("before"));
  await guard(open)();
  report.storage.push(await storage("after-open"));
  await guard(check)();
  await guard(estimate)();
  if (Number.isFinite(config.cancelAfterMs) && config.cancelAfterMs > 0) {
    const timer = setTimeout(() => $("cancel").onclick(), config.cancelAfterMs);
    await guard(() => prove(0))();
    clearTimeout(timer);
    await guard(open)();
  }
  for (let i = 1; i <= runs; i++) await guard(() => prove(i))();
  report.storage.push(await storage("after-prove"));
  void memory("after-prove");
  await opfs("before-close");
  try {
    say("PNP-LOG", `page: client.close() -> ${JSON.stringify(await client.close())}`);
  } catch (err) {
    say("PNP-ERROR", `close: ${err?.message ?? err}`);
  }
  // The worker's handles close on its own turn; a moment for them to let go.
  await new Promise((r) => setTimeout(r, 300));
  report.opfs = await opfs("after-close");
  report.storage.push(await storage("after-close"));
  say("PNP-REPORT", report);
}
