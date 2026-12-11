// The Midnight arm in the browser: Midnight's own published wasm prover, run the
// way its wallet SDK runs it, on a saved unproven transaction.
//
// - The ledger (`@midnightntwrk/ledger-v9` 1.0.2, its published wasm) runs in the
//   page and calls `Transaction.prove(provider, CostModel.initialCostModel())`.
// - The provider is the wallet SDK's `WasmProver` (`@midnightntwrk/
//   wallet-sdk-prover-client` 2.0.1) without its Effect plumbing: for each
//   `check` and each `prove` it starts a fresh dedicated worker that loads the
//   published zkir wasm of the circuit's IR version (`@midnightntwrk/zkir-v3`
//   3.2.1 for a ZKIR 3 circuit, `@midnightntwrk/zkir-v2` 2.2.0 otherwise, read
//   from the IR's header as `zkirVersionOf` does) and calls its `check` /
//   `prove` with a key material provider. The key material and the SRS are
//   fetched here and handed to the worker in its first message (WasmProver
//   answers the worker's `lookupKey` / `getParams` requests with the same
//   bytes). WasmProver refuses an operation after 10 minutes; this page does
//   not, and reports each proof's time so a reader can apply that limit.
// - Built-in circuits read the generation-10 files from the mirror
//   (`zswap/10/*`, `dust/10/*`), a contract call's material comes from the job.
//
// Each run is one `Transaction.prove`; the page posts its report to the driver
// (`../run-web.mjs`) and logs `BENCH-*` lines on the console.
const T0 = performance.now();
const since = () => Math.round(performance.now() - T0);
const say = (tag, v) => console.log(`BENCH-${tag} ${typeof v === "string" ? v : JSON.stringify(v)}`);
const report = { arm: "midnight", ok: false, ms: {}, runs: [], errors: [] };

const MN = "/mn/@midnightntwrk";
const bytesOf = async (url) => {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
};

// wasm-bindgen's browser entry imports the .wasm as an ES module, which needs a
// bundler; this is the same three lines done by hand.
async function loadLedger() {
  const glue = await import(`${MN}/ledger-v9/midnight_ledger_wasm_v9_bg.js`);
  const module = await WebAssembly.compileStreaming(fetch(`${MN}/ledger-v9/midnight_ledger_wasm_v9_bg.wasm`));
  const imports = {};
  for (const { module: name } of WebAssembly.Module.imports(module)) {
    if (imports[name]) continue;
    imports[name] = name === "./midnight_ledger_wasm_v9_bg.js" ? glue : await import(`${MN}/ledger-v9/${name.slice(2)}`);
  }
  const instance = await WebAssembly.instantiate(module, imports);
  glue.__wbg_set_wasm(instance.exports);
  instance.exports.__wbindgen_start();
  return glue;
}

const ZKIR3_HEADER = new TextEncoder().encode("midnight:ir-source[v3-generic]:");
const zkirVersionOf = (ir) => (ir.length >= ZKIR3_HEADER.length && ZKIR3_HEADER.every((b, i) => ir[i] === b) ? "v3" : "v2");
const BUILTIN = { "midnight/zswap/spend": "zswap/10/spend", "midnight/zswap/output": "zswap/10/output", "midnight/zswap/sign": "zswap/10/sign", "midnight/dust/spend": "dust/10/spend" };

let job = null;
const keyCache = new Map();
async function lookupKey(location) {
  if (keyCache.has(location)) return keyCache.get(location);
  let urls;
  if (BUILTIN[location]) urls = ["prover", "verifier", "bzkir"].map((ext) => `/mirror/${BUILTIN[location]}.${ext}`);
  else {
    const c = job.calls.find((c) => c.keyLocation === location);
    if (!c) return undefined;
    urls = [c.prover, c.verifier, c.ir];
  }
  const [proverKey, verifierKey, ir] = await Promise.all(urls.map(bytesOf));
  const km = { proverKey, verifierKey, ir };
  keyCache.set(location, km);
  return km;
}
const paramsCache = new Map();
async function getParams(k) {
  if (!paramsCache.has(k)) paramsCache.set(k, await bytesOf(`/mirror/bls_midnight_2p${k}`));
  return paramsCache.get(k);
}

// One operation in a fresh worker, as WasmProver does it. The worker answers
// the k it needed (asked of the SRS provider) and its wasm memory at the end.
let proofLog = null;
async function inWorker(op, preimage, location, binding) {
  const t = performance.now();
  const km = await lookupKey(location);
  if (!km) throw new Error(`no key material for ${location}`);
  const version = zkirVersionOf(km.ir);
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./zkir-worker.mjs", import.meta.url), { type: "module", name: `zkir-${op}` });
    const entry = { op, location, version, startedAtMs: since() };
    worker.onmessage = async ({ data }) => {
      if (data.kind === "params") {
        const p = await getParams(data.k);
        entry.k = data.k;
        worker.postMessage({ kind: "params", k: data.k, bytes: p });
        return;
      }
      worker.terminate();
      if (entry.ok === false) return; // already settled by an error event
      entry.ms = Math.round(performance.now() - t);
      entry.workerMs = data.ms;
      entry.wasmMemoryMiB = data.memoryBytes / 1048576;
      if (data.kind === "result") {
        entry.ok = true;
        if (op === "prove") { say("PROOF", entry); proofLog.push(entry); }
        resolve(data.value);
      } else {
        entry.ok = false;
        entry.error = data.error;
        say("PROOF", entry);
        proofLog.push(entry);
        reject(new Error(`${op} ${location} (zkir-${version}): ${data.error}`));
      }
    };
    worker.onerror = (e) => {
      worker.terminate();
      if (entry.ok !== undefined) return;
      entry.ok = false;
      entry.error = `worker error: ${e.message}`;
      entry.ms = Math.round(performance.now() - t);
      proofLog.push(entry);
      say("PROOF", entry);
      reject(new Error(entry.error));
    };
    // Copies, not transfers: the page keeps its cache, as WasmProver's provider does.
    worker.postMessage({ kind: "start", op, version, preimage, km, binding, mn: MN });
  });
}

try {
  job = await (await fetch("/job.json")).json();
  report.job = { label: job.label, runs: job.runs, input: job.input };
  report.page = { crossOriginIsolated, hardwareConcurrency: navigator.hardwareConcurrency, deviceMemory: navigator.deviceMemory ?? null, userAgent: navigator.userAgent };
  say("MARK", { what: "create", atMs: since() });
  let t = performance.now();
  const ledger = await loadLedger();
  report.ms.loadLedger = Math.round(performance.now() - t);
  const txBytes = await bytesOf("/tx.unproven.bin");
  const provider = {
    check: (preimage, location) => inWorker("check", preimage, location, undefined),
    prove: (preimage, location, binding) => inWorker("prove", preimage, location, binding),
    lookupKey,
  };
  let last = null;
  for (let i = 0; i < job.runs; i++) {
    proofLog = [];
    say("MARK", { what: `prove ${i}`, atMs: since() });
    t = performance.now();
    const run = { i, ok: false };
    try {
      const tx = ledger.Transaction.deserialize("signature", "pre-proof", "pre-binding", txBytes);
      const proven = await tx.prove(provider, ledger.CostModel.initialCostModel());
      last = proven.serialize();
      await fetch(`/result?i=${i}`, { method: "POST", body: last });
      run.ok = true;
      run.len = last.length;
    } catch (err) {
      run.error = String(err?.message ?? err).slice(0, 2000);
      report.errors.push(run.error);
    }
    run.ms = Math.round(performance.now() - t);
    run.proofs = proofLog.filter((p) => p.op === "prove");
    run.checks = proofLog.length - run.proofs.length;
    say("MARK", { what: `proved ${i}`, atMs: since() });
    say("DONE", { i: run.i, ok: run.ok, ms: run.ms, proofs: run.proofs.map((p) => ({ k: p.k, ms: p.ms, mem: Math.round(p.wasmMemoryMiB), ok: p.ok })), error: run.error });
    report.runs.push(run);
    // A failure is the measurement; repeating it changes nothing but the clock.
    if (!run.ok && job.stopOnFailure !== false && i >= (job.failRuns ?? 1) - 1) break;
  }
  if (last) {
    const up = await fetch("/result", { method: "POST", body: last });
    if (!up.ok) throw new Error(`/result: HTTP ${up.status}`);
  }
  report.ok = report.runs.length > 0 && report.runs.every((r) => r.ok);
} catch (err) {
  report.errors.push(String(err?.stack ?? err));
  say("ERROR", String(err?.stack ?? err));
}
report.ms.page = since();
await fetch("/report", { method: "POST", body: JSON.stringify(report) });
say("REPORT", { ok: report.ok });
