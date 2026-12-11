#!/usr/bin/env node
// One browser session of the comparison benchmark: a Chrome this driver starts,
// one arm, one saved transaction, `--runs` proofs of it in a row.
//
//   node bench/web/run-web.mjs --arm midnight|ours|ours-ext --request <dir>/request.json
//        [--runs 6] [--options '{"gpu":false}'] [--bundle <pnp layout dir>] [--work <dir>]
//        [--out results.jsonl] [--label TEXT] [--timeout-min 60] [--headed] [--keep-profile]
//        [--upload-min-bytes N]   (ours: a key part larger than N goes in by uploadKey; default 1 GiB)
//
// Arms:
//   midnight   Midnight's published wasm prover in a page (page/midnight.mjs): the ledger's
//              Transaction.prove with the wallet SDK's WasmProver scheme (a fresh worker per
//              check / prove running @midnightntwrk/zkir-v3 or zkir-v2). Needs `npm ci` in bench/web.
//   ours       @cardananium/prover-web's public API in a page (page/ours.mjs). `--bundle` is a
//              pnp-copy-assets layout of the packages and the wasm (bench/build.sh bundle makes it).
//   ours-ext   @cardananium/prover-chrome's PnpClient in an MV3 extension page (ext/), the
//              offscreen document hosting the prover; built into the work directory per session.
//
// The request is a "pnp-unproven-tx/1" manifest (bench/README.md). The server (127.0.0.1, COOP/COEP,
// CORP cross-origin) serves the pages, the bundle (/pnp/), Midnight's packages (/mn/), the
// parameter cache with Range (/mirror/ = $MIDNIGHT_PP, else ~/.cache/midnight/zk-params), the
// transaction and the request's key files. Chrome runs headless (WebGPU on) with a fresh profile
// under the work directory (removed after the session unless --keep-profile), on a free CDP port.
// The RSS of every process of that Chrome is sampled every second and split by the page's marks
// (create, prove i). The page's report, the memory peaks, the host's load and thermal state
// before and after, and a ledger check of the proven bytes (the ledger's own deserializer) are
// appended as one JSON line to --out. Exit 0 when every run proved.
import { cpSync, createReadStream, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, appendFileSync } from "node:fs";
import { createServer } from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { launch, browserWs, Cdp, sleep, untilEnded, chromeBinary } from "../../e2e/browser/cdp.mjs";

const T0 = performance.now();
const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "..");
const args = process.argv.slice(2);
const flag = (name, dflt) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : dflt; };
const has = (name) => args.includes(`--${name}`);
const arm = flag("arm");
if (!["midnight", "ours", "ours-ext"].includes(arm)) throw new Error("--arm midnight|ours|ours-ext");
const requestPath = path.resolve(flag("request"));
const reqDir = path.dirname(requestPath);
const m = JSON.parse(readFileSync(requestPath, "utf8"));
const runs = Number(flag("runs", 6));
const options = flag("options") ? JSON.parse(flag("options")) : null;
const work = path.resolve(flag("work", process.env.BENCH_WORK ?? path.join(os.tmpdir(), "pnp-bench-web")));
const bundle = flag("bundle", process.env.BENCH_BUNDLE) ? path.resolve(flag("bundle", process.env.BENCH_BUNDLE)) : null;
const outFile = flag("out") ? path.resolve(flag("out")) : null;
const label = flag("label", `${arm}:${m.label ?? path.basename(reqDir)}`);
const pp = process.env.MIDNIGHT_PP ?? path.join(os.homedir(), ".cache", "midnight", "zk-params");
const mnRoot = path.join(HERE, "node_modules");
if (arm !== "midnight" && !bundle) throw new Error("--bundle (or BENCH_BUNDLE): the pnp-copy-assets layout for this arm");
if (arm === "midnight" && !existsSync(path.join(mnRoot, "@midnightntwrk", "zkir-v3"))) throw new Error("run `npm ci` in bench/web first");
mkdirSync(work, { recursive: true });
const log = (s) => console.log(`[web +${((performance.now() - T0) / 1000).toFixed(1)}s] ${s}`);
const thermal = () => { try { return Number(execFileSync("notifyutil", ["-g", "com.apple.system.thermalpressurelevel"], { encoding: "utf8" }).trim().split(/\s+/).pop()); } catch { return null; } };
const topProcs = () => { try { return execFileSync("ps", ["-Aro", "pcpu=,comm="], { encoding: "utf8" }).split("\n").slice(0, 6).map((l) => l.trim()).filter(Boolean); } catch { return []; } };

const record = {
  label, arm, input: m.label ?? path.basename(reqDir), request: path.relative(ROOT, requestPath), runs, options,
  calls: (m.calls ?? []).map((c) => ({ circuitId: c.circuitId, k: c.k })),
  host: { loadBefore: os.loadavg(), thermalBefore: thermal(), topBefore: topProcs(), chrome: spawnSync(chromeBinary(), ["--version"], { encoding: "utf8" }).stdout?.trim() ?? null, node: process.version },
  startedAt: new Date().toISOString(), page: null, memory: null, marks: [], console: [], errors: [], ok: false,
};

// --- the job the page reads.
const inputs = new Map();
// A key larger than uploadMinBytes goes in by uploadKey, not as bytes (ours.mjs; default 1 GiB).
const job = { label, input: record.input, runs, options, calls: [], srsPaths: [], uploadMinBytes: flag("upload-min-bytes") ? Number(flag("upload-min-bytes")) : 2 ** 30 };
for (const c of m.calls ?? []) {
  const names = {};
  for (const [part, ext] of [["proverKey", "prover"], ["verifierKey", "verifier"], ["ir", "bzkir"]]) {
    const f = path.join(reqDir, c[part].file);
    if (statSync(f).size !== c[part].bytes) throw new Error(`${f}: size differs from the manifest`);
    names[ext] = `${c.circuitId}.${ext}`;
    inputs.set(names[ext], f);
  }
  job.calls.push({ keyLocation: c.keyLocation, k: c.k, prover: `/in/${names.prover}`, verifier: `/in/${names.verifier}`, ir: `/in/${names.bzkir}`, sha256: [c.proverKey.sha256, c.verifierKey.sha256, c.ir.sha256], bytes: [c.proverKey.bytes, c.verifierKey.bytes, c.ir.bytes] });
}
for (const p of m.params ?? []) job.srsPaths.push(p.file);
const txFile = path.join(reqDir, m.tx.file);

// --- the server.
const MIME = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".wasm": "application/wasm", ".json": "application/json" };
const headers = { "cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp", "cross-origin-resource-policy": "cross-origin", "access-control-allow-origin": "*", "cache-control": "no-store" };
let pageReport = null, resultBytes = null;
const resultsByRun = new Map();
const roots = { "/bench/": path.join(HERE, "page"), "/mn/": mnRoot, "/mirror/": pp, ...(bundle ? { "/pnp/": bundle } : {}) };
const readBody = (req) => new Promise((resolve, reject) => { const parts = []; req.on("data", (d) => parts.push(d)); req.on("end", () => resolve(Buffer.concat(parts))); req.on("error", reject); });
const server = createServer(async (req, res) => {
  try {
    const p = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (req.method === "OPTIONS") { res.writeHead(204, { ...headers, "access-control-allow-methods": "GET,POST,HEAD", "access-control-allow-headers": "*" }).end(); return; }
    if (req.method === "POST" && p === "/result") {
      const body = await readBody(req);
      const i = new URL(req.url, "http://x").searchParams.get("i");
      if (i === null) resultBytes = body; else resultsByRun.set(Number(i), body);
      res.writeHead(200, headers).end("ok");
      return;
    }
    if (req.method === "POST" && p === "/report") { pageReport = JSON.parse((await readBody(req)).toString("utf8")); res.writeHead(200, headers).end("ok"); return; }
    if (p === "/job.json") { res.writeHead(200, { ...headers, "content-type": "application/json" }).end(JSON.stringify(job)); return; }
    let file = null;
    if (p === "/tx.unproven.bin") file = txFile;
    else if (p.startsWith("/in/")) file = inputs.get(p.slice(4)) ?? null;
    else for (const [prefix, root] of Object.entries(roots)) if (p.startsWith(prefix)) { const f = path.resolve(root, "." + p.slice(prefix.length - 1)); if (f.startsWith(root)) file = f; }
    if (!file || !existsSync(file) || !statSync(file).isFile()) { res.writeHead(404, headers).end("not found"); return; }
    const size = statSync(file).size;
    const type = MIME[path.extname(file)] ?? "application/octet-stream";
    const range = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range ?? "");
    if (range) {
      const start = Number(range[1]), end = range[2] ? Math.min(Number(range[2]), size - 1) : size - 1;
      if (start >= size) { res.writeHead(416, { ...headers, "content-range": `bytes */${size}` }).end(); return; }
      res.writeHead(206, { ...headers, "content-type": type, "content-length": end - start + 1, "content-range": `bytes ${start}-${end}/${size}`, "accept-ranges": "bytes" });
      if (req.method === "HEAD") { res.end(); return; }
      createReadStream(file, { start, end }).pipe(res);
      return;
    }
    res.writeHead(200, { ...headers, "content-type": type, "content-length": size, "accept-ranges": "bytes" });
    if (req.method === "HEAD") { res.end(); return; }
    createReadStream(file).pipe(res);
  } catch (err) {
    res.writeHead(500, headers).end(String(err));
  }
});
const freePort = () => new Promise((resolve) => { const s = net.createServer(); s.listen(0, "127.0.0.1", () => { const port = s.address().port; s.close(() => resolve(port)); }); });
const sitePort = Number(flag("site-port", 0)) || (await freePort());
await new Promise((resolve, reject) => { server.once("error", reject); server.listen(sitePort, "127.0.0.1", resolve); });
const site = `http://127.0.0.1:${sitePort}`;

// --- the extension, for ours-ext: the arm's files, the bundle, the merged manifest, the server's address.
let extDir = null;
if (arm === "ours-ext") {
  extDir = mkdtempSync(path.join(work, "ext-"));
  for (const f of ["sw.js", "page.html", "page.mjs"]) cpSync(path.join(HERE, "ext", f), path.join(extDir, f));
  cpSync(bundle, path.join(extDir, "pnp"), { recursive: true, dereference: true });
  const strip = (o) => (Array.isArray(o) ? o.map(strip) : o && typeof o === "object" ? Object.fromEntries(Object.entries(o).filter(([k]) => !k.startsWith("//")).map(([k, v]) => [k, strip(v)])) : o);
  const base = strip(JSON.parse(readFileSync(path.join(HERE, "ext", "manifest.base.json"), "utf8")));
  const fragment = strip(JSON.parse(readFileSync(path.join(ROOT, "packages", "chrome", "manifest.fragment.json"), "utf8")));
  const merged = { ...base };
  for (const [k, v] of Object.entries(fragment)) merged[k] = Array.isArray(v) && Array.isArray(merged[k]) ? [...new Set([...merged[k], ...v])] : v && typeof v === "object" && !Array.isArray(v) && merged[k] ? { ...merged[k], ...v } : v;
  writeFileSync(path.join(extDir, "manifest.json"), JSON.stringify(merged, null, 2));
  writeFileSync(path.join(extDir, "config.json"), JSON.stringify({ server: site }));
}

// --- Chrome.
const profileDir = flag("profile") ? path.resolve(flag("profile")) : mkdtempSync(path.join(work, `profile-${arm}-`));
const cdpPort = Number(process.env.CDP_PORT || (await freePort()));
const chromeArgs = [...(has("headed") ? [] : ["--headless=new"]), "--enable-unsafe-webgpu", "--enable-features=Vulkan,WebGPU", "--disable-component-extensions-with-background-pages", "about:blank"];
const chrome = launch(profileDir, cdpPort, chromeArgs);
record.settings = { chromeArgs, cdpPort, sitePort, profileFresh: !flag("profile") };
chrome.stderr.on("data", (d) => { if (/FATAL|Out of memory|OOM/i.test(String(d))) { record.errors.push(`[chrome stderr] ${String(d).slice(0, 400)}`); process.stderr.write(`[chrome] ${String(d).slice(0, 400)}`); } });
const chromeGone = new Promise((r) => chrome.once("exit", (code, sig) => r(`chrome exited (${code ?? sig})`)));

const samples = [];
let mark = "start";
const sampleOnce = () => {
  let lines;
  try { lines = execFileSync("ps", ["-A", "-o", "pid=,ppid=,rss=,command="], { encoding: "utf8", maxBuffer: 64 << 20 }).split("\n"); } catch { return; }
  const procs = lines.map((l) => /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/.exec(l)).filter(Boolean).map((x) => ({ pid: +x[1], ppid: +x[2], rssKiB: +x[3], cmd: x[4] }));
  const tree = new Set([chrome.pid]);
  for (let grew = true; grew;) { grew = false; for (const q of procs) if (!tree.has(q.pid) && tree.has(q.ppid)) { tree.add(q.pid); grew = true; } }
  const s = { atMs: Math.round(performance.now() - T0), mark, totalMiB: 0, rendererMaxMiB: 0, gpuMiB: 0 };
  for (const q of procs.filter((q) => tree.has(q.pid))) {
    const mib = q.rssKiB / 1024;
    s.totalMiB += mib;
    if (/--type=renderer/.test(q.cmd)) s.rendererMaxMiB = Math.max(s.rendererMaxMiB, mib);
    if (/--type=gpu-process/.test(q.cmd)) s.gpuMiB += mib;
  }
  samples.push(s);
};
const sampler = setInterval(sampleOnce, 1000);

let code = 1, cdp = null, crashed = false;
try {
  const { webSocketDebuggerUrl } = await browserWs(cdpPort);
  cdp = await Cdp.connect(webSocketDebuggerUrl);
  const attached = new Set();
  cdp.on(async (msg) => {
    if (msg.method === "Target.attachedToTarget") {
      // A target reached twice (the browser's auto-attach and the driver's own attach) is
      // listened to on its first session only.
      if (attached.has(msg.params.targetInfo.targetId)) return;
      attached.add(msg.params.targetInfo.targetId);
      try { await cdp.send("Runtime.enable", {}, msg.params.sessionId); } catch {}
      if (msg.params.targetInfo.type === "page") try { await cdp.send("Inspector.enable", {}, msg.params.sessionId); } catch {}
      try { await cdp.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, msg.params.sessionId); } catch {}
      try { await cdp.send("Runtime.runIfWaitingForDebugger", {}, msg.params.sessionId); } catch {}
      return;
    }
    if (msg.method === "Runtime.exceptionThrown") { const d = msg.params.exceptionDetails; const line = `EXCEPTION ${d.text} ${d.exception?.description ?? ""}`.slice(0, 2000); record.errors.push(line); log(line); return; }
    if (msg.method === "Inspector.targetCrashed" || msg.method === "Target.targetCrashed") { record.errors.push(`target crashed: ${JSON.stringify(msg.params ?? {})}`); crashed = true; log("## target crashed"); return; }
    if (msg.method !== "Runtime.consoleAPICalled") return;
    const text = msg.params.args.map((a) => (a.value !== undefined ? a.value : a.description)).join(" ");
    const at = Math.round(performance.now() - T0);
    if (record.console.length < 400) record.console.push({ atMs: at, type: msg.params.type, text: text.slice(0, 2000) });
    const tag = /^BENCH-([A-Z]+) /.exec(text);
    if (tag?.[1] === "MARK") { const v = JSON.parse(text.slice(11)); mark = v.what; record.marks.push({ ...v, driverAtMs: at }); return; }
    if (tag?.[1] === "ERROR") record.errors.push(text.slice(12));
    if (tag || msg.params.type === "error") log(text.slice(0, 1200));
  });
  await cdp.send("Target.setDiscoverTargets", { discover: true });
  await cdp.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
  const timeoutMs = Number(flag("timeout-min", 60)) * 60000;
  log(`${record.host.chrome}; arm ${arm}; input ${record.input}; runs ${runs}; load ${record.host.loadBefore.map((x) => x.toFixed(1)).join(" ")}; thermal ${record.host.thermalBefore}`);
  if (arm === "ours-ext") {
    const loaded = await cdp.send("Extensions.loadUnpacked", { path: extDir });
    log(`extension loaded: ${JSON.stringify(loaded)}`);
  } else {
    const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
    for (let i = 0; i < 100 && !attached.has(targetId); i++) await sleep(20);
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
    await cdp.send("Page.enable", {}, sessionId);
    await cdp.send("Page.navigate", { url: `${site}/bench/${arm}.html` }, sessionId);
  }
  // A crashed renderer (the page's or the extension's) never reports: the session ends 10 s after it.
  const crash = (async () => { while (!crashed) await sleep(500); await sleep(10000); return "the renderer crashed"; })();
  const outcome = await Promise.race([(async () => { while (!pageReport) await sleep(200); return "report"; })(), chromeGone, crash, sleep(timeoutMs).then(() => `no report within ${timeoutMs / 60000} min`)]);
  if (outcome !== "report") throw new Error(outcome);
  record.page = pageReport;
  if (!pageReport.ok) throw new Error(`the page reported a failure: ${pageReport.errors.join(" | ").slice(0, 2000)}`);
  if (!resultBytes?.length && !resultsByRun.size) throw new Error("no proven bytes");
  code = 0;
} catch (err) {
  record.error = String(err?.stack ?? err).slice(0, 4000);
  log(`FAILED: ${record.error.split("\n")[0]}`);
} finally {
  sampleOnce();
  clearInterval(sampler);
  try { cdp?.close(); } catch {}
  chrome.kill("SIGTERM");
  await Promise.race([untilEnded(chrome), sleep(8000)]);
  if (chrome.exitCode === null && chrome.signalCode === null) { chrome.kill("SIGKILL"); await untilEnded(chrome); }
  server.close();
}

const peakOf = (xs, key) => +xs.reduce((x, s) => Math.max(x, s[key]), 0).toFixed(0);
const byMark = {};
for (const s of samples) (byMark[s.mark] ??= []).push(s);
record.memory = {
  samples: samples.length,
  peak: { rendererMiB: peakOf(samples, "rendererMaxMiB"), gpuMiB: peakOf(samples, "gpuMiB"), totalMiB: peakOf(samples, "totalMiB") },
  byMark: Object.fromEntries(Object.entries(byMark).map(([k, xs]) => [k, { n: xs.length, rendererMiB: peakOf(xs, "rendererMaxMiB"), gpuMiB: peakOf(xs, "gpuMiB"), totalMiB: peakOf(xs, "totalMiB") }])),
};
// Every run's proven bytes through the ledger's own deserializer (Node's build of the same package).
if (resultsByRun.size || resultBytes?.length) {
  try {
    const require = createRequire(path.join(HERE, "package.json"));
    const { Transaction } = await import(require.resolve("@midnightntwrk/ledger-v9"));
    const checks = [];
    const all = resultsByRun.size ? [...resultsByRun.entries()].sort(([a], [b]) => a - b) : [[null, resultBytes]];
    for (const [i, bytes] of all) {
      try {
        Transaction.deserialize("signature", "proof", "pre-binding", new Uint8Array(bytes));
        checks.push({ run: i, ok: true, bytes: bytes.length });
      } catch (err) {
        checks.push({ run: i, ok: false, bytes: bytes.length, error: String(err?.message ?? err) });
      }
    }
    record.ledgerCheck = { ok: checks.every((c) => c.ok), checks };
    for (const r of record.page?.runs ?? []) { const c = checks.find((x) => x.run === r.i); if (c) r.ledgerCheck = c.ok; }
    if (!record.ledgerCheck.ok) code = 1;
  } catch (err) {
    record.ledgerCheck = { ok: false, error: String(err?.message ?? err) };
    code = 1;
  }
}
record.host.loadAfter = os.loadavg();
record.host.thermalAfter = thermal();
record.host.topAfter = topProcs();
record.ms = Math.round(performance.now() - T0);
record.ok = code === 0;
if (outFile) { mkdirSync(path.dirname(outFile), { recursive: true }); appendFileSync(outFile, JSON.stringify(record) + "\n"); }
for (const r of record.page?.runs ?? []) log(`RUN ${r.i}: ${r.ok ? "ok" : "FAILED"} ${r.ms} ms${r.proofs ? ` proofs ${r.proofs.map((p) => `k${p.k}:${p.ms}ms/${Math.round(p.wasmMemoryMiB ?? 0)}MiB${p.ok ? "" : "!"}`).join(" ")}` : ""}${r.proofStats ? ` proofs ${r.proofStats.map((p) => `k${p.k}:${p.proveMs}ms`).join(" ")}` : ""}${r.error ? ` -- ${r.error.slice(0, 300)}` : ""}`);
log(`memory peaks ${JSON.stringify(record.memory.peak)}; ledger check ${JSON.stringify(record.ledgerCheck ?? null)}; ${record.ok ? "done" : "FAILED"} in ${record.ms} ms`);
if (!has("keep-profile")) { rmSync(profileDir, { recursive: true, force: true }); if (extDir) rmSync(extDir, { recursive: true, force: true }); }
process.exit(code);
