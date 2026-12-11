#!/usr/bin/env node
// This library's phone arm: the React Native example app in its benchmark mode
// (packages/react-native/example/src/bench.ts), driven over adb.
//
//   node bench/android/run-rn.mjs --apk <app-release.apk> --inputs heavy-k16[,heavy-k19,...]
//        [--runs 3] [--port 8790] [--out rn.jsonl] [--install] [--clear] [--timeout-min 30] [--key-files]
//        [--total-mib N]   (Prover.create's totalBytes; default: the package's own, the device's memory budget)
//
// The APK is built with the benchmark server's address baked in (bench/android/build-apk.sh:
// tools/generate.mjs --bench http://127.0.0.1:<port>); this driver serves on that port and
// makes it reachable from the phone with `adb reverse`: /job.json (the inputs and runs),
// /mirror/ (the parameter cache, MIDNIGHT_PP, with Range: the deployed set and the SRS the
// package fetches), /in/<input>/ (the transaction and the dApp's key files), and it takes
// the app's POST /mark, /run, /result and /done. Every proven transaction is read back by the
// ledger's own deserializer. While the app runs, the driver reads the app process's VmHWM
// (its peak resident size) and VmRSS from /proc every second over adb, splits them by the
// app's marks, and notices a process that died (a low-memory kill shows as the process gone
// before its run's report). One JSON line per input goes to --out. ANDROID_SERIAL picks
// the device. With --key-files the app downloads the dApp's key files natively into its own
// files directory (the example's BenchFiles module, as a wallet stores a key it fetched) and
// hands the package their paths (ProvingKeyFiles), so the key never crosses JavaScript;
// without it the app fetches the key as bytes.
import { createReadStream, existsSync, readFileSync, statSync, appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { execFileSync, spawn } from "node:child_process";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const flag = (name, dflt) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : dflt; };
const has = (name) => args.includes(`--${name}`);
const WORK = process.env.BENCH_WORK ?? path.join(os.tmpdir(), "bench-vs-midnight");
const APP = "com.cardananium.example";
const apk = flag("apk") ? path.resolve(flag("apk")) : null;
const inputs = String(flag("inputs", "heavy-k16")).split(",");
const runs = Number(flag("runs", 3));
const port = Number(flag("port", 8790));
const outFile = path.resolve(flag("out", path.join(WORK, "results", "rn.jsonl")));
const pp = process.env.MIDNIGHT_PP ?? path.join(os.homedir(), ".cache", "midnight", "zk-params");
const adbBin = process.env.ADB ?? path.join(process.env.ANDROID_HOME ?? path.join(os.homedir(), "Library/Android/sdk"), "platform-tools/adb");
const serialArgs = process.env.ANDROID_SERIAL ? ["-s", process.env.ANDROID_SERIAL] : [];
const adb = (...a) => execFileSync(adbBin, [...serialArgs, ...a], { encoding: "utf8", maxBuffer: 64 << 20 }).trim();
const T0 = Date.now();
const log = (s) => console.log(`[rn +${((Date.now() - T0) / 1000).toFixed(1)}s] ${s}`);

// --- the job and the files it names
const files = new Map();
const job = { label: `rn ${new Date().toISOString()}`, runs, inputs: [], ...(flag("total-mib") ? { totalBytes: Number(flag("total-mib")) * 1048576 } : {}) };
for (const name of inputs) {
  const dir = path.join(WORK, "inputs", name);
  const m = JSON.parse(readFileSync(path.join(dir, "request.json"), "utf8"));
  const entry = { name, k: m.calls?.[0]?.k ?? 15, runs, tx: `/in/${name}/tx.unproven.bin` };
  files.set(`/in/${name}/tx.unproven.bin`, path.join(dir, m.tx.file));
  const c = m.calls?.[0];
  if (c) {
    entry.keyLocation = c.keyLocation;
    for (const [part, ext] of [["proverKey", "prover"], ["verifierKey", "verifier"], ["ir", "bzkir"]]) {
      const route = `/in/${name}/${c.circuitId}.${ext}`;
      files.set(route, path.join(dir, c[part].file));
      entry[{ prover: "prover", verifier: "verifier", bzkir: "ir" }[ext]] = route;
    }
  }
  job.inputs.push(entry);
}

// --- the server
const require = createRequire(path.join(HERE, "..", "web", "package.json"));
const { Transaction } = await import(require.resolve("@midnightntwrk/ledger-v9"));
const record = { bench: "android-rn", inputs, runs, totalMib: flag("total-mib") ? Number(flag("total-mib")) : null, startedAt: new Date().toISOString(), device: null, created: null, marks: [], runs_: [], results: [], samples: [], done: null };
let mark = "start";
const readBody = (req) => new Promise((resolve, reject) => { const parts = []; req.on("data", (d) => parts.push(d)); req.on("end", () => resolve(Buffer.concat(parts))); req.on("error", reject); });
const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const p = decodeURIComponent(url.pathname);
  try {
    if (req.method === "POST") {
      const body = await readBody(req);
      if (p === "/mark") { const v = JSON.parse(body.toString("utf8")); mark = v.what; record.marks.push({ ...v, atMs: Date.now() - T0 }); log(`mark ${mark}`); }
      else if (p === "/created") { record.created = JSON.parse(body.toString("utf8")); log(`created ${JSON.stringify(record.created)}`); }
      else if (p === "/run") { const v = JSON.parse(body.toString("utf8")); record.runs_.push({ ...v, atMs: Date.now() - T0 }); log(`run ${JSON.stringify(v).slice(0, 300)}`); }
      else if (p === "/result") {
        const r = { input: url.searchParams.get("input"), i: Number(url.searchParams.get("i")), bytes: body.length };
        try { Transaction.deserialize("signature", "proof", "pre-binding", new Uint8Array(body)); r.ledgerCheck = true; } catch (e) { r.ledgerCheck = false; r.error = String(e?.message ?? e); }
        record.results.push(r);
      } else if (p === "/done") { record.done = JSON.parse(body.toString("utf8")); log(`done ${JSON.stringify(record.done)}`); }
      res.writeHead(200).end("ok");
      return;
    }
    if (p === "/job.json") { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(job)); return; }
    let file = files.get(p) ?? null;
    if (!file && p.startsWith("/mirror/")) { const f = path.resolve(pp, "." + p.slice("/mirror".length)); if (f.startsWith(pp)) file = f; }
    if (!file || !existsSync(file) || !statSync(file).isFile()) { res.writeHead(404).end("not found"); return; }
    const size = statSync(file).size;
    const range = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range ?? "");
    if (range) {
      const start = Number(range[1]), end = range[2] ? Math.min(Number(range[2]), size - 1) : size - 1;
      if (start >= size) { res.writeHead(416, { "content-range": `bytes */${size}` }).end(); return; }
      res.writeHead(206, { "content-length": end - start + 1, "content-range": `bytes ${start}-${end}/${size}`, "accept-ranges": "bytes" });
      createReadStream(file, { start, end }).pipe(res);
      return;
    }
    res.writeHead(200, { "content-length": size, "accept-ranges": "bytes" });
    if (req.method === "HEAD") { res.end(); return; }
    createReadStream(file).pipe(res);
  } catch (err) {
    res.writeHead(500).end(String(err));
  }
});
await new Promise((resolve, reject) => { server.once("error", reject); server.listen(port, "127.0.0.1", resolve); });

// --- the device
const prop = (k) => { try { return adb("shell", "getprop", k); } catch { return null; } };
record.device = { model: prop("ro.product.model"), android: prop("ro.build.version.release"), sdk: prop("ro.build.version.sdk"), soc: prop("ro.soc.model"), memTotalKiB: Number(/MemTotal:\s+(\d+)/.exec(adb("shell", "cat", "/proc/meminfo"))?.[1] ?? 0) };
log(`device ${JSON.stringify(record.device)}`);
adb("reverse", `tcp:${port}`, `tcp:${port}`);
if (apk && has("install")) { log(`installing ${path.basename(apk)}`); try { adb("uninstall", APP); } catch {} adb("install", apk); }
if (has("clear")) adb("shell", "pm", "clear", APP);
if (has("key-files")) {
  // The app downloads each part natively into its own files directory and proves by path.
  for (const entry of job.inputs) {
    if (!entry.keyLocation) continue;
    const part = (route) => ({ route, name: `${entry.name}/${path.basename(files.get(route))}`, size: statSync(files.get(route)).size });
    entry.keyFiles = { proverKey: part(entry.prover), verifierKey: part(entry.verifier), irSource: part(entry.ir) };
  }
}
try { adb("logcat", "-c"); } catch {}
const logcat = spawn(adbBin, [...serialArgs, "logcat", "-v", "time", "ReactNativeJS:V", "ReactNative:V", "AndroidRuntime:E", "DEBUG:V", "libc:F", "lowmemorykiller:V", "lmkd:V", "ActivityManager:I", "*:S"], { stdio: ["ignore", "pipe", "ignore"] });
let logText = "";
logcat.stdout.on("data", (d) => { logText += d; if (logText.length > 4 << 20) logText = logText.slice(-2 << 20); });
adb("shell", "am", "start", "-W", "-n", `${APP}/.MainActivity`);
const pidOf = () => { try { return adb("shell", "pidof", APP) || null; } catch { return null; } };
let pid = pidOf();
log(`launched pid ${pid}`);
const timeoutMs = Number(flag("timeout-min", 30)) * 60000;
let died = null;
while (!record.done && Date.now() - T0 < timeoutMs) {
  const now = pidOf();
  if (!now) { died = { atMs: Date.now() - T0, mark }; log(`the app process is gone (last mark ${mark})`); break; }
  pid = now;
  try {
    const st = adb("shell", `cat /proc/${pid}/status`);
    const kib = (k) => Number(new RegExp(`${k}:\\s+(\\d+)`).exec(st)?.[1] ?? 0);
    record.samples.push({ atMs: Date.now() - T0, mark, hwmMiB: kib("VmHWM") / 1024, rssMiB: kib("VmRSS") / 1024, swapMiB: kib("VmSwap") / 1024 });
  } catch {}
  await new Promise((r) => setTimeout(r, 1000));
}
logcat.kill();
try { adb("shell", "am", "force-stop", APP); } catch {}
try { adb("reverse", "--remove", `tcp:${port}`); } catch {}
server.close();
record.died = died;
record.logTail = logText.split("\n").filter((l) => /PNP-BENCH|lowmemory|lmkd|Kill|FATAL|AndroidRuntime/i.test(l)).slice(-40);
const peakOf = (xs, key) => xs.reduce((m, s) => Math.max(m, s[key] ?? 0), 0);
record.memory = { peakHwmMiB: peakOf(record.samples, "hwmMiB"), peakRssMiB: peakOf(record.samples, "rssMiB"), byMark: {} };
for (const s of record.samples) { const b = (record.memory.byMark[s.mark] ??= { n: 0, hwmMiB: 0, rssMiB: 0 }); b.n++; b.hwmMiB = Math.max(b.hwmMiB, s.hwmMiB); b.rssMiB = Math.max(b.rssMiB, s.rssMiB); }
record.ms = Date.now() - T0;
mkdirSync(path.dirname(outFile), { recursive: true });
appendFileSync(outFile, JSON.stringify(record) + "\n");
for (const r of record.runs_) log(`RUN ${r.input} ${r.i}: ${r.ok ? "ok" : "FAILED"} ${r.ms} ms ${r.error ?? ""}`);
log(`peak VmHWM ${record.memory.peakHwmMiB.toFixed(0)} MiB; ledger checks ${record.results.map((r) => r.ledgerCheck).join(",")}; ${died ? "the app died" : record.done ? "done" : "timed out"}`);
process.exit(record.done?.ok ? 0 : 1);
