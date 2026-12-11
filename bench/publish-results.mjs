#!/usr/bin/env node
// A sanitised copy of a run's records, published beside docs/benchmarks.md so that every
// figure on the page can be checked against the records it came from:
//
//   node bench/publish-results.mjs <results dir> <phone dir> <out dir>
//
// <results dir> holds web.jsonl, rn-phone.jsonl, upstream-phone.jsonl, largek-rn.jsonl,
// env.json, excluded.jsonl, chart-notes.json and NOTES.md (what was changed in the records
// after the run, and why); <phone dir> the phone sessions' evidence directories. Written:
// the same JSON lines, each record keeping what the tables read (times, memory, samples,
// outcomes, ledger checks, the load and the busiest processes at the start), with these
// taken out: absolute paths (a process is named by its file name), local ports and URLs,
// the browser's console and the app's log tail, device serial numbers (the model, Android
// version and memory stay), the scratch directory; the memory samples of Midnight's k = 22
// attempts on the phone; and from the one phone log kept, only the lines of the low-memory
// killer and of the activity manager's kills and deaths. No full log is published.
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync, copyFileSync } from "node:fs";
import path from "node:path";

const [resultsDir, phoneDir, outDir] = process.argv.slice(2).map((p) => path.resolve(p));
if (!outDir) { console.error("usage: publish-results.mjs <results dir> <phone dir> <out dir>"); process.exit(2); }
mkdirSync(outDir, { recursive: true });
const read = (f) => readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));

// Strings: an absolute path becomes its file name, a local URL loses its host and port.
const cleanString = (s) => s
  .replace(/file:\/\/\/[^\s"'),;]*/g, (p) => path.basename(p))
  .replace(/https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?/g, "")
  .replace(/(?:^|(?<=[\s"'(=]))(?:\/(?:Users|home|private|tmp|var|data|System|Applications|opt|usr|Library)[^\s"'),;]*)/g, (p) => path.basename(p))
  .replace(/(?:\.\.\/)+[^\s"'),;]*/g, (p) => path.basename(p));
// The busiest processes at a session's start and end: a process of an installed desktop
// application (under /Applications) is named only as one; system processes keep their names.
const cleanTop = (xs) => xs.map((t) => (/\/Applications\/[^/]+\.app\//.test(t) ? `${t.trim().split(/\s+/)[0]} a desktop app` : cleanString(t)));
const clean = (v, key) => Array.isArray(v) ? (/^top(Before|After)$/.test(key ?? "") ? cleanTop(v) : v.map((x) => clean(x))) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, clean(x, k)])) : typeof v === "string" ? cleanString(v) : v;
const drop = (o, keys) => { const c = { ...o }; for (const k of keys) delete c[k]; return c; };
const device = (d) => d && { model: d.model, android: d.android, sdk: d.sdk, soc: d.soc, memTotalKiB: d.memTotalKiB };
const writeLines = (name, xs) => { writeFileSync(path.join(outDir, name), xs.map((x) => JSON.stringify(x)).join("\n") + "\n"); return `${name}: ${xs.length} records`; };
const log = [];

// The browser sessions: the console and the driver's settings (ports, profile) are dropped.
if (existsSync(path.join(resultsDir, "web.jsonl"))) {
  log.push(writeLines("web.jsonl", read(path.join(resultsDir, "web.jsonl")).map((x) => clean({
    ...drop(x, ["console", "settings", "request"]),
    page: x.page && drop(x.page, ["page"]),
  }))));
}
// The phone, this library: the app's log tail and its scratch directory are dropped.
for (const f of ["rn-phone.jsonl", "largek-rn.jsonl"]) {
  if (!existsSync(path.join(resultsDir, f))) continue;
  log.push(writeLines(f, read(path.join(resultsDir, f)).map((x) => clean({ ...drop(x, ["logTail"]), device: device(x.device), created: x.created && drop(x.created, ["scratchDir"]) }))));
}
// The phone, Midnight's command-line prover: its request path and the device's serial are dropped.
if (existsSync(path.join(resultsDir, "upstream-phone.jsonl"))) {
  log.push(writeLines("upstream-phone.jsonl", read(path.join(resultsDir, "upstream-phone.jsonl")).map((x) => clean({ ...drop(x, ["request", "label"]), device: device(x.device) }))));
}
// The run's environment and the files the tables are made with.
if (existsSync(path.join(resultsDir, "env.json"))) {
  const env = JSON.parse(readFileSync(path.join(resultsDir, "env.json"), "utf8"));
  delete env.paramCache;
  if (env.host) delete env.host.dataVolumeFree;
  if (env.container) delete env.container.containersRunning;
  writeFileSync(path.join(outDir, "env.json"), JSON.stringify(clean(env), null, 2) + "\n");
  log.push("env.json");
}
for (const f of ["excluded.jsonl", "chart-notes.json", "NOTES.md"]) {
  if (existsSync(path.join(resultsDir, f))) { copyFileSync(path.join(resultsDir, f), path.join(outDir, f)); log.push(f); }
}
// Midnight's k = 22 attempts on the phone: the samples taken on the phone itself and streamed
// (epoch seconds, MemAvailable kB, SwapFree kB, then the prover's VmHWM and VmRSS kB once it
// runs), and from the last attempt's log the low-memory killer's and the kills' lines only.
const evidence = readdirSync(phoneDir).filter((d) => d.startsWith("midnight-k22-evidence")).sort();
for (const [i, d] of evidence.entries()) {
  const name = `midnight-k22-attempt-${i + 3}`;
  const samples = path.join(phoneDir, d, "samples-host.log");
  if (existsSync(samples)) {
    writeFileSync(path.join(outDir, `${name}-samples.txt`), "# epoch_s MemAvailable_kB SwapFree_kB [VmHWM_kB VmRSS_kB]: the phone's memory and Midnight's prover, once a second\n" + readFileSync(samples, "utf8"));
    log.push(`${name}-samples.txt`);
  }
  const logcat = path.join(phoneDir, d, "logcat-during-run.log");
  if (existsSync(logcat)) {
    const keep = readFileSync(logcat, "utf8").split("\n").filter((l) => /\b(lmkd|lowmemorykiller)\b|I\/am_kill|I\/am_low_memory|ActivityManager\(\s*\d+\): (Killing|Process .* has died)/.test(l));
    writeFileSync(path.join(outDir, `${name}-lmk.txt`), "# the phone's log during the attempt, only the low-memory killer's lines and the activity manager's kills and deaths\n" + keep.join("\n") + "\n");
    log.push(`${name}-lmk.txt: ${keep.length} lines`);
  }
}
console.log(log.join("\n"));
