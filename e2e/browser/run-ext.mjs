// Run the browser gate end to end in a REAL Chrome, in a REAL MV3 extension.
//
//   node e2e/browser/serve.mjs &            # the report collector
//   node e2e/browser/run-ext.mjs
//
// Chrome 151 removed `--load-extension`, so the extension goes in over the
// DevTools Protocol with `Extensions.loadUnpacked`. That is not a workaround
// for a test rig — it is how an extension is loaded unpacked at all now.
//
// TX MODE (additive; nothing below it changes):
//
//   node e2e/browser/run-ext.mjs --tx [--fixture shielded-transfer] [--sessions 3] [--runs 2]
//        [--threads 0] [--cancel-at-ms 1000 | --no-cancel] [--gpu] [--max-pages 16384]
//        [--no-gpu] [--body paged|resident|auto] [--windows | --no-windows] [--ntt auto|<log2>] [--ntt-flight | --no-ntt-flight] [--ntt-many 0|1] [--ntt-list auto|off|<log2>]
//        [--base-cache-mib <n>] [--ntt-kept <n>] [--ntt-tie pool|device]   (the probe's knobs under --ntt auto: the runs kept of a block, the
//                                                     side a size goes to when its second round is within its spread,
//                                                     the device by default; the row's caps.gpu.nttFloor.asked says
//                                                     what the probe was given)
//   (no flag = the package's defaults: gpu "auto" — the device where it wins
//    its probe —, the paged prover, windows on the device, the transform floor
//    "auto" — the device's answer at the circuits' sizes)
//        [--wasm <dir; default: the stand modules of web/out>] [--ext packages/chrome/example] [--out web/measurements/ext-tx-<date>.jsonl]
//        [--no-build] [--keep-profile] [--hold-ms 600000]
//        [--request <dir>/request.json]   (a saved "pnp-unproven-tx/1" contract call instead of a fixture: its
//                                          transaction and keys are copied into the bundle for the session, the
//                                          network is ledger-9, the circuits' SRS are fetched, and each run
//                                          passes the dApp's keys as bytes to proveTransaction — a key over
//                                          64 MiB is what Chrome's messages cannot carry, so the client uploads
//                                          it in pieces; the verdict holds run 1 to an upload in pieces of at
//                                          most 16 MiB, every later run to none (the pool holds it), and every
//                                          run to the same bytes at the seed; no cancel leg)
//
// The extension is `@cardananium/prover-chrome`'s example (`packages/chrome/example`),
// the host the gate runs in. Per session: `example/build.mjs` runs
// `pnp-copy-assets` (the packages, the wasm from `--wasm`, the agent), copies
// the fixtures and merges the manifest; `config.json` is written for the
// session; a local mirror of the zk-params cache (`MIDNIGHT_PP`, else
// `~/.cache/midnight/zk-params`) is served on 127.0.0.1 with `Range`,
// `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy:
// cross-origin` (the offscreen document is `require-corp`); a FRESH Chrome
// profile (so OPFS starts empty and the quota is observed filling) gets the
// extension over CDP; the service worker opens `page.html`, whose auto mode
// runs storage → open (the offscreen document, its worker, the artefacts
// fetched into OPFS and the keys attached) → check → estimate → [the cancel
// leg] → prove × runs → close → the OPFS listing → report, one console line
// per fact (`PNP-*`, see page.js), which this driver reads off
// `Runtime.consoleAPICalled` on the page's target. Nothing goes through the
// report collector: the page's console IS the report.
//
// What is measured, per session, and written as one JSON line to `--out`:
// the walls (the module's `ms` inside the worker, the page's round trip),
// the module's own peak (`peakMiB` = peak live bytes, `memMiB` = linear
// memory) from `PNP-DONE`, `performance.measureUserAgentSpecificMemory()`
// asked IN THE OFFSCREEN DOCUMENT (the agent cluster the prover worker and
// the thread pool live in) one measurement at a time, each answered at the
// agent's next garbage collection (13–60 s later, measured; the API is not
// exposed in a worker in Chrome 153, and the threads build's shared memory
// is attributed to no scope — the host build's worker memory is), with the
// peak and its breakdown; the extension renderer's RSS sampled every second
// from outside (`ps`, the helpers whose parent is the launched Chrome,
// `--extension-process` flagged, the peak's pid cross-checked against
// `SystemInfo.getProcessInfo`'s busiest renderer), the progress and event
// counts the PAGE saw, the cancel latency
// (from the page's abort to the rejection), `navigator.storage.estimate()`
// before and after, the OPFS root's entries after the worker released its
// handles, every target's lifetime (the worker condemned by the cancel is
// seen dying from the browser process, and its successor being born), and
// the 1-minute load before and after; and per run, each proof of the
// transaction (k, proverKind, ms, the scratch's disk bytes read and written, the
// bytes its RAM tier held) in `runs[].proofStats` and the device's counters
// over that transaction in `runs[].gpu` — from the page's DONE line, or
// from the worker's verbose lines where the bundle's worker predates them
// (`runs[].statsFrom` says which; `fillRunStats` in tx-shared.mjs). The
// verdict is the gate's: every
// proving run's bytes == the golden, the cancel's `reason` seen by the
// page, the run after it (a fresh worker over the same OPFS pool, the
// artefacts `present`, not fetched) == the golden, at least four
// `tx_proof` events at the page.
import { launch, browserWs, Cdp, sleep, ended, untilEnded, chromeBinary } from "./cdp.mjs";
import { startMirror, txGolden, TX_GOLDENS, mean, median, fmt, MiB, fillRunStats, describeRunStats, standAssets } from "./tx-shared.mjs";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync, readFileSync, statSync, appendFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { homedir, loadavg, tmpdir, cpus } from "node:os";
import { createHash } from "node:crypto";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..");
const argv = process.argv.slice(2);
const flag = (name) => argv.includes(name);
const opt = (name, fallback) => {
  const i = argv.indexOf(name);
  return i === -1 || i + 1 >= argv.length ? fallback : argv[i + 1];
};

// ---------------------------------------------------------------------------
// TX MODE
// ---------------------------------------------------------------------------

/** RSS of the launched Chrome's helper processes, from outside, once. */
function sampleRss(chromePid) {
  const ps = spawnSync("ps", ["-axo", "pid=,ppid=,rss=,args="], { encoding: "utf8" });
  if (ps.status !== 0) return [];
  const out = [];
  for (const line of ps.stdout.split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/.exec(line);
    if (!m) continue;
    const [, pid, ppid, rss, args] = m;
    if (Number(ppid) !== chromePid) continue;
    const type = /--type=([a-z-]+)/.exec(args)?.[1] ?? "browser";
    out.push({ pid: Number(pid), rssKiB: Number(rss), type, extension: /--extension-process/.test(args) });
  }
  return out;
}

async function runTxMode() {
  const EXT = resolve(opt("--ext", process.env.EXT ?? join(ROOT, "packages", "chrome", "example")));
  // The stand modules under the package's names unless a directory is named
  // (the proofs are seeded, to be held against the goldens; see `standAssets`).
  const WASM = resolve(opt("--wasm", process.env.PNP_WASM_DIR ?? standAssets()));
  // `--request <request.json>`: a saved contract call (its transaction, its keys, its SRS) instead of a fixture.
  const REQUEST = opt("--request", "") ? resolve(opt("--request", "")) : null;
  const requestManifest = REQUEST ? JSON.parse(readFileSync(REQUEST, "utf8")) : null;
  const FIXTURE = requestManifest ? requestManifest.label ?? basename(dirname(REQUEST)) : opt("--fixture", "shielded-transfer");
  const SESSIONS = Number(opt("--sessions", 3));
  const RUNS = Number(opt("--runs", 2));
  const THREADS = Number(opt("--threads", 0));
  const CANCEL_AT = flag("--no-cancel") || REQUEST ? 0 : Number(opt("--cancel-at-ms", 1000));
  // `--gpu` / `--no-gpu` pin the device on or off; neither leaves the package's default ("auto").
  const GPU = flag("--gpu") ? true : flag("--no-gpu") ? false : undefined;
  // `--body paged|resident`: pin the transaction's prover kind (`unstable.txProverKind`);
  // `--windows`: with `--gpu`, the paged prover's numerator windows on the device.
  const BODY = opt("--body", "");
  const WINDOWS = flag("--windows") ? true : flag("--no-windows") ? false : undefined;
  // `--ntt auto|<log2>`: the size from which the paged prover's transforms go
  // to the device (`unstable.gpuNttMinLogN`), or the device's own answer;
  // absent, the package's default.
  const NTT = opt("--ntt", "") === "" ? undefined : opt("--ntt", "") === "auto" ? "auto" : Number(opt("--ntt", ""));
  // `--ntt-flight` / `--no-ntt-flight`: pin the transforms' request in flight
  // (`unstable.gpuNttFlight`); neither leaves the package's default.
  const NTT_FLIGHT = flag("--ntt-flight") ? true : flag("--no-ntt-flight") ? false : undefined;
  // `--ntt-many 0|1`: a class's transforms several to one device request
  // (`unstable.gpuNttMany`), or each in a request of its own; absent,
  // the package's default (on). An A/B names both arms.
  // The row's `caps.gpu.nttMany` says whether it took.
  const NTT_MANY_OPT = opt("--ntt-many", "");
  if (NTT_MANY_OPT !== "" && NTT_MANY_OPT !== "0" && NTT_MANY_OPT !== "1") throw new Error(`--ntt-many ${NTT_MANY_OPT}: 0 or 1`);
  const NTT_MANY = NTT_MANY_OPT === "" ? undefined : NTT_MANY_OPT === "1";
  // `--split`: the agent and the pool on every MSM at once (`unstable.gpuSplit`,
  // `pnpw_gpu_split`); absent, the package's default (off).
  const SPLIT = flag("--split") ? true : undefined;
  // `--ntt-list auto|off|<log2>`: the size from which a class's LISTS of
  // transforms go to the device in batches below `--ntt`'s floor
  // (`unstable.gpuNttListMinLogN`): the device's own answer, none, or
  // a size as given; absent, the package's default (the device's own
  // answer; `off` for none). The row's
  // `caps.gpu.nttListMin` says the floor in force, `caps.gpu.nttListFloor`
  // the probe behind an `auto`.
  const NTT_LIST_OPT = opt("--ntt-list", "");
  if (NTT_LIST_OPT !== "" && NTT_LIST_OPT !== "auto" && NTT_LIST_OPT !== "off" && !/^\d+$/.test(NTT_LIST_OPT)) throw new Error(`--ntt-list ${NTT_LIST_OPT}: auto, off or a size (log2)`);
  const NTT_LIST = NTT_LIST_OPT === "" ? undefined : NTT_LIST_OPT === "auto" ? "auto" : NTT_LIST_OPT === "off" ? null : Number(NTT_LIST_OPT);
  // `--ntt-kept <n>` / `--ntt-tie pool|device`: the probe's knobs under
  // `--ntt auto` or the default (`unstable.gpuNttProbe`): the runs kept
  // of each block, and the side a size still within the spread goes to.
  // A knob the probe would not read fails here: an arm must run what its
  // flags say (the probe runs only under "auto" with a device).
  const NTT_KEPT = opt("--ntt-kept", "") === "" ? undefined : Number(opt("--ntt-kept", ""));
  const NTT_TIE = opt("--ntt-tie", "") === "" ? undefined : opt("--ntt-tie", "");
  if (NTT_KEPT !== undefined && !(Number.isInteger(NTT_KEPT) && NTT_KEPT >= 0)) throw new Error(`--ntt-kept ${opt("--ntt-kept", "")}: a whole number, 0 the module's default`);
  if (NTT_TIE !== undefined && NTT_TIE !== "pool" && NTT_TIE !== "device") throw new Error(`--ntt-tie ${NTT_TIE}: pool or device`);
  if ((NTT_KEPT !== undefined || NTT_TIE !== undefined) && (typeof NTT === "number" || GPU === false)) throw new Error("--ntt-kept / --ntt-tie are the probe's: not with a pinned --ntt <log2> or --no-gpu");
  const NTT_PROBE = NTT_KEPT === undefined && NTT_TIE === undefined ? undefined : { ...(NTT_KEPT === undefined ? {} : { kept: NTT_KEPT }), ...(NTT_TIE === undefined ? {} : { tie: NTT_TIE }) };
  // `--base-cache-mib <n>`: the room for SRS tables registered with the
  // agent (the profile's `baseCacheBytes`; 6 MiB when absent - two tables
  // of 2^15 points): the A/B of a cache that holds every proof's tables of
  // a transaction against one that holds the largest proof's.
  const BASE_CACHE_MIB = opt("--base-cache-mib", "") === "" ? undefined : Number(opt("--base-cache-mib", ""));
  if (BASE_CACHE_MIB !== undefined && !(Number.isInteger(BASE_CACHE_MIB) && BASE_CACHE_MIB >= 0)) throw new Error(`--base-cache-mib ${opt("--base-cache-mib", "")}: whole MiB`);
  const MAX_PAGES = Number(opt("--max-pages", 16384));
  const SEED = Number(opt("--seed", 42));
  const HOLD = Number(opt("--hold-ms", process.env.HOLD_MS ?? 600000));
  const PORT = Number(process.env.CDP_PORT || 9461);
  const KEEP = flag("--keep-profile");
  const date = new Date().toISOString().slice(0, 10);
  const OUT = resolve(opt("--out", join(ROOT, "web", "measurements", `ext-tx-${date}.jsonl`)));
  const cacheDir = process.env.MIDNIGHT_PP ?? join(homedir(), ".cache", "midnight", "zk-params");
  const chromeVersion = spawnSync(chromeBinary(), ["--version"], { encoding: "utf8" }).stdout?.trim() ?? "?";

  console.log(`## tx mode: ${FIXTURE} @ seed ${SEED}, ${SESSIONS} session(s) × ${RUNS} run(s), threads ${THREADS || "profile"}, maxPages ${MAX_PAGES} (${(MAX_PAGES / 16384).toFixed(2)} GiB), gpu ${GPU}, cancel ${CANCEL_AT ? `at ${CANCEL_AT} ms in its own session` : "off"}`);
  console.log(`## extension ${EXT}; wasm ${WASM}; mirror of ${cacheDir}; ${chromeVersion}; node ${process.version}; ${cpus().length} cpus; load ${loadavg().map((l) => l.toFixed(2)).join(" ")}`);

  // 1. the bundle: pnp-copy-assets, the fixtures, the manifest.
  if (!flag("--no-build")) {
    const b = spawnSync(process.execPath, [join(EXT, "build.mjs"), "--wasm", WASM], { stdio: ["ignore", "pipe", "inherit"], encoding: "utf8" });
    process.stdout.write(b.stdout.split("\n").map((l) => `   build: ${l}`).join("\n") + "\n");
    if (b.status !== 0) {
      console.log(`## example/build.mjs failed (${b.status})`);
      return 2;
    }
  }
  // The request's transaction and keys into the bundle (the page reads them as a dApp holds its keys), taken out at exit.
  let request = null;
  if (requestManifest) {
    const from = dirname(REQUEST);
    const into = join(EXT, "fixtures", "request");
    rmSync(into, { recursive: true, force: true });
    mkdirSync(into, { recursive: true });
    process.on("exit", () => rmSync(into, { recursive: true, force: true }));
    copyFileSync(join(from, requestManifest.tx.file), join(into, "tx.unproven.bin"));
    const calls = [];
    for (const c of requestManifest.calls) {
      const files = {};
      for (const [part, ext] of [["proverKey", "prover"], ["verifierKey", "verifier"], ["ir", "bzkir"]]) {
        const src = join(from, c[part].file);
        if (statSync(src).size !== c[part].bytes) throw new Error(`${src}: not the ${c[part].bytes} bytes the request names`);
        copyFileSync(src, join(into, `${c.circuitId}.${ext}`));
        files[ext] = `fixtures/request/${c.circuitId}.${ext}`;
      }
      calls.push({ location: c.keyLocation, k: c.k, prover: files.prover, verifier: files.verifier, ir: files.bzkir, bytes: c.proverKey.bytes + c.verifierKey.bytes + c.ir.bytes });
    }
    request = { label: FIXTURE, tx: "fixtures/request/tx.unproven.bin", calls, srsPaths: (requestManifest.params ?? []).map((p) => p.file) };
    console.log(`## request ${REQUEST}: ${calls.map((c) => `${c.location} k=${c.k} ${fmt(c.bytes / MiB, 1)} MiB of keys`).join("; ")}; SRS ${request.srsPaths.join(", ")}`);
  }
  const moduleFile = join(EXT, "pnp", "assets", "pnp_wasm.wasm");
  const threadsFile = join(EXT, "pnp", "assets", "pnp_wasm_threads.wasm");
  const sha = (f) => (existsSync(f) ? createHash("sha256").update(readFileSync(f)).digest("hex") : null);
  const modules = {
    host: { bytes: existsSync(moduleFile) ? statSync(moduleFile).size : null, sha256: sha(moduleFile) },
    threads: { bytes: existsSync(threadsFile) ? statSync(threadsFile).size : null, sha256: sha(threadsFile) },
  };
  console.log(`## modules: host ${fmt(modules.host.bytes / MiB, 2)} MiB ${modules.host.sha256?.slice(0, 12)}…, threads ${fmt(modules.threads.bytes / MiB, 2)} MiB ${modules.threads.sha256?.slice(0, 12)}…`);
  // The golden is read from the crate that owns it (goldens/tx.txt), not
  // from the copy `build.mjs` put in the bundle: the page compares against
  // the copy, and the verdict below holds the page's `golden` to this one.
  const golden = txGolden(FIXTURE);
  console.log(`## golden (${TX_GOLDENS}): ${golden ? `${golden.sha} (${golden.proofs} proofs, seed ${golden.seed})` : "none for this fixture"}`);

  // `--no-unlimited-storage`: the same bundle with that one permission
  // taken out of the built manifest for this invocation (put back after),
  // so `navigator.storage.estimate()` shows what the permission buys.
  const manifestFile = join(EXT, "manifest.json");
  const manifestText = existsSync(manifestFile) ? readFileSync(manifestFile, "utf8") : null;
  const UNLIMITED = !flag("--no-unlimited-storage");
  if (!UNLIMITED && manifestText) {
    const m = JSON.parse(manifestText);
    m.permissions = (m.permissions ?? []).filter((p) => p !== "unlimitedStorage");
    writeFileSync(manifestFile, JSON.stringify(m, null, 2) + "\n");
    console.log(`## manifest without unlimitedStorage for this run: permissions ${JSON.stringify(m.permissions)}`);
  }
  process.on("exit", () => { if (!UNLIMITED && manifestText) writeFileSync(manifestFile, manifestText); });

  // 2. the mirror.
  const mirror = await startMirror(cacheDir);
  console.log(`## mirror ${mirror.url}`);
  mkdirSync(dirname(OUT), { recursive: true });

  const plan = [];
  for (let s = 1; s <= SESSIONS; s++) plan.push({ session: s, kind: "golden", runs: RUNS, cancelAfterMs: 0 });
  if (CANCEL_AT > 0) plan.push({ session: SESSIONS + 1, kind: "cancel", runs: 1, cancelAfterMs: CANCEL_AT });

  const rows = [];
  let failures = 0;
  for (const step of plan) {
    const row = await runSession(step);
    rows.push(row);
    appendFileSync(OUT, JSON.stringify(row) + "\n");
    if (!row.ok) failures++;
  }
  mirror.server.close();

  // The tables.
  console.log();
  console.log(`## ${FIXTURE}: per run (${chromeVersion}; the module's ms is the worker's wasm call, round trip the page's; peak = the module's peak live, linear = its memory; UA memory = performance.measureUserAgentSpecificMemory in the offscreen document, the peak of its answers (one per GC); RSS = the extension renderer from outside, peak of the 1 s samples)`);
  console.log(`   session  run   threads  wall ms  round trip  same   peak MiB  linear MiB  UA mem MiB  ext RSS MiB  progress  events(tx_proof)  load 1m`);
  for (const row of rows) {
    for (const r of row.runs) {
      console.log(
        `   ${String(row.session).padStart(7)}  ${String(r.run === 0 ? "cancel" : r.run).padStart(3)}   ${String(row.threads.running ?? "?").padStart(7)}  ${fmt(r.ms).padStart(7)}  ${fmt(r.roundTripMs).padStart(10)}  ${String(r.same == null ? "—" : r.same ? "YES" : "NO").padStart(4)}   ${fmt(r.peakMiB, 1).padStart(8)}  ${fmt(r.memMiB, 1).padStart(10)}  ${fmt(row.memory.offscreen.peakBytes == null ? null : row.memory.offscreen.peakBytes / MiB, 1).padStart(10)}  ${fmt(row.rss.extensionPeakKiB == null ? null : row.rss.extensionPeakKiB / 1024, 1).padStart(11)}  ${String(r.progress).padStart(8)}  ${String(`${r.events}(${r.txProofEvents})`).padStart(16)}  ${fmt(row.load.after[0], 2).padStart(7)}`,
      );
    }
    if (row.cancelled) {
      const c = row.cancelled;
      console.log(`   ${String(row.session).padStart(7)}  cancel: reason ${c.reason} (${c.how}) asked at ${c.cancelAtMs} ms, honoured ${c.latencyMs} ms later (${c.afterMs} ms into the call), ${c.progress} progress lines and ${c.events} events had reached the page; then ${row.reopened ? `a fresh worker over the same pool (${row.reopened})` : "NO fresh worker seen"}`);
    }
  }
  const cold = rows.filter((r) => r.kind === "golden").map((r) => r.runs.find((x) => x.run === 1)?.ms).filter((x) => x != null);
  const warm = rows.filter((r) => r.kind === "golden").flatMap((r) => r.runs.filter((x) => x.run > 1).map((x) => x.ms));
  const peaks = rows.flatMap((r) => r.runs.filter((x) => x.run >= 1).map((x) => x.peakMiB)).filter((x) => x != null);
  const ua = rows.map((r) => r.memory.offscreen.peakBytes).filter((x) => x != null).map((x) => x / MiB);
  const rss = rows.map((r) => r.rss.extensionPeakKiB).filter((x) => x != null).map((x) => x / 1024);
  const line = (name, xs, d = 0) => console.log(`   ${name.padEnd(34)} n=${xs.length}  mean ${fmt(mean(xs), d)}  median ${fmt(median(xs), d)}  min–max ${fmt(Math.min(...xs), d)}–${fmt(Math.max(...xs), d)}`);
  console.log();
  console.log(`## ${FIXTURE}: summary (load 1m at the start of each session: ${rows.map((r) => r.load.before[0].toFixed(1)).join(", ")}; at the end: ${rows.map((r) => r.load.after[0].toFixed(1)).join(", ")})`);
  if (cold.length) line("wall ms, run 1 (fresh worker: cold)", cold);
  if (warm.length) line("wall ms, runs 2.. (same worker: warm)", warm);
  if (peaks.length) line("module peak live MiB", peaks, 1);
  if (ua.length) line("UA-specific memory MiB (offscreen)", ua, 1);
  if (rss.length) line("extension renderer RSS MiB", rss, 1);
  const est = rows[0]?.estimate;
  if (est) console.log(`   estimate (session 1): ${est.wallMs} ms [${est.wallMsLo}, ${est.wallMsHi}], peak ${fmt(est.peakBytes / MiB)} MiB of ${fmt(est.totalBytes / MiB)}, concurrency ${est.concurrency}, fits ${est.fits}`);
  const st = rows[0]?.storage ?? [];
  if (st.length) console.log(`   storage (session 1): ${st.map((s) => `${s.when} usage ${fmt(s.usage / MiB, 2)} MiB of quota ${fmt(s.quota / MiB / 1024, 1)} GiB${s.usageDetails ? ` (${Object.entries(s.usageDetails).map(([k, v]) => `${k} ${fmt(v / MiB, 2)}`).join(", ")})` : ""}`).join("; ")}`);
  const opfs = rows[0]?.opfs;
  if (opfs) console.log(`   OPFS (session 1, after close): ${opfs.count} entries, ${fmt(opfs.bytes / MiB, 2)} MiB: ${opfs.files.map((f) => `${f.name} ${f.size == null ? "(locked)" : fmt(f.size / MiB, 2)}`).join(", ")}`);
  console.log(`## written ${rows.length} row(s) to ${OUT}`);
  console.log(failures === 0 ? "EXTENSION TX GATE PASSED" : `EXTENSION TX GATE FAILED (${failures} session(s))`);
  return failures === 0 ? 0 : 1;

  // -- one session: a fresh profile, a fresh Chrome, the extension, the page's auto run -----
  async function runSession(step) {
    const profile = process.env.PROFILE && KEEP ? process.env.PROFILE : mkdtempSync(join(process.env.PROFILE ?? tmpdir(), "pnp-ext-tx-"));
    const config = {
      source: mirror.url, network: request ? "ledger-9" : "testnet-02", fixture: FIXTURE, ...(request ? { request } : {}), seed: SEED, maxPages: MAX_PAGES, threads: THREADS, ...(GPU === undefined ? {} : { gpu: GPU }), ...(BODY ? { body: BODY } : {}), ...(WINDOWS === undefined ? {} : { windows: WINDOWS }), ...(NTT === undefined ? {} : { ntt: NTT }), ...(NTT_FLIGHT === undefined ? {} : { nttFlight: NTT_FLIGHT }), ...(NTT_MANY === undefined ? {} : { nttMany: NTT_MANY }), ...(SPLIT === undefined ? {} : { split: SPLIT }), ...(NTT_LIST === undefined ? {} : { nttList: NTT_LIST }), ...(NTT_PROBE === undefined ? {} : { nttProbe: NTT_PROBE }), ...(BASE_CACHE_MIB === undefined ? {} : { profile: { baseCacheBytes: BASE_CACHE_MIB * 1048576 } }), auto: true, runs: step.runs,
      ...(step.cancelAfterMs ? { cancelAfterMs: step.cancelAfterMs } : {}),
    };
    writeFileSync(join(EXT, "config.json"), JSON.stringify(config, null, 2) + "\n");
    const loadBefore = loadavg();
    const servedBefore = mirror.served.length;
    console.log();
    console.log(`## session ${step.session} (${step.kind}): profile ${profile}, config ${JSON.stringify(config)}, load ${loadBefore.map((l) => l.toFixed(2)).join(" ")}`);

    const row = {
      kind: "ext-tx", date: new Date().toISOString(), chrome: chromeVersion, node: process.version, cpus: cpus().length,
      fixture: FIXTURE, seed: SEED, session: step.session, sessionKind: step.kind, config, modules, golden: golden?.sha ?? null, unlimitedStorage: UNLIMITED,
      threads: { asked: THREADS, running: null, reason: null }, caps: null, check: null, estimate: null,
      runs: [], cancelled: null, reopened: null, storage: [], opfs: null, opfsBeforeClose: null, memoryPage: null,
      memory: { offscreen: { peakBytes: null, peakAtMs: null, samples: 0, all: [], breakdownAtPeak: null, error: null }, workers: [] },
      rss: { extensionPeakKiB: null, extensionPid: null, renderers: {} },
      targets: [], logs: [], errors: [], mirror: { requests: 0, bytes: 0 },
      load: { before: loadBefore, after: null }, wallMs: null, ok: false, verdict: [],
    };

    // Chrome's own component extensions (Docs offline and the like) each run
    // an --extension-process renderer and an offscreen document of their own;
    // off, so the extension renderer sampled below is this extension's.
    const chrome = launch(profile, PORT, ["--disable-component-extensions-with-background-pages"]);
    chrome.stderr.on("data", (d) => {
      if (/FATAL/.test(String(d))) process.stderr.write(`[chrome] ${d}`);
    });
    const { webSocketDebuggerUrl, Browser } = await browserWs(PORT);
    const cdp = await Cdp.connect(webSocketDebuggerUrl);
    const T0 = Date.now();
    let done = false;
    let report = null;
    const sessions = new Map();
    const sessionOf = new Map(); // targetId -> sessionId
    let offscreenSession = null;
    const born = new Map();
    let progressSeen = 0, eventsSeen = 0;
    let sampling = true;
    const short = (u) => (u ?? "").replace(/^chrome-extension:\/\/[a-z]+\//, "");
    // A target's URL is empty when it is created (an offscreen document, a
    // worker) and arrives on `Target.targetInfoChanged`; that is where the
    // offscreen document is recognised and its session kept for the memory
    // sampler, and where a worker learns its script's name.
    const learnUrl = (t) => {
      const b = born.get(t.targetId);
      if (b && t.url && b.url !== t.url) {
        b.url = t.url;
        console.log(`## [+${Date.now() - T0}ms] ${b.type} is ${short(t.url)}`);
      }
      const sid = sessionOf.get(t.targetId);
      if (sid && sessions.has(sid)) sessions.set(sid, { ...sessions.get(sid), url: t.url });
      if (sid && /offscreen\.html$/.test(t.url)) offscreenSession = sid;
      if (sid && /prover-worker\.js$/.test(t.url) && !workerSamplers.has(sid)) workerSamplers.set(sid, sampleWorker(sid));
    };
    // A dedicated worker's target carries NO url at the browser level (empty
    // on creation, attach and destruction — measured, Chrome 153), so a
    // worker is asked its own `location.href`: the prover worker answers
    // while it is idle (loading, between jobs); a thread worker sits in
    // `Atomics.wait` and never does, and the probe is abandoned after 3 s.
    const probeWorker = async (targetId, sid) => {
      try {
        const r = await Promise.race([
          cdp.send("Runtime.evaluate", { expression: "String(self.name || '') + ' ' + location.href", returnByValue: true }, sid),
          sleep(3000).then(() => null),
        ]);
        const answer = r?.result?.value;
        if (!answer) return;
        const [name, url] = answer.split(" ");
        const b = born.get(targetId);
        if (b?.url === url) return; // `Target.targetInfoChanged` got there first
        if (b) { b.url = url; b.name = name; }
        console.log(`## [+${Date.now() - T0}ms] worker ${targetId.slice(0, 8)} answers: ${name || "(unnamed)"} ${short(url)}`);
        learnUrl({ targetId, url });
      } catch {
        // gone already
      }
    };
    // The same measurement inside the prover worker's own global (the API is
    // exposed to workers too): asked as soon as the worker is known and again
    // each time one answers. The worker's loop is blocked for the length of a
    // proof, so an answer asked before a proof arrives after it — what the
    // worker holds once the proof is over, at its next GC — never a peak.
    const workerSamplers = new Map();
    async function sampleWorker(sid) {
      const rec = { session: sid, samples: [], error: null };
      row.memory.workers.push(rec);
      while (sampling) {
        const askedAtMs = Date.now() - T0;
        try {
          const r = await cdp.send("Runtime.evaluate", {
            expression: `typeof performance.measureUserAgentSpecificMemory === "function" ? performance.measureUserAgentSpecificMemory().then((m) => JSON.stringify({bytes: m.bytes, breakdown: m.breakdown.map((b) => ({bytes: b.bytes, types: b.types, scope: b.attribution.map((a) => a.scope).join("+")}))})) : Promise.resolve("unavailable")`,
            awaitPromise: true, returnByValue: true,
          }, sid);
          if (r.exceptionDetails) { rec.error = r.exceptionDetails.exception?.description ?? r.exceptionDetails.text; break; }
          if (r.result.value === "unavailable") { rec.error = "not exposed in the worker"; break; }
          const m = JSON.parse(r.result.value);
          rec.samples.push({ askedAtMs, atMs: Date.now() - T0, bytes: m.bytes, breakdown: m.breakdown });
          console.log(`   [+${Date.now() - T0}ms] worker UA memory ${fmt(m.bytes / MiB, 1)} MiB (asked at +${askedAtMs}ms): ${m.breakdown.map((b) => `${fmt(b.bytes / MiB, 1)} ${b.scope || "shared"} [${b.types.join(",")}]`).join(", ")}`);
        } catch (err) {
          rec.error = String(err?.message ?? err);
          break;
        }
      }
    }

    cdp.on(async (m) => {
      const t = m.params?.targetInfo;
      if (m.method === "Target.targetCreated" && t) {
        born.set(t.targetId, { at: Date.now(), type: t.type, url: t.url });
        if (/worker|other|page/.test(t.type)) console.log(`## [+${Date.now() - T0}ms] CREATED ${t.type} ${short(t.url)}`);
      }
      if (m.method === "Target.targetInfoChanged" && t) learnUrl(t);
      if (m.method === "Target.targetDestroyed" && born.has(m.params.targetId)) {
        const b = born.get(m.params.targetId);
        const alive = Date.now() - b.at;
        row.targets.push({ type: b.type, url: short(b.url), bornAtMs: b.at - T0, aliveMs: alive, destroyedAtMs: Date.now() - T0 });
        console.log(`## [+${Date.now() - T0}ms] DESTROYED ${b.type} after ${alive} ms alive — ${short(b.url)}`);
        born.delete(m.params.targetId);
      }
      if (m.method === "Target.attachedToTarget") {
        const { sessionId, targetInfo } = m.params;
        sessions.set(sessionId, targetInfo);
        sessionOf.set(targetInfo.targetId, sessionId);
        if (!born.has(targetInfo.targetId)) born.set(targetInfo.targetId, { at: Date.now(), type: targetInfo.type, url: targetInfo.url });
        console.log(`## [+${Date.now() - T0}ms] attached ${targetInfo.type} ${short(targetInfo.url) || "(no url)"} ${targetInfo.targetId.slice(0, 8)}`);
        learnUrl(targetInfo);
        if (targetInfo.type === "worker" && !targetInfo.url) void probeWorker(targetInfo.targetId, sessionId);
        try { await cdp.send("Runtime.enable", {}, sessionId); } catch {}
        try { await cdp.send("Runtime.runIfWaitingForDebugger", {}, sessionId); } catch {}
        // Workers are children of the page that made them: auto-attach to them from the page's session too.
        if (targetInfo.type === "page" || targetInfo.type === "other") {
          try { await cdp.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, sessionId); } catch {}
        }
      }
      if (m.method === "Runtime.consoleAPICalled") {
        const text = m.params.args.map((a) => (a.value !== undefined ? a.value : a.description)).join(" ");
        const tag = sessions.get(m.sessionId)?.type ?? "?";
        const at = Date.now() - T0;
        const tagged = /^PNP-([A-Z]+) ?/.exec(text);
        if (!tagged) {
          if (tag !== "page") return; // the workers' own chatter, if any
          console.log(`   [${tag} +${at}ms] ${text.slice(0, 300)}`);
          return;
        }
        const kind = tagged[1];
        const payload = text.slice(tagged[0].length);
        const json = () => { try { return JSON.parse(payload); } catch { return null; } };
        if (kind === "PROGRESS") { progressSeen++; return; }
        if (kind === "EVENT") {
          eventsSeen++;
          const e = json();
          if (e?.kind === 9) console.log(`   [+${at}ms] tx_proof ${e.a}/${e.b}`);
          return;
        }
        if (kind === "LOG") { row.logs.push({ atMs: at, line: payload }); console.log(`   [+${at}ms] log: ${payload.slice(0, 240)}`); return; }
        if (kind === "ERROR") { row.errors.push(payload); console.log(`   [+${at}ms] ERROR ${payload.slice(0, 600)}`); return; }
        if (kind === "REPORT") { report = json(); done = true; return; }
        const v = json();
        if (kind === "CAPS") { row.caps = v; row.threads.running = v?.threads?.running ?? null; row.threads.reason = v?.threads?.reason ?? null; console.log(`   [+${at}ms] caps: open ${v?.openMs} ms, isolated ${v?.crossOriginIsolated}, threads ${v?.threads?.running}/${v?.threads?.requested}${v?.threads?.reason ? ` (${v.threads.reason})` : ""}, module ABI ${v?.module?.abi} tx ${v?.module?.tx} ${fmt(v?.module?.bytes / MiB, 2)} MiB maxPages ${v?.module?.maxPages}, cancel ${v?.cancel}, gpu ring ${v?.gpu?.ring} installed ${v?.gpu?.installed}${v?.gpu?.reason ? ` (${v.gpu.reason})` : ""}, attached ${JSON.stringify(v?.attached)}, artefacts ${JSON.stringify(v?.artefacts)}`); }
        else if (kind === "CHECK") { row.check = v; console.log(`   [+${at}ms] check: ${v?.proofs} proofs, k ${v?.kMin}..${v?.kMax}, walk ${v?.walk?.map((w) => w.location).join(" ")}`); }
        else if (kind === "ESTIMATE") { row.estimate = v; console.log(`   [+${at}ms] estimate: ${v?.wallMs} ms [${v?.wallMsLo}, ${v?.wallMsHi}], peak ${fmt(v?.peakBytes / MiB)} MiB of ${fmt(v?.totalBytes / MiB)}, concurrency ${v?.concurrency}, threads ${v?.threads}, fits ${v?.fits}`); }
        else if (kind === "DONE") { row.runs.push({ ...v, driverProgress: progressSeen, driverEvents: eventsSeen, atMs: at }); progressSeen = 0; eventsSeen = 0; console.log(`   [+${at}ms] DONE run ${v?.run}: ${v?.len} bytes in ${v?.ms} ms (round trip ${v?.roundTripMs}), ${v?.same ? "IDENTICAL to the golden" : v?.same === false ? "*** DIFFERENT from the golden ***" : "no golden"}, digest ${v?.digest?.slice(0, 16)}…, proofs ${JSON.stringify(v?.proofs)}, peak live ${fmt(v?.peakMiB, 1)} MiB, linear ${fmt(v?.memMiB, 1)} MiB, ${v?.progress} progress, ${v?.events} events (${v?.txProofEvents} tx_proof)${v?.upload ? `; keys: ${Object.values(v.upload).map((u) => u.present ? `${u.location.slice(0, 40)}… present in the pool, nothing sent` : `${u.location.slice(0, 40)}… ${fmt(u.sent / MiB, 1)} MiB in ${u.chunks} pieces`).join("; ")}, read ${v.readMs} ms, first piece at ${v.firstPieceMs ?? "—"} ms, uploaded at ${v.uploadedMs ?? "—"} ms into the call` : ""}`); }
        else if (kind === "CANCELLED") { row.cancelled = { ...v, driverProgress: progressSeen, driverEvents: eventsSeen, atMs: at }; progressSeen = 0; eventsSeen = 0; console.log(`   [+${at}ms] CANCELLED: reason ${v?.reason} (${v?.how}) after ${v?.afterMs} ms; asked at ${v?.cancelAtMs} ms, latency ${v?.latencyMs} ms; ${v?.progress} progress, ${v?.events} events seen`); }
        else if (kind === "STORAGE") { row.storage.push(v); console.log(`   [+${at}ms] storage ${v?.when}: usage ${fmt(v?.usage / MiB, 2)} MiB, quota ${fmt(v?.quota / MiB / 1024, 1)} GiB${v?.usageDetails ? ` ${JSON.stringify(v.usageDetails)}` : ""}`); }
        else if (kind === "OPFS") { if (v?.when === "after-close") row.opfs = v; else row.opfsBeforeClose = v; console.log(`   [+${at}ms] OPFS ${v?.when}: ${v?.count} entries, ${fmt(v?.bytes / MiB, 2)} MiB readable, ${v?.locked?.length} locked${v?.locked?.length ? ` (${v.locked.map((l) => `${l.name}: ${l.error}`).join(", ")})` : ""}`); }
        else if (kind === "MEMORY") { row.memoryPage = v; console.log(`   [+${at}ms] page UA memory: ${v?.bytes != null ? `${fmt(v.bytes / MiB, 1)} MiB` : JSON.stringify(v)}`); }
      }
      if (m.method === "Runtime.exceptionThrown") {
        const d = m.params.exceptionDetails;
        row.errors.push(`exception: ${d.text} ${d.exception?.description ?? ""}`.slice(0, 600));
        console.log(`## EXCEPTION [${sessions.get(m.sessionId)?.type ?? "?"}] ${d.text} ${(d.exception?.description ?? "").slice(0, 400)}`);
      }
      if (m.method === "Inspector.targetCrashed") console.log(`## targetCrashed [${sessions.get(m.sessionId)?.url ?? "?"}]`);
    });
    await cdp.send("Target.setDiscoverTargets", { discover: true });
    await cdp.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
    const loaded = await cdp.send("Extensions.loadUnpacked", { path: EXT });
    console.log(`## [+${Date.now() - T0}ms] ${Browser}: loadUnpacked -> ${JSON.stringify(loaded)}`);

    // The samplers. `performance.measureUserAgentSpecificMemory()` in the
    // offscreen document (the agent cluster the prover worker and its thread
    // pool live in): one measurement in flight at a time, the next started
    // as soon as one resolves — the promise resolves at the agent's next
    // garbage collection, which Chrome forces within about a minute
    // (MEASURED: ~60 s on an idle page), so a proof shorter than that
    // yields one or two samples, each stamped with when it was asked and
    // when it answered. The helpers' RSS every second, from outside.
    const memoryLoop = (async () => {
      while (sampling) {
        if (!offscreenSession) { await sleep(200); continue; }
        const askedAtMs = Date.now() - T0;
        try {
          const r = await cdp.send("Runtime.evaluate", {
            expression: `performance.measureUserAgentSpecificMemory().then((m) => JSON.stringify({bytes: m.bytes, breakdown: m.breakdown.map((b) => ({bytes: b.bytes, types: b.types, attribution: b.attribution.map((a) => ({url: a.url, scope: a.scope}))}))}))`,
            awaitPromise: true, returnByValue: true,
          }, offscreenSession);
          if (r.exceptionDetails) { row.memory.offscreen.error = r.exceptionDetails.exception?.description ?? r.exceptionDetails.text; await sleep(2000); continue; }
          const m = JSON.parse(r.result.value);
          row.memory.offscreen.samples++;
          row.memory.offscreen.all.push({ askedAtMs, atMs: Date.now() - T0, bytes: m.bytes, breakdown: m.breakdown.map((b) => ({ bytes: b.bytes, scope: b.attribution.map((a) => a.scope).join("+") || "(shared)", url: short(b.attribution[0]?.url) })) });
          console.log(`   [+${Date.now() - T0}ms] offscreen UA memory ${fmt(m.bytes / MiB, 1)} MiB (asked at +${askedAtMs}ms): ${m.breakdown.map((b) => `${fmt(b.bytes / MiB, 1)} ${b.attribution.map((a) => a.scope).join("+") || "shared"}`).join(", ")}`);
          if (row.memory.offscreen.peakBytes == null || m.bytes > row.memory.offscreen.peakBytes) {
            row.memory.offscreen.peakBytes = m.bytes;
            row.memory.offscreen.peakAtMs = Date.now() - T0;
            row.memory.offscreen.breakdownAtPeak = m.breakdown;
          }
        } catch (err) {
          row.memory.offscreen.error = String(err?.message ?? err);
          await sleep(2000);
        }
      }
    })();
    const rssLoop = (async () => {
      while (sampling) {
        for (const p of sampleRss(chrome.pid)) {
          const key = `${p.pid}:${p.type}${p.extension ? ":ext" : ""}`;
          const r = (row.rss.renderers[key] ??= { minKiB: p.rssKiB, maxKiB: p.rssKiB, samples: 0 });
          r.minKiB = Math.min(r.minKiB, p.rssKiB);
          r.maxKiB = Math.max(r.maxKiB, p.rssKiB);
          r.samples++;
          if (p.extension && (row.rss.extensionPeakKiB == null || p.rssKiB > row.rss.extensionPeakKiB)) {
            row.rss.extensionPeakKiB = p.rssKiB;
            row.rss.extensionPid = p.pid;
          }
        }
        await sleep(1000);
      }
    })();

    const t1 = Date.now();
    while (!done && Date.now() - t1 < HOLD) await sleep(250);
    sampling = false;
    // A measurement asked during the last proof may still be waiting for its
    // GC: give it up to a minute after the report before the browser goes.
    const t2 = Date.now();
    await Promise.race([memoryLoop, sleep(65000)]);
    if (Date.now() - t2 > 1000) console.log(`## [+${Date.now() - T0}ms] waited ${Date.now() - t2} ms for the last UA memory measurement`);
    await rssLoop;
    // The browser's own process table: the renderer that proved is the one
    // with the CPU time; it must be the pid whose RSS peaked.
    try {
      const { processInfo } = await cdp.within(15000, "SystemInfo.getProcessInfo");
      row.rss.processes = processInfo.filter((p) => p.type === "renderer").map((p) => ({ pid: p.id, cpuTime: p.cpuTime })).sort((a, b) => b.cpuTime - a.cpuTime);
      const busiest = row.rss.processes[0];
      row.rss.peakIsBusiest = busiest ? busiest.pid === row.rss.extensionPid : null;
      console.log(`## [+${Date.now() - T0}ms] renderers by CPU time: ${row.rss.processes.slice(0, 4).map((p) => `${p.pid} ${p.cpuTime.toFixed(1)} s`).join(", ")}; the RSS peak's pid ${row.rss.extensionPid} ${row.rss.peakIsBusiest ? "is" : "IS NOT"} the busiest`);
    } catch (err) {
      row.rss.processes = null;
      console.log(`## SystemInfo.getProcessInfo: ${err?.message ?? err}; the browser process ${ended(chrome) ? `has ended (exit ${chrome.exitCode}, signal ${chrome.signalCode})` : "is alive"}`);
    }
    row.wallMs = Date.now() - T0;
    row.load.after = loadavg();
    row.mirror = { requests: mirror.served.length - servedBefore, bytes: mirror.served.slice(servedBefore).reduce((n, s) => n + s.bytes, 0), ranges: mirror.served.slice(servedBefore).filter((s) => s.range).length };
    if (!done) {
      row.errors.push(`no PNP-REPORT within ${HOLD} ms`);
      console.log(`## [+${Date.now() - T0}ms] TIMEOUT: no PNP-REPORT within ${HOLD} ms`);
    }
    // Every target still alive at the end, with its age.
    for (const [, b] of born) if (/worker|other/.test(b.type) || /page\.html|offscreen\.html/.test(b.url)) row.targets.push({ type: b.type, url: short(b.url), bornAtMs: b.at - T0, aliveMs: Date.now() - b.at, alive: true });
    cdp.close();
    chrome.kill("SIGKILL");
    await untilEnded(chrome);
    if (!KEEP) rmSync(profile, { recursive: true, force: true });

    // Each run's proofs and counters, from its DONE line or the worker's lines.
    fillRunStats(row);
    for (const r of row.runs) console.log(`   run ${r.run}: ${describeRunStats(r)}`);

    // The verdict.
    const v = row.verdict;
    const proving = row.runs.filter((r) => r.run >= 1);
    const check = (cond, what) => { v.push({ ok: !!cond, what }); if (!cond) console.log(`   FAIL: ${what}`); else console.log(`   ok:   ${what}`); };
    check(report && !row.errors.length, `the page reported and nothing errored (${row.errors.length} error(s))`);
    check(row.caps?.module?.tx === true, `the module carries the transaction prover (pnp-tx's)`);
    check(row.caps?.crossOriginIsolated === true && row.caps?.cancel === "cell", `the offscreen page is cross-origin isolated and the cancel is the shared cell`);
    check(proving.length === step.runs, `${step.runs} proving run(s) completed (${proving.length})`);
    for (const r of proving) {
      check(golden ? r.same === true && r.digest === golden.sha && r.golden === golden.sha && r.seed === golden.seed : r.digest, golden ? `run ${r.run}: ${r.len} bytes in ${r.ms} ms at seed ${r.seed}, digest ${r.digest?.slice(0, 16)}… == goldens/tx.txt's ${golden.sha.slice(0, 16)}… (the bundle's copy agrees)` : `run ${r.run}: ${r.len} bytes in ${r.ms} ms at seed ${r.seed}, digest ${r.digest?.slice(0, 16)}… (no golden for ${FIXTURE})`);
      const want = golden ? golden.proofs + 1 : r.proofs?.total + 1;
      check(r.txProofEvents === want && (golden == null || golden.proofs < 3 || r.txProofEvents >= 4), `run ${r.run}: the page saw ${r.txProofEvents} tx_proof events (the plan + ${want - 1} proofs${golden && golden.proofs >= 3 ? ", ≥ 4" : ""}) and ${r.progress} progress broadcasts`);
      check(r.proofs?.done === r.proofs?.total && (golden ? r.proofs?.total === golden.proofs : true), `run ${r.run}: proofs ${JSON.stringify(r.proofs)}`);
    }
    if (request) {
      // Run 1 uploads each key in pieces; every later run finds it in the pool; every run proves the same bytes at the seed.
      for (const c of request.calls) {
        const first = proving[0]?.upload?.[c.location];
        const pieces = first ? Math.ceil(first.sent / (16 << 20)) : 0;
        check(first && !first.present && first.done && first.sent === c.bytes && first.chunks >= pieces && (c.bytes <= 64 << 20 || first.chunks >= 5), `run 1: ${c.location.slice(0, 48)}…'s ${fmt(c.bytes / MiB, 1)} MiB of keys went to the offscreen prover's pool in ${first?.chunks} pieces of at most 16 MiB (${first?.sent} bytes sent)`);
        for (const r of proving.slice(1)) {
          const u = r.upload?.[c.location];
          check(u?.present === true && u.chunks === 0 && u.sent === 0, `run ${r.run}: ${c.location.slice(0, 48)}… not sent again (the pool holds it by its digests)`);
        }
      }
      const digests = new Set(proving.map((r) => r.digest));
      check(proving.length > 0 && digests.size === 1, `every run proved the same bytes at seed ${SEED}: ${[...digests].map((d) => d?.slice(0, 16)).join(", ")}`);
    }
    if (step.cancelAfterMs) {
      const c = row.cancelled;
      check(c && c.reason === "cancelled", `the cancel from the page was honoured: reason ${c?.reason} (${c?.how}) ${c?.latencyMs} ms after the abort, ${c?.afterMs} ms into the call`);
      const fresh = row.logs.find((l) => /starting a fresh worker/.test(l.line));
      const present = row.logs.filter((l) => /artefacts in the pool/.test(l.line));
      const after = present[present.length - 1]?.line ?? "";
      row.reopened = fresh ? `${fresh.line}; ${after}` : null;
      check(fresh && /\b(\d+) present\b/.test(after) && !/[1-9]\d* fetched/.test(after), `after the cancel a fresh worker reopened the pool with the artefacts present, none fetched (${after || "no artefact line"})`);
      const nextRunAtMs = proving.find((r) => r.run === 1)?.atMs ?? Infinity;
      const dead = row.targets.filter((t) => t.type === "worker" && !t.alive && t.destroyedAtMs > (c?.atMs ?? 0) - 5000 && t.destroyedAtMs < nextRunAtMs);
      check(dead.length >= 1, `the condemned worker (and its pool) was seen dying from the browser process between the cancel and the next run (${dead.map((t) => `${short(t.url) || "worker"} ${t.aliveMs} ms alive`).join(", ") || "none"})`);
    }
    row.ok = v.every((x) => x.ok);
    const wsum = row.memory.workers.flatMap((w) => w.samples.map((x) => x.bytes / MiB));
    console.log(`   prover-worker UA memory: ${row.memory.workers.length} worker session(s), ${wsum.length} sample(s)${wsum.length ? `: ${wsum.map((x) => fmt(x, 1)).join(", ")} MiB` : ""}${row.memory.workers.map((w) => w.error).filter(Boolean).length ? `; ${row.memory.workers.map((w) => w.error).filter(Boolean).join("; ")}` : ""}`);
    console.log(`## session ${step.session}: ${row.ok ? "PASSED" : "FAILED"} in ${row.wallMs} ms; UA memory peak ${fmt(row.memory.offscreen.peakBytes / MiB, 1)} MiB over ${row.memory.offscreen.samples} samples${row.memory.offscreen.error ? ` (${row.memory.offscreen.error})` : ""}; extension RSS peak ${fmt(row.rss.extensionPeakKiB / 1024, 1)} MiB (pid ${row.rss.extensionPid}); mirror served ${row.mirror.requests} requests, ${fmt(row.mirror.bytes / MiB, 2)} MiB; load ${row.load.after.map((l) => l.toFixed(2)).join(" ")}`);
    return row;
  }
}

if (flag("--tx")) {
  process.exitCode = await runTxMode();
  process.exit(process.exitCode);
}

// ---------------------------------------------------------------------------
// The gate (unchanged): web/ext loaded unpacked, the report collector on 8951.
// ---------------------------------------------------------------------------
const EXT = process.env.EXT || join(ROOT, "web", "ext");
const PORT = Number(process.env.CDP_PORT || 9451);
const PROFILE = process.env.PROFILE || join(HERE, "..", "..", "rust", "target-wasm", "chrome-profile");
const HOLD = Number(process.env.HOLD_MS || 180000);

// A k sweep instead of the gate: PNP_KSWEEP=13-23 (optionally PNP_KSWEEP_MIB
// to cap the module's memory). Written into the bundle BEFORE Chrome starts,
// because the service worker opens the offscreen document the moment it runs
// and there is no later moment that is reliably early enough.
const SWEEP = process.env.PNP_KSWEEP;
const sweepFile = join(EXT, "k-sweep.json");
if (SWEEP) {
  const [from, to] = SWEEP.split("-").map(Number);
  const cfg = { from, to: to ?? from, maxMib: Number(process.env.PNP_KSWEEP_MIB || 0) };
  writeFileSync(sweepFile, JSON.stringify(cfg));
  console.log(`## k sweep requested: ${JSON.stringify(cfg)}`);
} else if (existsSync(sweepFile)) {
  // A leftover switch is worse than no switch: it would silently run the sweep
  // instead of the gate on the next unrelated run.
  rmSync(sweepFile);
}

const chrome = launch(PROFILE, PORT);
chrome.stderr.on("data", (d) => {
  if (/FATAL/.test(String(d))) process.stderr.write(`[chrome] ${d}`);
});

const { webSocketDebuggerUrl, Browser } = await browserWs(PORT);
console.log(`## ${Browser}`);
const cdp = await Cdp.connect(webSocketDebuggerUrl);

const T0 = Date.now();
// Target lifetime is observable from the browser process and invisible from
// inside the context being killed. A kill observed from inside the thing being
// killed is not an observation.
const born = new Map();
cdp.on((m) => {
  const t = m.params?.targetInfo;
  if (m.method === "Target.targetCreated" && /worker|other/.test(t?.type ?? "")) {
    born.set(t.targetId, [Date.now(), t.type, t.url]);
    console.log(`## [+${Date.now() - T0}ms] CREATED ${t.type} ${t.url}`);
  }
  if (m.method === "Target.targetDestroyed" && born.has(m.params.targetId)) {
    const [t0, type, url] = born.get(m.params.targetId);
    console.log(`## [+${Date.now() - T0}ms] DESTROYED ${type} after ${Date.now() - t0} ms alive — ${url}`);
    born.delete(m.params.targetId);
  }
});
await cdp.send("Target.setDiscoverTargets", { discover: true });

const r = await cdp.send("Extensions.loadUnpacked", { path: EXT });
console.log(`## loadUnpacked -> ${JSON.stringify(r)}`);

await sleep(HOLD);
console.log(`## driver done after ${Date.now() - T0} ms`);
cdp.close();
chrome.kill("SIGKILL");
process.exit(0);
