// Prove a transaction through `@cardananium/prover-web` on an ORDINARY PAGE, the way
// a dapp's tab would, in a real Chrome: `run-ext.mjs --tx` without the
// extension. The page is web/prove-web/index.html (index.mjs).
//
//   node e2e/browser/run-web.mjs [--threads 0] [--gpu | --no-gpu] [--ntt auto|<log2>] [--runs 3]
//        [--fixture shielded-transfer] [--seed 42] [--sessions 1] [--wasm <assets dir>]
//        [--out web/measurements/web-tx-<date>.jsonl] [--hold-ms 1800000] [--pip] [--relay]
//        [--keep-profile]
//
// Per invocation: `pnp-copy-assets` lays the published packages out under
// web/out/prove-web/pnp/ (the wasm and the GPU agent from `--wasm`, by default
// packages/web/assets — what `npm run sync-artefacts` fills from web/out and
// packages/web/src, and what the published package carries), the fixture
// and the goldens go to web/out/prove-web/fixtures/, the local mirror of the
// zk-params cache (`MIDNIGHT_PP`, else ~/.cache/midnight/zk-params) and
// e2e/browser/serve-static.mjs (COOP/COEP) start on free ports. Per session:
// a FRESH profile, `launch(profile, port, ["about:blank"])` — the browser's
// own first tab, which visibility-events.mjs MODE=tab puts in front of the
// page — and THEN the page in a tab of its own (`Target.createTarget`). A tab
// the page opened itself would share its process and keep it visible; that is
// an arm of its own (visibility-events.mjs FRONT=opened-by-page).
//
// The page's console is printed to stdout (`DONE run N:` lines for
// visibility-events.mjs COUNT='DONE run'); one JSON line a session goes to
// `--out`: the caps, the estimate, every run (the module's `ms` in the worker,
// the page's round trip, the digest against goldens/tx.txt, and what the page
// saw of its own visibility while the run went: visStart, visEnd, hiddenMs),
// the page's PNP-VIS record, the page's renderer pid by Chrome's own account,
// the lock flag and load1 at the start and the end. The verdict is the
// bytes': every run == the golden. Its timings are a measurement only on a
// quiet box with the screen unlocked — see README.md beside this file.
//
// `--pip`: as soon as the page has loaded, its "progress window" button is
// pressed with a real mouse event (`Input.dispatchMouseEvent`: the user
// activation Document Picture-in-Picture asks for); the row records whether
// the window opened, `crossOriginIsolated` in the opener afterwards, and
// whether the window's renderer is the page's.
//
// `--relay`: the same runs through the example extension instead of on the
// page — web/prove-web/dapp.html (served on 127.0.0.1, where the example's
// content script runs) -> the service worker's relay -> the offscreen
// document. `example/build.mjs` builds the bundle and `config.json` is
// written with `auto: false`, so the example's own page neither opens nor
// proves beside it; the dapp page sends the prover's config (the mirror) with
// an `open`. It lives here rather than in run-ext.mjs because what is read is
// a page's console and its visibility, as for the page's own prover; run-ext's
// session is built around the example page's auto run.
//
// `PNP_CHROME_BACKGROUNDING=1` leaves a hidden page to Chrome (a user's
// browser), `PNP_CHROME_FLAGS` adds switches: both through cdp.mjs's
// `launch()`, as for run-ext.mjs. `CDP_PORT` (9465), `PROFILE` (the parent
// directory of the throwaway profiles; with --keep-profile, the profile).
import { launch, browserWs, Cdp, sleep, untilEnded, chromeBinary } from "./cdp.mjs";
import { startMirror, txGolden, mean, median, fmt, standAssets } from "./tx-shared.mjs";
import { serveStatic } from "./serve-static.mjs";
import { screenLocked, load1, rendererPidOf } from "./visibility.mjs";
import { appendFileSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { homedir, tmpdir, cpus } from "node:os";
import { fixtureDir } from "../../packages/core/test/support/fixtures.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..");
const argv = process.argv.slice(2);
const flag = (name) => argv.includes(name);
const opt = (name, fallback) => {
  const i = argv.indexOf(name);
  return i === -1 || i + 1 >= argv.length ? fallback : argv[i + 1];
};

const FIXTURE = opt("--fixture", "shielded-transfer");
const SEED = Number(opt("--seed", 42));
const RUNS = Number(opt("--runs", 3));
const SESSIONS = Number(opt("--sessions", 1));
const THREADS = Number(opt("--threads", 0));
// `--gpu` / `--no-gpu` pin the device on or off; neither leaves the package's default ("auto").
const GPU = flag("--gpu") ? "true" : flag("--no-gpu") ? "false" : "auto";
const NTT = opt("--ntt", "");
// The stand modules under the package's names unless a directory is named: the
// proofs are seeded, to be held against the goldens (`standAssets`).
const WASM = resolve(opt("--wasm", process.env.PNP_WASM_DIR ?? standAssets()));
const HOLD = Number(opt("--hold-ms", process.env.HOLD_MS ?? 1800000));
const PIP = flag("--pip");
const RELAY = flag("--relay");
const KEEP = flag("--keep-profile");
const PORT = Number(process.env.CDP_PORT || 9465);
const date = new Date().toISOString().slice(0, 10);
const OUT = resolve(opt("--out", join(ROOT, "web", "measurements", `web-tx-${date}.jsonl`)));
const cacheDir = process.env.MIDNIGHT_PP ?? join(homedir(), ".cache", "midnight", "zk-params");
const chromeVersion = spawnSync(chromeBinary(), ["--version"], { encoding: "utf8" }).stdout?.trim() ?? "?";
const LAYOUT = join(ROOT, "web", "out", "prove-web");
const EXT = join(ROOT, "packages", "chrome", "example");

console.log(`## ${RELAY ? "relay (content script -> service worker -> offscreen document)" : "page (@cardananium/prover-web)"}: ${FIXTURE} @ seed ${SEED}, ${SESSIONS} session(s) × ${RUNS} run(s), threads ${THREADS || "profile"}, gpu ${GPU}, ntt ${NTT || "default"}${PIP ? ", progress window" : ""}`);
console.log(`## assets ${WASM}`);
console.log(`## ${chromeVersion}; node ${process.version}; ${cpus().length} cpus; load1 ${load1()}; screen ${({ 1: "LOCKED", 0: "unlocked" })[screenLocked()] ?? "lock unknown"}; backgrounding ${process.env.PNP_CHROME_BACKGROUNDING === "1" ? "Chrome's own" : "off (steadySwitches)"}; extra switches '${process.env.PNP_CHROME_FLAGS ?? ""}'`);

// 1. the layout: the packages as published, the fixture, the goldens.
const copier = RELAY
  ? spawnSync(process.execPath, [join(EXT, "build.mjs"), "--wasm", WASM], { stdio: ["ignore", "pipe", "inherit"], encoding: "utf8" })
  : spawnSync(process.execPath, [join(ROOT, "packages", "chrome", "bin", "pnp-copy-assets.mjs"), join(LAYOUT, "pnp"), "--quiet", "--wasm", WASM], { stdio: ["ignore", "pipe", "inherit"], encoding: "utf8" });
if (copier.stdout?.trim()) process.stdout.write(copier.stdout.split("\n").map((l) => `   build: ${l}`).join("\n") + "\n");
if (copier.status !== 0) {
  console.log(`## ${RELAY ? "example/build.mjs" : "pnp-copy-assets"} failed (${copier.status})`);
  process.exit(2);
}
// The ledger 8 transactions are Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh).
const FIXTURES = fixtureDir("conformance/tx");
if (!existsSync(join(FIXTURES, `${FIXTURE}.unproven`))) {
  console.log(`## no ${join(FIXTURES, `${FIXTURE}.unproven`)}: run ci/fetch-fixtures.sh`);
  process.exit(2);
}
mkdirSync(join(LAYOUT, "fixtures"), { recursive: true });
copyFileSync(join(FIXTURES, `${FIXTURE}.unproven`), join(LAYOUT, "fixtures", `${FIXTURE}.unproven`));
copyFileSync(join(ROOT, "rust", "crates", "test", "pnp-conformance", "goldens", "tx.txt"), join(LAYOUT, "fixtures", "goldens.txt"));
const golden = txGolden(FIXTURE);
console.log(`## golden: ${golden ? `${golden.sha} (${golden.proofs} proofs, seed ${golden.seed})` : "none for this fixture"}`);
if (RELAY) {
  // The example's config: no auto run, so nothing but the dapp page asks for a proof.
  writeFileSync(join(EXT, "config.json"), JSON.stringify({ source: null, network: "testnet-02", fixture: FIXTURE, seed: SEED, auto: false }, null, 2) + "\n");
}

// 2. the mirror and the page's server.
const mirror = await startMirror(cacheDir);
const site = await serveStatic({ port: 0, host: "127.0.0.1" });
const query = new URLSearchParams({ THREADS: String(THREADS), GPU, RUNS: String(RUNS), FIXTURE, SEED: String(SEED), SOURCE: mirror.url });
if (NTT !== "") query.set("NTT", NTT);
const pageUrl = `${site.url}/prove-web/${RELAY ? "dapp.html" : "index.html"}?${query}`;
console.log(`## mirror ${mirror.url}; page ${pageUrl}`);
mkdirSync(dirname(OUT), { recursive: true });

let failures = 0;
const rows = [];
for (let s = 1; s <= SESSIONS; s++) {
  const row = await runSession(s);
  rows.push(row);
  appendFileSync(OUT, JSON.stringify(row) + "\n");
  if (!row.ok) failures++;
}
mirror.server.close();
site.server.close();

console.log();
console.log(`## ${FIXTURE}: per run (the module's ms is the worker's wasm call, round trip the page's; vis = the page's visibilityState at the run's start → end, hidden = ms of the run the page was hidden)`);
console.log("   session  run   threads  wall ms  round trip  same   vis               hidden ms");
for (const row of rows) {
  for (const r of row.runs) {
    console.log(`   ${String(row.session).padStart(7)}  ${String(r.run).padStart(3)}   ${String(row.caps?.threads?.running ?? "?").padStart(7)}  ${fmt(r.ms).padStart(7)}  ${fmt(r.roundTripMs).padStart(10)}  ${String(r.same == null ? "—" : r.same ? "YES" : "NO").padStart(4)}   ${`${r.visStart} → ${r.visEnd}`.padEnd(16)}  ${fmt(r.hiddenMs).padStart(9)}`);
  }
}
const warm = rows.flatMap((r) => r.runs.filter((x) => x.run > 0).map((x) => x.ms));
if (warm.length) console.log(`   wall ms, runs 1.. (warm, every visibility)  n=${warm.length}  mean ${fmt(mean(warm))}  median ${fmt(median(warm))}  min–max ${fmt(Math.min(...warm))}–${fmt(Math.max(...warm))}`);
console.log(`## written ${rows.length} row(s) to ${OUT}`);
const gate = RELAY ? "RELAY TX GATE" : "WEB TX GATE";
console.log(failures === 0 ? `${gate} PASSED` : `${gate} FAILED (${failures} session(s))`);
process.exit(failures === 0 ? 0 : 1);

async function runSession(session) {
  const profile = process.env.PROFILE && KEEP ? process.env.PROFILE : mkdtempSync(join(process.env.PROFILE ?? tmpdir(), "pnp-web-tx-"));
  const row = {
    kind: RELAY ? "relay-tx" : "web-tx", date: new Date().toISOString(), chrome: chromeVersion, node: process.version, cpus: cpus().length,
    fixture: FIXTURE, seed: SEED, session, settings: Object.fromEntries(query), golden: golden?.sha ?? null,
    backgrounding: process.env.PNP_CHROME_BACKGROUNDING === "1", chromeFlags: process.env.PNP_CHROME_FLAGS ?? "",
    caps: null, worker: null, estimate: null, runs: [], visibility: [], pip: null, pageRendererPid: null, offscreenRendererPid: null,
    logs: [], errors: [], locked: { before: screenLocked(), after: null }, load1: { before: load1(), after: null }, wallMs: null, ok: false, verdict: [],
  };
  console.log();
  console.log(`## session ${session}: profile ${profile}`);
  const chrome = launch(profile, PORT, [...(RELAY ? ["--disable-component-extensions-with-background-pages"] : []), "about:blank"]);
  chrome.stderr.on("data", (d) => {
    if (/FATAL/.test(String(d))) process.stderr.write(`[chrome] ${d}`);
  });
  const { webSocketDebuggerUrl } = await browserWs(PORT);
  const cdp = await Cdp.connect(webSocketDebuggerUrl);
  const T0 = Date.now();
  let report = null;
  const sessions = new Map();
  // A target can be attached twice (the browser's auto-attach and the page's
  // own session): its lines are read from the first session only.
  const owner = new Map();
  const own = (sid, info) => {
    sessions.set(sid, info);
    if (!owner.has(info.targetId)) owner.set(info.targetId, sid);
  };
  cdp.on(async (m) => {
    if (m.method === "Target.attachedToTarget") {
      own(m.params.sessionId, m.params.targetInfo);
      try { await cdp.send("Runtime.enable", {}, m.params.sessionId); } catch {}
      try { await cdp.send("Runtime.runIfWaitingForDebugger", {}, m.params.sessionId); } catch {}
      return;
    }
    if (!sessions.has(m.sessionId) || owner.get(sessions.get(m.sessionId).targetId) !== m.sessionId) return;
    if (m.method === "Runtime.exceptionThrown") {
      const d = m.params.exceptionDetails;
      row.errors.push(`exception [${sessions.get(m.sessionId).type}]: ${d.text} ${d.exception?.description ?? ""}`.slice(0, 600));
      console.log(`## EXCEPTION [${sessions.get(m.sessionId).type}] ${d.text} ${(d.exception?.description ?? "").slice(0, 400)}`);
      return;
    }
    if (m.method !== "Runtime.consoleAPICalled") return;
    const text = m.params.args.map((a) => (a.value !== undefined ? a.value : a.description)).join(" ");
    const at = Date.now() - T0;
    const tagged = /^PNP-([A-Z]+) ?/.exec(text);
    if (!tagged) {
      console.log(`   [${sessions.get(m.sessionId).type} +${at}ms] ${text.slice(0, 300)}`);
      return;
    }
    const kind = tagged[1];
    const payload = text.slice(tagged[0].length);
    const v = (() => { try { return JSON.parse(payload); } catch { return null; } })();
    if (kind === "LOG") { row.logs.push({ atMs: at, line: payload }); console.log(`   [+${at}ms] log: ${payload.slice(0, 240)}`); }
    else if (kind === "ERROR") { row.errors.push(payload); console.log(`   [+${at}ms] ERROR ${payload.slice(0, 600)}`); }
    else if (kind === "REPORT") report = v;
    else if (kind === "VIS") { row.visibility.push({ ...v, driverAtMs: at }); console.log(`   [+${at}ms] VIS ${v?.state} (page +${v?.atMs} ms)`); }
    else if (kind === "CAPS") { row.caps = v; console.log(`   [+${at}ms] caps: open ${v?.openMs} ms, isolated ${v?.crossOriginIsolated}, threads ${v?.threads?.running}/${v?.threads?.requested}${v?.threads?.reason ? ` (${v.threads.reason})` : ""}, module ABI ${v?.module?.abi} tx ${v?.module?.tx} ${fmt(v?.module?.bytes / 1048576, 2)} MiB ${v?.module?.url?.replace(/^.*\//, "")}, gpu ring ${v?.gpu?.ring} installed ${v?.gpu?.installed} ntt ${v?.gpu?.ntt}${v?.gpu?.reason ? ` (${v.gpu.reason})` : ""}${v?.gpu?.probe ? `, probe ${JSON.stringify(v.gpu.probe)}` : ""}`); }
    else if (kind === "WORKER") { row.worker = v; console.log(`   [+${at}ms] the prover worker ${v?.running ? "runs" : "DID NOT ANSWER"}: ${payload}`); }
    else if (kind === "ESTIMATE") { row.estimate = v; console.log(`   [+${at}ms] estimate: ${v?.wallMs} ms [${v?.wallMsLo}, ${v?.wallMsHi}], peak ${fmt(v?.peakBytes / 1048576)} MiB, concurrency ${v?.concurrency}, threads ${v?.threads}, fits ${v?.fits}`); }
    else if (kind === "PIP") { row.pip = { ...row.pip, ...v }; console.log(`   [+${at}ms] progress window: ${payload}`); }
    else if (kind === "DONE") { row.runs.push({ ...v, driverAtMs: at }); console.log(`   [+${at}ms] DONE run ${v?.run}: ${v?.len} bytes in ${v?.ms} ms (round trip ${v?.roundTripMs}), ${v?.same ? "IDENTICAL to the golden" : v?.same === false ? "*** DIFFERENT from the golden ***" : "no golden"}, vis ${v?.visStart} → ${v?.visEnd}, hidden ${v?.hiddenMs} ms, ${v?.txProofEvents} tx_proof events, ${v?.progress} progress`); }
    else console.log(`   [+${at}ms] ${text.slice(0, 300)}`);
  });

  if (RELAY) {
    // The service worker and the offscreen document: their exceptions and stray lines too.
    await cdp.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
    const loaded = await cdp.send("Extensions.loadUnpacked", { path: EXT });
    console.log(`## [+${Date.now() - T0}ms] loadUnpacked -> ${JSON.stringify(loaded)}`);
  }
  // The browser's own first tab stays; the page gets a tab of its own.
  const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  own(sessionId, { type: "page", targetId });
  await cdp.send("Runtime.enable", {}, sessionId);
  await cdp.send("Page.enable", {}, sessionId);
  // The page's dedicated workers (the prover's, the GPU agent): their exceptions and stray lines too.
  await cdp.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, sessionId);
  const loadedPage = new Promise((r) => cdp.on((m) => m.sessionId === sessionId && m.method === "Page.loadEventFired" && r()));
  await cdp.send("Page.navigate", { url: pageUrl }, sessionId);
  await Promise.race([loadedPage, sleep(15000)]);
  const { windowId } = await cdp.send("Browser.getWindowForTarget", { targetId }).catch(() => ({ windowId: null }));
  const { targetInfos } = await cdp.send("Target.getTargets");
  const sameWindow = [];
  for (const t of targetInfos.filter((t) => t.type === "page" && t.targetId !== targetId)) {
    const w = await cdp.send("Browser.getWindowForTarget", { targetId: t.targetId }).catch(() => null);
    if (w?.windowId === windowId) sameWindow.push(t.url);
  }
  row.pageWindow = { windowId, otherTabs: sameWindow };
  row.pageRendererPid = await rendererPidOf(cdp, targetId);
  console.log(`## [+${Date.now() - T0}ms] page loaded; renderer pid ${row.pageRendererPid ?? "unknown"}; window ${windowId}, other tabs in it: ${sameWindow.length ? sameWindow.join(", ") : "NONE (Chrome put the page in a window of its own: MODE=tab has no tab to put in front)"}`);

  if (PIP) row.pip = { ...(await openPip(cdp, sessionId, targetId, row.pageRendererPid)), ...row.pip };

  const t1 = Date.now();
  while (!report && Date.now() - t1 < HOLD) await sleep(250);
  if (!report) {
    row.errors.push(`no PNP-REPORT within ${HOLD} ms`);
    console.log(`## [+${Date.now() - T0}ms] TIMEOUT: no PNP-REPORT within ${HOLD} ms`);
  }
  if (RELAY) {
    // Where the proof ran: the extension's process, which the offscreen document keeps.
    const off = (await cdp.send("Target.getTargets")).targetInfos.find((t) => /offscreen\.html$/.test(t.url));
    row.offscreenRendererPid = off ? await rendererPidOf(cdp, off.targetId) : null;
    console.log(`## [+${Date.now() - T0}ms] the offscreen document (${off?.type ?? "not found"}) is in renderer ${row.offscreenRendererPid ?? "unknown"}; the dapp's page in ${row.pageRendererPid ?? "unknown"}`);
  }
  if (PIP && row.pip?.pid != null) {
    // The window is still open at the end unless the user (or the lock) closed it.
    row.pip.pidAtEnd = row.pip.targetId ? await rendererPidOf(cdp, row.pip.targetId) : null;
  }
  row.wallMs = Date.now() - T0;
  row.locked.after = screenLocked();
  row.load1.after = load1();
  cdp.close();
  chrome.kill("SIGKILL");
  await untilEnded(chrome);
  if (!KEEP) rmSync(profile, { recursive: true, force: true });

  // The verdict: the bytes, and that the run is what it says it is.
  const v = row.verdict;
  const check = (cond, what) => { v.push({ ok: !!cond, what }); console.log(`   ${cond ? "ok:  " : "FAIL:"} ${what}`); };
  check(report && !row.errors.length, `the page reported and nothing errored (${row.errors.length} error(s))`);
  check(row.caps?.module?.tx === true, `the module carries the transaction prover`);
  if (RELAY) check(row.caps?.crossOriginIsolated === true, `the offscreen document that proves is cross-origin isolated`);
  else check(row.caps?.crossOriginIsolated === true && row.worker?.running === true, `the page is cross-origin isolated and its prover worker answered before the first run`);
  check(row.runs.length === RUNS, `${RUNS} run(s) completed (${row.runs.length})`);
  for (const r of row.runs) {
    check(golden ? r.same === true && r.digest === golden.sha && r.golden === golden.sha && r.seed === golden.seed : r.digest, `run ${r.run}: ${r.len} bytes in ${r.ms} ms at seed ${r.seed}, digest ${r.digest?.slice(0, 16)}… == goldens/tx.txt's ${golden?.sha?.slice(0, 16)}…`);
  }
  if (PIP) check(row.pip?.opened === true && row.pip?.samePid === true, `the progress window opened (${row.pip?.error ?? "ok"}) and is in the page's renderer (${row.pip?.pid} vs ${row.pageRendererPid})`);
  row.ok = v.every((x) => x.ok);
  console.log(`## session ${session}: ${row.ok ? "PASSED" : "FAILED"} in ${row.wallMs} ms; screen locked ${row.locked.before} → ${row.locked.after}; load1 ${row.load1.before} → ${row.load1.after}`);
  return row;
}

// The progress window: the page's button pressed with a real mouse event,
// then the window's target found and its renderer named.
async function openPip(cdp, sessionId, pageTargetId, pagePid) {
  const out = { pressed: false, targetId: null, pid: null, samePid: null };
  const before = new Set((await cdp.send("Target.getTargets")).targetInfos.map((t) => t.targetId));
  const r = await cdp.send("Runtime.evaluate", { expression: "JSON.stringify(document.getElementById('pip')?.getBoundingClientRect() ?? null)", returnByValue: true }, sessionId);
  const box = JSON.parse(r.result.value ?? "null");
  if (!box) {
    console.log("## progress window: no button on the page");
    return out;
  }
  const x = box.x + box.width / 2, y = box.y + box.height / 2;
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y }, sessionId);
  await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 }, sessionId);
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 }, sessionId);
  out.pressed = true;
  for (let i = 0; i < 40 && !out.targetId; i++) {
    await sleep(100);
    const { targetInfos } = await cdp.send("Target.getTargets");
    const fresh = targetInfos.find((t) => !before.has(t.targetId) && t.type === "page" && t.openerId === pageTargetId) ?? targetInfos.find((t) => !before.has(t.targetId) && t.type === "page");
    if (fresh) {
      out.targetId = fresh.targetId;
      out.targetUrl = fresh.url;
    }
  }
  if (out.targetId) {
    out.pid = await rendererPidOf(cdp, out.targetId);
    out.samePid = out.pid != null && out.pid === pagePid;
  }
  console.log(`## progress window: pressed; target ${out.targetId ?? "none seen"}; renderer ${out.pid ?? "unknown"} (the page's ${pagePid}: ${out.samePid ? "the same process" : "NOT the same"})`);
  return out;
}
