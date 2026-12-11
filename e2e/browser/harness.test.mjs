// node --test e2e/browser/harness.test.mjs: the harnesses' pieces that run without Chrome — the
// artefact mirror, the goldens and a run's proofs and counters (tx-shared.mjs, out of run-ext.mjs),
// the static server, and whose debugging endpoint cdp.mjs's browserWs accepts, and what a request
// with a limit does when no answer comes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { startMirror, txGolden, median, mean, txStatsFromLogs, fillRunStats, describeRunStats } from "./tx-shared.mjs";
import { serveStatic } from "./serve-static.mjs";
import { createServer } from "node:http";
import { EventEmitter } from "node:events";
import { browserWs, own, Cdp, ended, untilEnded, chromeBinary } from "./cdp.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));

test("the mirror serves whole files and ranges with CORS and CORP, and nothing outside its directory", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-mirror-"));
  writeFileSync(join(dir, "a.bin"), Buffer.from("0123456789"));
  const m = await startMirror(dir);
  try {
    let r = await fetch(`${m.url}/a.bin`);
    assert.equal(r.status, 200);
    assert.equal(await r.text(), "0123456789");
    assert.equal(r.headers.get("access-control-allow-origin"), "*");
    assert.equal(r.headers.get("cross-origin-resource-policy"), "cross-origin");
    r = await fetch(`${m.url}/a.bin`, { headers: { range: "bytes=2-5" } });
    assert.equal(r.status, 206);
    assert.equal(r.headers.get("content-range"), "bytes 2-5/10");
    assert.equal(await r.text(), "2345");
    r = await fetch(`${m.url}/a.bin`, { headers: { range: "bytes=20-" } });
    assert.equal(r.status, 416);
    r = await fetch(`${m.url}/..%2Fpasswd`);
    assert.equal(r.status, 404);
    assert.deepEqual(m.served.map((s) => [s.path, s.from, s.bytes, s.range]), [["a.bin", 0, 10, false], ["a.bin", 2, 4, true]]);
  } finally {
    m.server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the golden comes from the crate's goldens/tx.txt", () => {
  const g = txGolden("shielded-transfer");
  assert.ok(g, "goldens/tx.txt has the shielded transfer");
  assert.equal(g.seed, 42);
  assert.match(g.sha, /^[0-9a-f]{64}$/);
  assert.equal(txGolden("no-such-fixture"), null);
  assert.equal(median([3, 1, 2]), 2);
  assert.equal(median([4, 1, 2, 3]), 2.5);
  assert.equal(mean([1, 2, 3]), 2);
});

test("the static server isolates the page (COOP/COEP/CORP) and 404s what is not there", async () => {
  const s = await serveStatic({ port: 0, host: "127.0.0.1" });
  try {
    let r = await fetch(`${s.url}/prove-web/busy.html`);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("cross-origin-opener-policy"), "same-origin");
    assert.equal(r.headers.get("cross-origin-embedder-policy"), "require-corp");
    assert.equal(r.headers.get("content-type"), "text/html");
    r = await fetch(`${s.url}/prove-web/no-such-page.html`);
    assert.equal(r.status, 404);
  } finally {
    s.server.close();
  }
});

test("serve-static.mjs serves when it is run through a symlinked path", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-link-"));
  const child = { p: null };
  try {
    symlinkSync(join(HERE, ".."), join(dir, "e2e"));
    child.p = spawn(process.execPath, [join(dir, "e2e", "browser", "serve-static.mjs")], { env: { ...process.env, PORT: "0" }, stdio: ["ignore", "pipe", "pipe"] });
    const banner = await new Promise((done, fail) => {
      let out = "";
      child.p.stdout.on("data", (d) => { out += d; if (out.includes("\n")) done(out); });
      child.p.on("exit", (code) => fail(new Error(`exited ${code} without serving`)));
    });
    const url = /on (http:\/\/\S+)\//.exec(banner)?.[1];
    assert.ok(url, banner);
    assert.equal((await fetch(`${url}/prove-web/busy.html`)).status, 200);
  } finally {
    child.p?.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});

// The worker's lines as the extension's page relays them (a measured run's
// `row.logs`): three transactions on one worker.
const TX_LINES = [
  "prover: module compiled on the page (streamed)",
  "[+18ms] module instantiated from the page's Module, 0.00 MiB, ABI 6, tx pnp-tx, maximum memory 16384 pages; ledger idb",
  "[+293ms] attached 3 locations, 3 SRS files, 3 index slots; memory budget 1024 MiB",
  "[+4871ms] proved 18456 bytes in 2986 ms, mem 31.13 -> 170.75 MiB, proofs {\"done\":4,\"total\":4}",
  "[+4871ms] proofs [{\"k\":13,\"proverKind\":\"paged\",\"ms\":410,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":10485760},{\"k\":15,\"proverKind\":\"paged\",\"ms\":989,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":54525952},{\"k\":14,\"proverKind\":\"paged\",\"ms\":695,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":28311552},{\"k\":14,\"proverKind\":\"paged\",\"ms\":701,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":28311552}]",
  "[+4871ms] gpu {\"installed\":true,\"gpu\":84,\"cpu\":28,\"gave_up\":false,\"busy\":0,\"streams_gpu\":21,\"stream_blocks\":21,\"streams_cpu\":0,\"ntt_gpu\":1061,\"ntt_cpu\":0,\"ntt_flown\":352,\"win_gpu\":140,\"win_cpu\":0,\"win_drained\":0,\"win_drained_mid\":0,\"win_cross\":0,\"win_bands_ms\":83,\"win_locals_ms\":17,\"win_hook_ms\":214,\"win_write_ms\":0,\"win_collect_ms\":0,\"win_left\":0,\"win_lost\":0,\"win_redone\":0,\"msm_words_ms\":17,\"msm_blocks_ms\":33}",
  "[+7711ms] proved 18456 bytes in 2828 ms, mem 170.75 -> 171.81 MiB, proofs {\"done\":4,\"total\":4}",
  "[+7711ms] proofs [{\"k\":13,\"proverKind\":\"paged\",\"ms\":352,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":10485760},{\"k\":15,\"proverKind\":\"paged\",\"ms\":953,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":54525952},{\"k\":14,\"proverKind\":\"paged\",\"ms\":693,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":28311552},{\"k\":14,\"proverKind\":\"paged\",\"ms\":693,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":28311552}]",
  "[+7711ms] gpu {\"installed\":true,\"gpu\":168,\"cpu\":56,\"gave_up\":false,\"busy\":0,\"streams_gpu\":42,\"stream_blocks\":42,\"streams_cpu\":0,\"ntt_gpu\":1517,\"ntt_cpu\":0,\"ntt_flown\":704,\"win_gpu\":280,\"win_cpu\":0,\"win_drained\":0,\"win_drained_mid\":0,\"win_cross\":0,\"win_bands_ms\":159,\"win_locals_ms\":34,\"win_hook_ms\":418,\"win_write_ms\":0,\"win_collect_ms\":0,\"win_left\":0,\"win_lost\":0,\"win_redone\":0,\"msm_words_ms\":33,\"msm_blocks_ms\":62}",
  "[+10620ms] proved 18456 bytes in 2897 ms, mem 171.81 -> 171.81 MiB, proofs {\"done\":4,\"total\":4}",
  "[+10620ms] proofs [{\"k\":13,\"proverKind\":\"paged\",\"ms\":391,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":10485760},{\"k\":15,\"proverKind\":\"paged\",\"ms\":966,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":54525952},{\"k\":14,\"proverKind\":\"paged\",\"ms\":691,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":28311552},{\"k\":14,\"proverKind\":\"paged\",\"ms\":710,\"diskRead\":0,\"diskWritten\":0,\"ramTier\":28311552}]",
  "[+10620ms] gpu {\"installed\":true,\"gpu\":252,\"cpu\":84,\"gave_up\":false,\"busy\":0,\"streams_gpu\":63,\"stream_blocks\":63,\"streams_cpu\":0,\"ntt_gpu\":1973,\"ntt_cpu\":0,\"ntt_flown\":1056,\"win_gpu\":420,\"win_cpu\":0,\"win_drained\":0,\"win_drained_mid\":0,\"win_cross\":0,\"win_bands_ms\":235,\"win_locals_ms\":52,\"win_hook_ms\":636,\"win_write_ms\":1,\"win_collect_ms\":0,\"win_left\":0,\"win_lost\":0,\"win_redone\":0,\"msm_words_ms\":50,\"msm_blocks_ms\":91}",
];
const logsOf = (lines) => lines.map((line, i) => ({ atMs: i, line }));

test("a session's worker lines: one entry a transaction, the counters less the same worker's previous line", () => {
  const t = txStatsFromLogs(logsOf(TX_LINES));
  assert.equal(t.length, 3);
  assert.deepEqual(t.map((x) => x.proofs.map((q) => q.k)), [[13, 15, 14, 14], [13, 15, 14, 14], [13, 15, 14, 14]]);
  assert.deepEqual(t[1].proofs[0], { location: null, k: 13, proverKind: "paged", ms: 352, diskRead: 0, diskWritten: 0, ramTier: 10485760 });
  // The first line also holds the index installs' transforms (1061 against 456 a transaction): no delta.
  assert.equal(t[0].gpu, null);
  for (const g of [t[1].gpu, t[2].gpu]) {
    assert.deepEqual([g.ntt_gpu, g.ntt_flown, g.ntt_cpu, g.gpu, g.cpu, g.win_gpu, g.win_cpu], [456, 352, 0, 84, 28, 140, 0], JSON.stringify(g));
    assert.equal("installed" in g || "gave_up" in g, false, "flags are not counters");
  }
  assert.equal(t[2].gpu.win_bands_ms, 235 - 159);
});

test("fillRunStats: the DONE line's own stats win, the worker's lines fill an older bundle's, a fresh worker has no baseline", () => {
  const done = (run) => ({ run, ms: 2900, same: true, proofs: { done: 4, total: 4 } });
  // An older bundle: the DONE lines carry nothing, the logs everything.
  const old = fillRunStats({ logs: logsOf(TX_LINES), runs: [done(1), done(2), done(3)] });
  assert.deepEqual(old.runs.map((r) => r.statsFrom), ["log", "log", "log"]);
  assert.equal(old.runs[0].gpu, null);
  assert.equal(old.runs[1].gpu.ntt_gpu, 456);
  assert.deepEqual(old.runs[2].proofs, { done: 4, total: 4 }, "the page's own proofs field is left as it is");
  assert.match(describeRunStats(old.runs[1]), /^proofs k13 paged 352 ms disk 0\.0\/0\.0 MiB tier 10\.0 MiB \| k15 paged 953 ms .*; counters msm 84 device \/ 28 pool, transforms 456 device \(352 in flight\) \/ 0 pool, window pieces 140 device \/ 0 pool \(from log\)$/);
  assert.match(describeRunStats(old.runs[0]), /; counters none \(from log\)$/);
  // A new bundle: the result's own, the first transaction's counters included.
  const own = { proofStats: [{ location: "midnight/dust/spend", k: 13, proverKind: "paged", ms: 410, diskRead: 0, diskWritten: 0, ramTier: 10485760 }], gpu: { ntt_gpu: 456, ntt_flown: 352 } };
  const fresh = fillRunStats({ logs: logsOf(TX_LINES), runs: [{ ...done(1), ...own }, done(2), done(3)] });
  assert.equal(fresh.runs[0].statsFrom, "result");
  assert.deepEqual(fresh.runs[0].gpu, own.gpu);
  assert.equal(fresh.runs[0].proofStats[0].location, "midnight/dust/spend");
  assert.equal(fresh.runs[1].statsFrom, "log");
  // After a cancel the page starts a fresh worker (index.ts's line), whose counters start again:
  // its first transaction has no baseline, whatever the old worker's last line said.
  const cancelled = [...TX_LINES.slice(0, 6), "prover: starting a fresh worker (the last one ended by cancelled)", TX_LINES[1], ...TX_LINES.slice(6, 9)];
  const c = fillRunStats({ logs: logsOf(cancelled), runs: [done(1), done(2)] });
  assert.deepEqual(c.runs.map((r) => [r.statsFrom, r.gpu, r.proofStats[0].ms]), [["log", null, 410], ["log", null, 352]]);
  // Lines that do not pair one to one with the runs fill nothing.
  const odd = fillRunStats({ logs: logsOf(TX_LINES), runs: [done(1), done(2)] });
  assert.deepEqual(odd.runs.map((r) => [r.statsFrom, r.proofStats, r.gpu]), [[null, null, null], [null, null, null]]);
});

test("browserWs answers only with the browser started here, by the endpoint that browser announced", async () => {
  // A stand-in for a browser that holds the port: it answers /json/version as Chrome does.
  const path = "/devtools/browser/11111111-2222-3333-4444-555555555555";
  const srv = createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ Browser: "Chrome/0.0", "User-Agent": "HeadlessChrome/0.0", webSocketDebuggerUrl: `ws://127.0.0.1:${srv.address().port}${path}` }));
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const child = () => ({ stderr: new EventEmitter() });
  try {
    // Nothing started here on the port: an attach on purpose takes whoever answers.
    assert.equal((await browserWs(port, 2)).Browser, "Chrome/0.0");
    // A browser started here that could not bind the port announces nothing: the one answering is a
    // stranger, named in the error, and the caller gets no socket to send anything to.
    let c = own(child(), port);
    c.stderr.emit("data", Buffer.from("[1:2:ERROR:devtools_http_handler.cc] Cannot start http server for devtools.\n"));
    await assert.rejects(browserWs(port, 2), (e) => /answered by another browser \(Chrome\/0\.0; HeadlessChrome\/0\.0\)/.test(e.message) && /announced no debugging endpoint/.test(e.message) && /CDP_PORT/.test(e.message));
    // One that announced another endpoint (the stranger is a session's dying predecessor, say).
    c = own(child(), port);
    c.stderr.emit("data", `\nDevTools listening on ws://127.0.0.1:${port}/devtools/browser/another\n`);
    await assert.rejects(browserWs(port, 2), (e) => /another browser/.test(e.message) && e.message.includes("/devtools/browser/another"));
    // The announcement of the browser that answers, split across two chunks of stderr and under
    // another spelling of the host: taken.
    c = own(child(), port);
    c.stderr.emit("data", Buffer.from("noise\nDevTools listening on ws://localhost:"));
    c.stderr.emit("data", Buffer.from(`${port}${path}\nmore noise\n`));
    assert.equal((await browserWs(port, 2)).webSocketDebuggerUrl, `ws://127.0.0.1:${port}${path}`);
    // A later line does not replace the announcement.
    c.stderr.emit("data", `DevTools listening on ws://127.0.0.1:${port}/devtools/browser/later\n`);
    assert.equal((await browserWs(port, 2)).Browser, "Chrome/0.0");
  } finally {
    srv.closeAllConnections();
    await new Promise((r) => srv.close(r));
  }
  // Nobody on the port: the old answer.
  await assert.rejects(browserWs(port, 1), /no CDP endpoint/);
});

test("a request with a limit: the answer when it comes, an error naming the request when it does not; a child that ended is not waited for", async () => {
  // A stand-in for the socket: it answers the methods it is told to and is silent on the rest.
  const ws = { sent: [], send(text) { const m = JSON.parse(text); this.sent.push(m.method); if (this.answers.has(m.method)) queueMicrotask(() => this.onmessage({ data: JSON.stringify({ id: m.id, result: { from: m.method } }) })); }, answers: new Set(["Answered.method"]), close() { this.onclose?.(); } };
  const cdp = new Cdp(ws);
  assert.deepEqual(await cdp.within(1000, "Answered.method"), { from: "Answered.method" });
  const t0 = Date.now();
  await assert.rejects(cdp.within(60, "Silent.method"), /no answer to Silent\.method within 60 ms \(the CDP connection is open\)/);
  assert.ok(Date.now() - t0 < 1000, "the limit, not a hang");
  // The silent request is still pending, and a late answer to it is dropped without a throw.
  ws.onmessage({ data: JSON.stringify({ id: 2, result: {} }) });
  // Closed is said as closed.
  cdp.close();
  await assert.rejects(cdp.within(30, "Silent.method"), /the CDP connection is closed/);
  // A plain send keeps no limit: it is still pending after one that had it gave up.
  let settled = false;
  cdp.send("Silent.method").then(() => { settled = true; }, () => { settled = true; });
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(settled, false);

  // A child that has ended: `once("exit")` would never fire again, untilEnded answers at once.
  const child = spawn(process.execPath, ["-e", "0"]);
  assert.equal(ended(child), false);
  await untilEnded(child);
  assert.equal(ended(child), true);
  const again = await Promise.race([untilEnded(child).then(() => "ended"), new Promise((r) => setTimeout(() => r("hung"), 500))]);
  assert.equal(again, "ended");
  // And one killed by a signal counts as ended too.
  const killed = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"]);
  killed.kill("SIGKILL");
  await untilEnded(killed);
  assert.equal(killed.signalCode, "SIGKILL");
  assert.equal(ended(killed), true);
});

test("chromeBinary: CHROME names the browser; without it the platform's usual install, or the first candidate to name in the error", () => {
  const saved = process.env.CHROME;
  try {
    process.env.CHROME = "/opt/browsers/chrome";
    assert.equal(chromeBinary(), "/opt/browsers/chrome");
    delete process.env.CHROME;
    const found = chromeBinary();
    assert.equal(typeof found, "string");
    assert.ok(found.length > 0);
  } finally {
    if (saved === undefined) delete process.env.CHROME; else process.env.CHROME = saved;
  }
});
