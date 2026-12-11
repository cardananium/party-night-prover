// What the transaction harnesses share: the extension's (`run-ext.mjs --tx`)
// and the page's (`run-web.mjs`). The local artefact mirror, the golden of a
// fixture as the crate that owns it records it, and the statistics the tables
// print.
import { existsSync, readFileSync, createReadStream, statSync, mkdirSync, rmSync, symlinkSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "node:http";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

/** The transaction goldens: `name seed proofs sha256` a line. */
export const TX_GOLDENS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "goldens", "tx.txt");

/**
 * The directory the transaction harnesses take their wasm modules from when
 * `--wasm` does not say. They check the browser's bytes against the goldens,
 * which a seeded proof makes, and only a `stand` build has the seeded entry
 * point: so the stand modules (`scripts/build-wasm.sh stand`, `stand-threads`)
 * stand in under the file names the packages load (`pnp_wasm.wasm`,
 * `pnp_wasm_simd.wasm`, `pnp_wasm_threads.wasm`, `pnp_wasm_threads_simd.wasm`),
 * linked into `web/out/stand-assets`. The modules a wallet loads (a plain
 * `web/out`) refuse a seed by name.
 */
export function standAssets() {
  const out = join(ROOT, "web", "out");
  const dir = join(out, "stand-assets");
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  for (const name of ["pnp_wasm", "pnp_wasm_simd", "pnp_wasm_threads", "pnp_wasm_threads_simd"]) {
    const stand = join(out, name.replace(/^(pnp_wasm(?:_threads)?)/, "$1_stand") + ".wasm");
    if (existsSync(stand)) symlinkSync(stand, join(dir, `${name}.wasm`));
  }
  // The GPU agent beside them, as the packages' assets carry it
  // (./scripts/build-wasm.sh gpu); without it the page's GPU agent cannot start.
  for (const name of ["gpu-agent.js", "pnp_gpu_agent.js", "pnp_gpu_agent_bg.wasm", "snippets"]) {
    if (existsSync(join(out, name))) symlinkSync(join(out, name), join(dir, name));
  }
  return dir;
}

/** The local artefact mirror: the cache directory over HTTP with Range, CORS and CORP. */
export function startMirror(cacheDir) {
  const cors = {
    "access-control-allow-origin": "*",
    "cross-origin-resource-policy": "cross-origin",
    "access-control-expose-headers": "content-length, content-range, accept-ranges",
    "accept-ranges": "bytes",
    "cache-control": "no-store",
  };
  const served = [];
  const server = createServer((req, res) => {
    const path = decodeURIComponent(req.url.split("?")[0].replace(/^\/+/, ""));
    const file = join(cacheDir, path);
    if (req.method !== "GET" || path.includes("..") || !existsSync(file) || !statSync(file).isFile()) {
      res.writeHead(404, { ...cors, "content-length": 0 });
      res.end();
      return;
    }
    const size = statSync(file).size;
    const m = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range ?? "");
    const from = m ? Number(m[1]) : 0;
    const to = m && m[2] ? Math.min(Number(m[2]), size - 1) : size - 1;
    if (from >= size) {
      res.writeHead(416, { ...cors, "content-range": `bytes */${size}` });
      res.end();
      return;
    }
    served.push({ path, from, bytes: to - from + 1, range: !!m });
    if (m) res.writeHead(206, { ...cors, "content-range": `bytes ${from}-${to}/${size}`, "content-length": to - from + 1, "content-type": "application/octet-stream" });
    else res.writeHead(200, { ...cors, "content-length": size, "content-type": "application/octet-stream" });
    createReadStream(file, { start: from, end: to }).pipe(res);
  });
  return new Promise((resolveStarted) => {
    server.listen(0, "127.0.0.1", () => resolveStarted({ server, url: `http://127.0.0.1:${server.address().port}`, served }));
  });
}

/** `fixture`'s golden from `goldens` (`TX_GOLDENS` by default): `{seed, proofs, sha}`, or null. */
export function txGolden(fixture, goldens = TX_GOLDENS) {
  if (!existsSync(goldens)) return null;
  for (const line of readFileSync(goldens, "utf8").split("\n")) {
    if (!line.trim() || line.startsWith("#")) continue;
    const [n, s, proofs, h] = line.trim().split(/\s+/);
    if (n === fixture) return { seed: Number(s), proofs: Number(proofs), sha: h };
  }
  return null;
}

export const mean = (xs) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null);
export const median = (xs) => {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  return s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
};
export const fmt = (x, d = 0) => (x == null ? "—" : Number(x).toFixed(d));
export const MiB = 1048576;

// ---------------------------------------------------------------------------
// A transaction's proofs and the device's counters, per run. The page's DONE
// line carries them (`proofStats`, `gpu`: `@cardananium/prover-web`'s result, the
// counters as the worker read them before and after the call). A bundle
// whose worker predates them leaves them null; the worker's verbose log has
// the same proofs, and the counters cumulative over the worker's life, so
// a run's counters are its line less the previous line of the same worker —
// none for a worker's first transaction, whose line also holds the index
// installs' transforms.
// ---------------------------------------------------------------------------

const WORKER_LINE = /^\[\+\d+ms\] (.*)$/;

/** The numeric counters of `after` less those of `before`; flags such as `installed` are left out. */
export function counterDelta(before, after) {
  const d = {};
  for (const [k, v] of Object.entries(after)) if (typeof v === "number" && typeof before[k] === "number") d[k] = v - before[k];
  return d;
}

/**
 * One entry per transaction a session's worker lines say was proved
 * ("proved N bytes in …"), in order: `{proofs, gpu}` — its `proofs […]`
 * line's rows and its `gpu {…}` line less the same worker's previous one
 * (null for a worker's first, and where a line is missing). A worker's
 * "module …" line starts a new worker (a fresh one after a cancel).
 */
export function txStatsFromLogs(logs) {
  const out = [];
  let last = null;
  for (const { line } of logs) {
    const m = WORKER_LINE.exec(line);
    if (!m) continue;
    const text = m[1];
    if (/^module (instantiated|loaded)\b/.test(text)) { last = null; continue; }
    if (/^proved \d+ bytes in /.test(text)) { out.push({ proofs: null, gpu: null }); continue; }
    const tagged = /^(proofs|gpu) (.*)$/.exec(text);
    if (!tagged || !out.length) continue;
    let v;
    try { v = JSON.parse(tagged[2]); } catch { continue; }
    const t = out[out.length - 1];
    if (tagged[1] === "proofs") t.proofs = v.map((q) => ({ location: null, ...q }));
    else {
      t.gpu = last ? counterDelta(last, v) : null;
      last = v;
    }
  }
  return out;
}

/**
 * Give every run of `row` its `proofStats` and `gpu`, and `statsFrom`:
 * "result" where the DONE line carried them, "log" where they came from the
 * worker's lines, null where neither had them or the lines do not pair one
 * to one with the runs. Returns the row.
 */
export function fillRunStats(row) {
  const fromLogs = txStatsFromLogs(row.logs ?? []);
  const paired = fromLogs.length === row.runs.length;
  row.runs.forEach((r, i) => {
    if (r.proofStats != null || r.gpu != null) {
      r.statsFrom = "result";
      return;
    }
    const l = paired ? fromLogs[i] : null;
    r.proofStats = l?.proofs ?? null;
    r.gpu = l?.gpu ?? null;
    r.statsFrom = l && (l.proofs || l.gpu) ? "log" : null;
  });
  return row;
}

/** A run's proofs and counters in one line, the counters a measurement table reads. */
export function describeRunStats(r) {
  const proofs = r.proofStats
    ? r.proofStats.map((q) => `k${q.k} ${q.proverKind} ${q.ms} ms disk ${fmt(q.diskRead / MiB, 1)}/${fmt(q.diskWritten / MiB, 1)} MiB tier ${fmt(q.ramTier / MiB, 1)} MiB`).join(" | ")
    : "none";
  const g = r.gpu;
  const gpu = g
    ? `msm ${g.gpu ?? "—"} device / ${g.cpu ?? "—"} pool, transforms ${g.ntt_gpu ?? "—"} device (${g.ntt_flown ?? "—"} in flight) / ${g.ntt_cpu ?? "—"} pool, window pieces ${g.win_gpu ?? "—"} device / ${g.win_cpu ?? "—"} pool`
    : "none";
  return `proofs ${proofs}; counters ${gpu} (from ${r.statsFrom ?? "nowhere"})`;
}
