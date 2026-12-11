#!/usr/bin/env node
// Tables from the benchmark's JSON lines:
//
//   node bench/report.mjs <results dir>          (reads native.jsonl, servers*.jsonl, web*.jsonl)
//
// Every timing is reported as mean / median / min–max and n over the WARM runs: a native
// round 0, a server's first request and a browser session's first proof are the cold ones,
// shown in their own column and left out of the statistics. Memory is the peak of the
// process (native: lifetime phys_footprint / VmHWM; servers: the server's RSS or the
// container's cgroup usage; browser: the largest renderer's RSS, and Chrome's whole tree).
import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";

const dir = path.resolve(process.argv[2] ?? ".");
const read = (f) => (existsSync(f) ? readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);
const files = (prefix) => readdirSync(dir).filter((f) => f.startsWith(prefix) && f.endsWith(".jsonl")).map((f) => path.join(dir, f));
const stats = (xs) => {
  xs = xs.filter((x) => Number.isFinite(x)).sort((a, b) => a - b);
  if (!xs.length) return null;
  const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
  const median = xs.length % 2 ? xs[(xs.length - 1) / 2] : (xs[xs.length / 2 - 1] + xs[xs.length / 2]) / 2;
  return { n: xs.length, mean, median, min: xs[0], max: xs[xs.length - 1] };
};
const s = (ms) => (ms >= 10000 ? (ms / 1000).toFixed(1) : (ms / 1000).toFixed(2));
const fmtT = (st) => (st ? `${s(st.mean)} / ${s(st.median)} / ${s(st.min)}–${s(st.max)}` : "—");
const fmtM = (st) => (st ? (st.min === st.max ? `${Math.round(st.max)}` : `${Math.round(st.median)} (${Math.round(st.min)}–${Math.round(st.max)})`) : "—");
const order = (a, b) => a.localeCompare(b, "en", { numeric: true });
const group = (xs, key) => { const m = new Map(); for (const x of xs) { const k = key(x); if (!m.has(k)) m.set(k, []); m.get(k).push(x); } return [...m.entries()].sort(([a], [b]) => order(a, b)); };
const out = [];
const table = (head, rows) => { out.push(`| ${head.join(" | ")} |`, `| ${head.map(() => "---").join(" | ")} |`, ...rows.map((r) => `| ${r.join(" | ")} |`), ""); };
const loads = (xs) => { const l = xs.map((x) => Number(/load=([\d.]+)/.exec(x.gate ?? "")?.[1])).filter(Number.isFinite); return l.length ? `${Math.min(...l).toFixed(1)}–${Math.max(...l).toFixed(1)}` : "—"; };

// --- native, in process
const native = files("native").flatMap(read);
if (native.length) {
  out.push("### In process, one transaction per fresh process", "", "Seconds: mean / median / min–max of the warm runs; peak MiB: median (min–max) of the process's peak footprint.", "");
  const rows = [];
  for (const [, xs] of group(native, (x) => `${x.input}\u0000${x.armName}`)) {
    const warm = xs.filter((x) => x.warm && x.ok);
    const cold = xs.find((x) => !x.warm);
    const failed = xs.filter((x) => !x.ok);
    const cpu = stats(warm.map((x) => (x.user_ms + x.sys_ms) / x.prove_ms));
    rows.push([xs[0].input, xs[0].armName, String(warm.length), fmtT(stats(warm.map((x) => x.prove_ms))), cold?.ok ? s(cold.prove_ms) : cold ? "failed" : "—", fmtM(stats(warm.map((x) => x.peak_mib))), cpu ? cpu.median.toFixed(1) : "—", warm[0]?.proofs ?? xs[0]?.proofs ?? "—", loads(xs), failed.length ? `${failed.length} failed: ${(failed[0].error ?? "").slice(0, 120)}` : ""]);
  }
  table(["input", "arm", "n", "prove s", "cold s", "peak MiB", "CPU/wall", "proofs", "load", "notes"], rows);

  // Peak memory against k on the one-proof heavy inputs: a least-squares line through
  // (2^k, peak) per arm, and Midnight's line carried past the measured k as an
  // extrapolation (marked as such: nothing past the last measured k was run).
  const heavy = native.filter((x) => /^heavy-k\d+$/.test(x.input) && x.warm && x.ok);
  const byArm = group(heavy, (x) => x.armName);
  if (byArm.length) {
    out.push("#### Peak memory against k (heavy, one proof)", "");
    const ks = [...new Set(heavy.map((x) => +x.input.slice(7)))].sort((a, b) => a - b);
    const fits = {};
    const rows = [];
    for (const [arm, xs] of byArm) {
      const pts = ks.map((k) => [k, stats(xs.filter((x) => x.input === `heavy-k${k}`).map((x) => x.peak_mib))?.median]).filter(([, v]) => Number.isFinite(v));
      const n = pts.length, X = pts.map(([k]) => 2 ** k), Y = pts.map(([, v]) => v);
      const mx = X.reduce((a, b) => a + b, 0) / n, my = Y.reduce((a, b) => a + b, 0) / n;
      const b = X.reduce((a, x, i) => a + (x - mx) * (Y[i] - my), 0) / X.reduce((a, x) => a + (x - mx) ** 2, 0);
      fits[arm] = { a: my - b * mx, b, last: Math.max(...pts.map(([k]) => k)) };
      rows.push([arm, ...ks.map((k) => { const p = pts.find(([kk]) => kk === k); return p ? String(Math.round(p[1])) : "—"; }), n > 1 ? `${((b * 1048576) / 1024).toFixed(1)} KiB per row` : "—"]);
    }
    table(["arm", ...ks.map((k) => `k=${k} MiB`), "slope"], rows);
    const m = fits.midnight;
    if (m) table(["k", ...[21, 22, 23, 24, 25].map(String)], [["Midnight, extrapolated GiB (not measured)", ...[21, 22, 23, 24, 25].map((k) => ((m.a + m.b * 2 ** k) / 1024).toFixed(0))]]);
  }
}

// --- servers over HTTP
const server = files("servers").flatMap(read);
if (server.length) {
  out.push("### Proof servers over HTTP, the wallet's requests", "", "Client-side wall of the whole transaction (all /check and /prove requests). Peak MiB: the server's RSS (shim) or the container's memory usage (docker stats), median (min–max) over the runs.", "");
  const rows = [];
  for (const [, xs] of group(server.filter((x) => x.bench === "server"), (x) => `${x.input}\u0000${x.mode}\u0000${x.armName}\u0000${x.server_what}`)) {
    const warm = xs.filter((x) => x.warm && x.ok);
    const cold = xs.find((x) => !x.warm);
    const failed = xs.filter((x) => !x.ok);
    rows.push([xs[0].input, xs[0].mode, xs[0].server_what ?? xs[0].armName, String(warm.length), fmtT(stats(warm.map((x) => x.wall_ms))), cold?.ok ? s(cold.wall_ms) : cold ? "failed" : "—", fmtM(stats(xs.map((x) => x.peak_mib))), warm[0]?.proofs ?? "—", loads(xs), failed.length ? `${failed.length} failed: ${(failed[0].error ?? "").slice(0, 140)}` : ""]);
  }
  table(["input", "mode", "server", "n", "wall s", "cold s", "peak MiB", "proofs", "load", "notes"], rows);
  const legs = server.filter((x) => x.bench === "server-leg");
  if (legs.length) table(["input", "container --memory", "cgroup memory.peak MiB", "state at the end"], legs.map((l) => [l.input, l.container_memory || "none", l.cgroup_memory_peak ? (l.cgroup_memory_peak / 1048576).toFixed(0) : "—", l.state ?? "—"]));
}

// --- the browser
// Sessions named in excluded.jsonl ({"startedAt", "reason"}: another job's browser overlapped
// them, say) are left out of the cells and listed under the table.
const excluded = read(path.join(dir, "excluded.jsonl"));
const web = files("web").flatMap(read).filter((x) => !excluded.some((e) => e.startedAt === x.startedAt));
if (web.length) {
  out.push("### In the browser (Chrome, headless, this machine)", "", "Seconds per transaction: mean / median / min–max over the warm runs of a session (run 0, the cold one, separate). Wasm: the prover's WebAssembly linear memory at its largest (this library's module per transaction; Midnight's per proof worker). Renderer: the peak RSS of the largest renderer process over the session's proofs; Chrome: the peak of the whole browser's.", "");
  const rows = [];
  const armOf = (x) => `${x.arm}${x.options ? ` ${JSON.stringify(x.options)}` : ""}`;
  for (const [, xs] of group(web, (x) => `${x.input}\u0000${armOf(x)}`)) {
    const runs = xs.flatMap((x) => (x.page?.runs ?? []).map((r) => ({ ...r, session: x })));
    const warm = runs.filter((r) => r.i > 0 && r.ok);
    const cold = runs.filter((r) => r.i === 0);
    const renderer = xs.flatMap((x) => Object.entries(x.memory?.byMark ?? {}).filter(([k]) => /^prove/.test(k)).map(([, v]) => v.rendererMiB));
    const total = xs.flatMap((x) => Object.entries(x.memory?.byMark ?? {}).filter(([k]) => /^prove/.test(k)).map(([, v]) => v.totalMiB));
    const failed = runs.filter((r) => !r.ok);
    const sessionsFailed = xs.filter((x) => !x.ok && !(x.page?.runs ?? []).some((r) => !r.ok));
    let note = "";
    if (failed.length) {
      const f = failed[0];
      const p = (f.proofs ?? []).find((q) => q.op === "prove" && !q.ok) ?? (f.proofs ?? []).find((q) => !q.ok);
      note = `${failed.length} of ${runs.length} runs failed${p ? ` (k=${p.k ?? "?"}, wasm memory ${Math.round(p.wasmMemoryMiB ?? 0)} MiB, after ${s(p.ms ?? 0)} s)` : ""}: ${(f.error ?? "").replace(/\|/g, "/").slice(0, 160)}`;
    } else if (sessionsFailed.length) note = `session failed: ${(sessionsFailed[0].error ?? "").split("\n")[0].replace(/\|/g, "/").slice(0, 160)}`;
    // Sessions that started over the quiet limits the gate first held to (1-minute load 3.0,
    // no process above 25 % of a core): the gate was loosened during the run (the
    // coordinating session's own process stayed busy), so such sessions are named here. The
    // harness's own node, just started when the list is taken, is passed over.
    const loud = xs.map((x) => ({ load: x.host?.loadBefore?.[0], top: (x.host?.topBefore ?? []).find((t) => !/(^|[\s/])node$/.test(t.trim())) ?? "" })).map((h) => ({ ...h, pcpu: Number(h.top.split(/\s+/)[0]) })).filter((h) => h.load >= 3 || h.pcpu >= 25);
    if (loud.length) note = `${note ? `${note}; ` : ""}${loud.length} of ${xs.length} sessions over the quiet limits (${loud.map((h) => `load ${h.load.toFixed(1)}, top ${h.top.replace(/\|/g, "/").replace(/^(\S+)\s+.*\/([^/]+)$/, "$1 $2").slice(0, 40)}`).join("; ")})`;
    const uploads = xs.map((x) => x.page?.ms?.upload).filter(Number.isFinite);
    if (uploads.length) note = `${note ? `${note}; ` : ""}key written with uploadKey before run 0 in ${uploads.map((u) => s(u)).join(", ")} s`;
    const memoryBudget = [...new Set(xs.map((x) => (x.page?.capsAfter ?? x.page?.caps)?.attached?.totalBytes).filter(Number.isFinite).map((b) => Math.round(b / 1048576)))];
    const checks = xs.flatMap((x) => x.ledgerCheck?.checks ?? []);
    const gpu = warm.find((r) => r.gpu)?.gpu;
    // The prover's own WebAssembly memory: this library's module reports its linear memory
    // (memMiB) per transaction; Midnight's, each zkir worker's linear memory at its end.
    const wasm = runs.flatMap((r) => (r.proofs ? r.proofs.map((p) => p.wasmMemoryMiB) : [r.memMiB])).filter(Number.isFinite);
    const proofsK = (r) => (r.proofs ?? r.proofStats ?? []).map((p) => p.k).filter(Boolean);
    rows.push([xs[0].input, armOf(xs[0]), String(warm.length), fmtT(stats(warm.map((r) => r.ms))), cold.length ? cold.map((r) => (r.ok ? s(r.ms) : "failed")).join(", ") : "—", wasm.length ? String(Math.round(Math.max(...wasm))) : "—", renderer.length ? String(Math.max(...renderer)) : "—", total.length ? String(Math.max(...total)) : "—", [...new Set(runs.flatMap(proofsK))].sort((a, b) => a - b).join(",") || "—", gpu ? `msm ${gpu.gpu}/${(gpu.gpu ?? 0) + (gpu.cpu ?? 0)}` : "", memoryBudget.length ? memoryBudget.join(", ") : xs[0].arm === "midnight" ? "none (4096 wasm32)" : "—", checks.length ? `${checks.filter((c) => c.ok).length}/${checks.length}` : "—", note]);
  }
  table(["input", "arm", "n", "s per tx", "cold s", "wasm MiB", "renderer MiB", "Chrome MiB", "k", "GPU", "memory budget MiB", "ledger checks", "notes"], rows);
  for (const e of excluded) out.push(`Left out: the session started ${e.startedAt} (${e.label ?? ""}): ${e.reason}`, "");
}
// --- this library alone past k = 20 (pnp-selfcheck's synthetic circuit, paged, under a budget)
const proxy = files("proxy").flatMap(read);
if (proxy.length) {
  out.push("### Past k = 20, this library alone (synthetic circuit, paged, sealed scratch)", "", "Seconds: the proof's own time; peak MiB: the process's peak footprint; scratch: the most the scratch file held, and what the proof wrote to it.", "");
  const rows = [];
  for (const [, xs] of group(proxy, (x) => `${x.input}\u0000${x.budget_mib}`)) {
    const warm = xs.filter((x) => x.warm && x.ok);
    const cold = xs.find((x) => !x.warm);
    const failed = xs.filter((x) => !x.ok);
    const scratch = stats(warm.map((x) => x.scratch_high_water_mib));
    const written = stats(warm.map((x) => x.scratch_written_mib));
    rows.push([xs[0].input, String(xs[0].budget_mib ?? "—"), String(warm.length), fmtT(stats(warm.map((x) => x.prove_ms))), cold?.ok ? s(cold.prove_ms) : cold ? "failed" : "—", fmtM(stats(warm.map((x) => x.peak_rss_mib))), scratch ? `${(scratch.max / 1024).toFixed(1)} GiB held, ${(written.max / 1024).toFixed(0)} GiB written` : "—", loads(xs), failed.length ? `${failed.length} failed: ${(failed[0].error ?? "").slice(0, 120)}` : ""]);
  }
  table(["input", "budget MiB", "n", "prove s", "cold s", "peak MiB", "scratch", "load", "notes"], rows);
}
// A failed command-line run's outcome: lost runs (the phone went offline under them) with what
// the sampler last saw, else the exit status and the error.
const outcomeOf = (ups) => {
  const lost = ups.filter((x) => x.lost);
  if (lost.length) {
    const ss = lost.map((x) => x.sampled).filter(Boolean);
    const span = (f) => { const v = ss.map(f).filter(Number.isFinite); return v.length ? (Math.min(...v) === Math.max(...v) ? `${Math.min(...v)}` : `${Math.min(...v)}–${Math.max(...v)}`) : "?"; };
    return `${lost.length} of ${ups.length} runs lost: the phone went offline during the run${ss.length ? ` (${ss.length} sampled; at the last sample, ${span((s) => s.seconds)} s in: the prover's peak ${span((s) => s.maxHwmMiB ?? s.maxRssMiB)} MiB, ${span((s) => s.lastMemAvailableMiB)} MiB available, ${span((s) => s.lastSwapFreeMiB)} MiB of swap free)` : ""}`;
  }
  const f = ups.find((x) => !x.ok);
  return `${f.killed ? "killed (137)" : `exit ${f.exit}`}: ${(f.error ?? "").slice(0, 120)}`;
};

// --- an Android phone: this library in the React Native app, Midnight's prover a CLI under adb
const rn = files("rn").flatMap(read);
const upPhone = files("upstream").flatMap(read).filter((x) => x.bench === "android-upstream");
if (rn.length || upPhone.length) {
  out.push("### On an Android phone", "", "Seconds: mean / median / min–max of the warm runs (this library: a session's proofs after its first; Midnight: a fresh process per proof, its first left out); peak MiB: the process's VmHWM; memory budget: what the package chose (gpuStatus().totalBytes), min–max over the runs.", "");
  const rows = [];
  const inputs = [...new Set([...rn.flatMap((x) => x.inputs ?? []), ...upPhone.map((x) => x.input)])].sort(order);
  for (const input of inputs) {
    for (const [asked, sessions] of [...Map.groupBy(rn.filter((x) => (x.inputs ?? []).includes(input)), (x) => x.totalMib ?? 0)].sort(([a], [b]) => a - b)) {
      const runs = sessions.flatMap((x) => (x.runs_ ?? []).filter((r) => r.input === input));
      const warm = runs.filter((r) => r.i > 0 && r.ok), cold = runs.find((r) => r.i === 0);
      const al = stats(runs.map((r) => r.gpu?.totalBytes / 1048576));
      const checks = sessions.flatMap((x) => (x.results ?? []).filter((r) => r.input === input));
      const failed = runs.filter((r) => !r.ok), died = sessions.find((x) => x.died);
      const thr = runs.find((r) => r.gpu)?.gpu;
      rows.push([input, asked ? `this library, totalBytes ${asked} MiB` : "this library (package defaults)", al ? (Math.round(al.min) === Math.round(al.max) ? `${Math.round(al.max)}` : `${Math.round(al.min)}–${Math.round(al.max)}`) : "—", thr ? `${thr.threads}, ${thr.backend}` : "—", String(warm.length), fmtT(stats(warm.map((r) => r.ms))), cold?.ok ? s(cold.ms) : cold ? "failed" : "—", `${Math.round(Math.max(0, ...sessions.map((x) => x.memory?.peakHwmMiB ?? 0)))}`, `${checks.filter((c) => c.ledgerCheck).length}/${checks.length}`, died ? `the app died at ${died.died.mark}` : failed.length ? `${failed.length} failed: ${(failed[0].error ?? "").slice(0, 120)}` : "ok"]);
    }
    const ups = upPhone.filter((x) => x.input === input);
    if (ups.length) {
      const warm = ups.filter((x) => x.warm && x.ok), cold = ups.find((x) => !x.warm), failed = ups.find((x) => !x.ok);
      rows.push([input, "Midnight, CLI under adb", "none", `${ups[0].device?.model ? "all cores" : "—"}, cpu`, String(warm.length), fmtT(stats(warm.map((x) => x.prove_ms))), cold?.ok ? s(cold.prove_ms) : cold ? "failed" : "—", `${Math.round(Math.max(0, ...ups.map((x) => x.peak_mib ?? 0)))}`, `${ups.filter((x) => x.ledgerCheck === true).length}/${ups.filter((x) => x.ledgerCheck != null).length}`, failed ? outcomeOf(ups) : "ok"]);
    }
  }
  table(["input", "arm", "memory budget MiB", "threads, backend", "n", "prove s", "cold s", "peak MiB", "ledger checks", "outcome"], rows);
}

console.log(out.join("\n"));
