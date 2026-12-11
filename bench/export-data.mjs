#!/usr/bin/env node
// The benchmark's results as one JSON file for the site's comparison chart:
//
//   node bench/export-data.mjs <results dir> [<results dir> ...] <out.json>
//
// Several results directories are read as one (the first one's env.json and date lead).
//
// One scenario per input and setting (browser, native in process, proof servers, a memory
// ceiling), each with this library's arms and Midnight's beside them: the time of the warm runs
// in seconds (mean, median, min, max, n), the peak memory in MiB, and a status: "ok", "oom"
// (the prover ran out of memory: a wasm memory that could not grow, a container the kernel
// killed) or "dnf" (did not finish for another reason). The context says what ran where and
// which section of docs/benchmarks.md the numbers come from.
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";

const args = process.argv.slice(2).map((p) => path.resolve(p));
const outFile = args.pop();
const dirs = args;
const dir = dirs[0];
const read = (f) => (existsSync(f) ? readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);
const files = (prefix) => dirs.flatMap((d) => readdirSync(d).filter((f) => f.startsWith(prefix) && f.endsWith(".jsonl")).map((f) => path.join(d, f)));
const env = existsSync(path.join(dir, "env.json")) ? JSON.parse(readFileSync(path.join(dir, "env.json"), "utf8")) : {};
const r3 = (x) => Math.round(x * 1000) / 1000;
const stats = (xs) => {
  xs = xs.filter(Number.isFinite).sort((a, b) => a - b);
  if (!xs.length) return null;
  const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
  const median = xs.length % 2 ? xs[(xs.length - 1) / 2] : (xs[xs.length / 2 - 1] + xs[xs.length / 2]) / 2;
  return { mean: r3(mean), median: r3(median), min: r3(xs[0]), max: r3(xs[xs.length - 1]), n: xs.length };
};
const isOom = (text) => /memory|alloc|grow|oom|out of memory|137|unreachable/i.test(text ?? "");
const kOf = (input) => (/heavy-k(\d+)/.exec(input) ? Number(/heavy-k(\d+)/.exec(input)[1]) : null);
const describe = { "fx-shielded-transfer": "shielded transfer (4 proofs, k = 13..15)", "fx-contract-call": "contract call (2 proofs, k = 11 and 13)" };
const inputTitle = (input) => describe[input] ?? (kOf(input) ? `one contract call at k = ${kOf(input)}` : input);
const machine = `${env.host?.cpu ?? "?"}, ${env.host?.logicalCpus ?? "?"} cores, ${Math.round((env.host?.memoryBytes ?? 0) / 2 ** 30)} GiB, ${env.host?.os ?? "?"}`;
const scenarios = [];

// --- browser
// Sessions named in excluded.jsonl ({"startedAt", "reason"}) are left out (another job overlapped them).
const excluded = dirs.flatMap((d) => read(path.join(d, "excluded.jsonl")));
const web = files("web").flatMap(read).filter((x) => !excluded.some((e) => e.startedAt === x.startedAt));
const webArm = (x) => (x.arm === "midnight" ? { side: "midnight", arm: "Midnight wasm prover (@midnightntwrk/zkir-v3 / zkir-v2, one worker per proof)" }
  : x.arm === "ours-ext" ? { side: "ours", arm: "@cardananium/prover-chrome (extension)" }
  : x.options?.gpu === false ? { side: "ours", arm: "@cardananium/prover-web, GPU off" } : { side: "ours", arm: "@cardananium/prover-web, defaults (WebGPU where it wins)" });
for (const input of [...new Set(web.map((x) => x.input))]) {
  const arms = [];
  for (const key of [...new Set(web.filter((x) => x.input === input).map((x) => `${x.arm}|${JSON.stringify(x.options)}`))]) {
    const xs = web.filter((x) => x.input === input && `${x.arm}|${JSON.stringify(x.options)}` === key);
    const runs = xs.flatMap((x) => x.page?.runs ?? []);
    const warm = runs.filter((r) => r.i > 0 && r.ok);
    const failed = runs.find((r) => !r.ok) ?? (xs.some((x) => !x.ok) ? { error: xs.find((x) => !x.ok).error } : null);
    const wasm = runs.flatMap((r) => (r.proofs ? r.proofs.map((p) => p.wasmMemoryMiB) : [r.memMiB])).filter(Number.isFinite);
    const renderer = xs.flatMap((x) => Object.entries(x.memory?.byMark ?? {}).filter(([k]) => /^prove/.test(k)).map(([, v]) => v.rendererMiB));
    const cold = runs.find((r) => r.i === 0);
    arms.push({
      ...webArm(xs[0]),
      status: warm.length || (cold?.ok && !failed) ? "ok" : failed && isOom(failed.error) ? "oom" : "dnf",
      time_s: stats((warm.length ? warm : runs.filter((r) => r.ok)).map((r) => r.ms / 1000)),
      cold_s: cold?.ok ? r3(cold.ms / 1000) : null,
      peak_wasm_mib: wasm.length ? Math.round(Math.max(...wasm)) : null,
      peak_renderer_mib: renderer.length ? Math.max(...renderer) : null,
      memory_budget_mib: [...new Set(xs.map((x) => (x.page?.capsAfter ?? x.page?.caps)?.attached?.totalBytes).filter(Number.isFinite).map((b) => Math.round(b / 1048576)))][0] ?? null,
      ledger_checks: { n: xs.flatMap((x) => x.ledgerCheck?.checks ?? []).length, ok: xs.flatMap((x) => x.ledgerCheck?.checks ?? []).filter((c) => c.ok).length },
      key_upload_s: xs.map((x) => x.page?.ms?.upload).filter(Number.isFinite).map((u) => r3(u / 1000)),
      // Sessions that started over the gate's first limits (1-minute load 3.0, a process over 25 % of a core).
      sessions: xs.length,
      sessions_over_quiet_limits: xs.filter((x) => { const top = (x.host?.topBefore ?? []).find((t) => !/(^|[\s/])node$/.test(t.trim())) ?? ""; return x.host?.loadBefore?.[0] >= 3 || Number(top.trim().split(/\s+/)[0]) >= 25; }).length,
      error: failed ? String(failed.error ?? "").slice(0, 300) : null,
    });
  }
  scenarios.push({
    id: `browser-${input}`, setting: "browser", input, title: inputTitle(input), k: kOf(input),
    context: { machine, browser: env.toolchains?.chrome ?? null, threads: "Midnight: one thread per proof (its wasm has no threads); this library: the page's pool (12 threads here)", budget: "this library: the package's default memory budget (1 GiB); Midnight: none (wasm32 caps a module at 4 GiB)", section: "docs/benchmarks.md#in-the-browser" },
    memory_kind: "peak_wasm_mib: the prover's WebAssembly linear memory; peak_renderer_mib: the renderer process's resident size",
    arms,
  });
}

// --- native, in process
const native = files("native").flatMap(read);
const nativeArm = { midnight: "Midnight, in process (midnight-ledger-v9 1.0.2 Transaction::prove, all cores)", "ours-cpu": "this library, CPU (C ABI, device memory budget)", "ours-1g": "this library, CPU, 1 GiB memory budget", "ours-gpu": "this library, GPU auto (Metal)" };
for (const input of [...new Set(native.map((x) => x.input))]) {
  const arms = [];
  for (const arm of ["midnight", "ours-cpu", "ours-1g", "ours-gpu"]) {
    const xs = native.filter((x) => x.input === input && x.armName === arm);
    if (!xs.length) continue;
    const warm = xs.filter((x) => x.warm && x.ok);
    const failed = xs.find((x) => !x.ok);
    arms.push({ side: arm === "midnight" ? "midnight" : "ours", arm: nativeArm[arm], status: warm.length ? "ok" : failed && isOom(failed.error) ? "oom" : "dnf", time_s: stats(warm.map((x) => x.prove_ms / 1000)), peak_mib: stats(warm.map((x) => x.peak_mib))?.max ?? null, error: failed?.error ?? null });
  }
  scenarios.push({ id: `native-${input}`, setting: "native", input, title: inputTitle(input), k: kOf(input), context: { machine, threads: "Midnight: 16 (rayon default); this library: 12 (balanced profile)", budget: "this library: the device's memory budget, or 1 GiB where the arm says so", section: "docs/benchmarks.md#natively-in-process" }, memory_kind: "peak_mib: the process's lifetime phys_footprint", arms });
}

// --- servers and the memory ceiling
const servers = files("servers").flatMap(read).filter((x) => x.bench === "server");
const legs = files("servers").flatMap(read).filter((x) => x.bench === "server-leg");
for (const [setting, filter, section] of [["proof-server", (x) => !/--memory/.test(x.server_what ?? ""), "docs/benchmarks.md#natively-the-proof-servers"], ["memory-limited", (x) => /--memory/.test(x.server_what ?? ""), "docs/benchmarks.md#under-a-memory-ceiling"]]) {
  const xs0 = servers.filter(filter);
  for (const key of [...new Set(xs0.map((x) => `${x.input}|${x.mode}`))]) {
    const [input, mode] = key.split("|");
    const arms = [];
    for (const srv of ["container", "shim"]) {
      const xs = xs0.filter((x) => x.input === input && x.mode === mode && x.armName === srv);
      if (!xs.length) continue;
      const warm = xs.filter((x) => x.warm && x.ok);
      const leg = legs.find((l) => l.input === input && srv === "container" && (setting === "memory-limited") === !!l.container_memory);
      const killed = /oom=true|exit=137/.test(leg?.state ?? "");
      arms.push({ side: srv === "container" ? "midnight" : "ours", arm: srv === "container" ? xs[0].server_what : "pnp-proof-server (this library)", status: warm.length || xs.some((x) => x.ok) ? "ok" : killed ? "oom" : "dnf", time_s: stats((warm.length ? warm : xs.filter((x) => x.ok)).map((x) => x.wall_ms / 1000)), peak_mib: stats(xs.map((x) => x.peak_mib))?.max ?? null, container_state: leg?.state ?? null, error: xs.find((x) => !x.ok)?.error ?? null });
    }
    scenarios.push({ id: `${setting}-${input}-${mode}`, setting, input, title: inputTitle(input), k: kOf(input), context: { machine, container_vm: env.container ? `${env.container.vmCpus} virtual CPUs, ${(env.container.vmMemoryBytes / 2 ** 30).toFixed(1)} GiB (${env.container.vmOs})` : null, image: env.container?.digest ?? null, mode, budget: setting === "memory-limited" ? "the container under docker run --memory 4g" : null, section }, memory_kind: "peak_mib: the container's memory (docker stats) or the shim's RSS", arms });
  }
}

// --- an Android phone: this library through the React Native app, Midnight's prover as a CLI
const rn = files("rn").flatMap(read);
const up = files("upstream").flatMap(read).filter((x) => x.bench === "android-upstream");
const phoneInputs = [...new Set([...rn.flatMap((x) => x.inputs ?? []), ...up.map((x) => x.input)])];
for (const input of phoneInputs) {
  const arms = [];
  // One arm per memory budget: the package's own (no totalBytes asked) and each explicit one.
  for (const [asked, sessions] of [...Map.groupBy(rn.filter((x) => (x.inputs ?? []).includes(input)), (x) => x.totalMib ?? 0)].sort(([a], [b]) => a - b)) {
    const rnRuns = sessions.flatMap((x) => (x.runs_ ?? []).filter((r) => r.input === input).map((r) => ({ ...r, session: x })));
    if (!rnRuns.length && !sessions.some((x) => x.died)) continue;
    const warm = rnRuns.filter((r) => r.i > 0 && r.ok);
    const okAny = rnRuns.filter((r) => r.ok);
    const died = sessions.find((x) => x.died);
    const failed = rnRuns.find((r) => !r.ok);
    const checks = sessions.flatMap((x) => (x.results ?? []).filter((r) => r.input === undefined || r.input === input).map((r) => r.ledgerCheck));
    // The memory budget the package chose: each run reports it (gpuStatus().totalBytes), as it
    // follows the device's free memory; else the one read once the prover was created.
    const memoryBudget = stats(rnRuns.map((r) => r.gpu?.totalBytes).filter(Number.isFinite).map((b) => b / 1048576)) ?? stats(sessions.map((x) => (x.created?.memoryBudgetBytes ?? x.created?.allowanceBytes)).filter(Number.isFinite).map((b) => b / 1048576));
    arms.push({ side: asked ? "ours-budget" : "ours", arm: asked ? `@cardananium/prover-react-native (release app, totalBytes ${asked} MiB)` : "@cardananium/prover-react-native (release app, package defaults)", status: okAny.length ? "ok" : died ? "oom" : "dnf", time_s: stats((warm.length ? warm : okAny).map((r) => r.ms / 1000)), cold_s: rnRuns.find((r) => r.i === 0 && r.ok) ? r3(rnRuns.find((r) => r.i === 0).ms / 1000) : null, peak_mib: Math.round(Math.max(0, ...sessions.map((x) => x.memory?.peakHwmMiB ?? 0))) || null, memory_kind: "the app process's VmHWM", memory_budget_mib: memoryBudget ? { min: Math.round(memoryBudget.min), max: Math.round(memoryBudget.max) } : null, threads: sessions.map((x) => x.created?.threads).find(Number.isFinite) ?? null, gpu: sessions.map((x) => x.created?.gpu).find(Boolean) ?? null, ledger_checks: { n: checks.length, ok: checks.filter((c) => c === true).length }, error: failed?.error ?? (died ? `the app process died (${died.died.mark})` : null), device: sessions[0]?.device ?? null });
  }
  const ups = up.filter((x) => x.input === input);
  if (ups.length) {
    const warm = ups.filter((x) => x.warm && x.ok);
    const okAny = ups.filter((x) => x.ok);
    const failed = ups.find((x) => !x.ok);
    arms.push({ side: "midnight", arm: "Midnight's in-process prover (midnight-ledger-v9 1.0.2), a CLI under adb (oom_score_adj -1000)", status: okAny.length ? "ok" : failed && (failed.killed || isOom(failed.error)) ? "oom" : "dnf", time_s: stats((warm.length ? warm : okAny).map((x) => x.prove_ms / 1000)), cold_s: ups.find((x) => !x.warm && x.ok) ? r3(ups.find((x) => !x.warm).prove_ms / 1000) : null, peak_mib: stats(ups.map((x) => x.peak_mib))?.max ?? null, memory_kind: "the process's VmHWM", memory_budget_mib: null, ledger_checks: { n: ups.filter((x) => x.ledgerCheck != null).length, ok: ups.filter((x) => x.ledgerCheck === true).length }, error: failed?.error ?? null, exit: failed?.exit ?? null, device: ups[0]?.device ?? null });
  }
  scenarios.push({ id: `android-${input}`, setting: "android", input, title: inputTitle(input), k: kOf(input), context: { phone: arms.find((a) => a.device)?.device ?? null, hosting: "this library inside an app; Midnight's prover a command-line program under adb, which the low-memory killer spares (oom_score_adj -1000)", budget: "this library: the device's own memory budget (package default; memory_budget_mib is what it chose), and one arm under an explicit totalBytes where run; Midnight: none", section: "docs/benchmarks.md#on-an-android-phone" }, arms });
}

// --- large k on a phone, this library alone (largek-rn*.jsonl: run-rn.mjs records, one per leg)
const largek = files("largek-rn").flatMap(read);
for (const x of largek) for (const input of x.inputs ?? []) {
  const runs = (x.runs_ ?? []).filter((r) => r.input === input);
  const ok = runs.filter((r) => r.ok);
  scenarios.push({ id: `android-large-${input}-${x.totalMib ? `${x.totalMib}m` : "default"}`, setting: "android-large-k", input, title: inputTitle(input), k: kOf(input), context: { phone: x.device ?? null, hosting: "this library alone, inside the React Native example app", budget: x.totalMib ? `totalBytes ${x.totalMib} MiB` : "the device's own memory budget (package default)", section: "docs/benchmarks.md#large-k-on-a-phone-ours-only-memory-against-k" },
    arms: [{ side: x.totalMib ? "ours-budget" : "ours", arm: "@cardananium/prover-react-native (release app)", status: ok.length ? "ok" : x.died ? "oom" : "dnf", first_proof_s: ok[0] ? r3(ok[0].ms / 1000) : null, memory_budget_mib: runs.map((r) => r.gpu?.totalBytes).filter(Number.isFinite).map((b) => Math.round(b / 1048576))[0] ?? null, peak_mib: Math.round(x.memory?.peakHwmMiB ?? 0) || null, memory_kind: "the app process's VmHWM", ledger_checks: { n: (x.results ?? []).length, ok: (x.results ?? []).filter((r) => r.ledgerCheck).length } }] });
}

// --- past k = 20, this library alone
const proxy = files("proxy").flatMap(read);
for (const input of [...new Set(proxy.map((x) => x.input))]) {
  const xs = proxy.filter((x) => x.input === input);
  const warm = xs.filter((x) => x.warm && x.ok);
  scenarios.push({ id: `proxy-${input}`, setting: "synthetic", input, title: `synthetic circuit at k = ${input.replace("proxy-k", "")}`, k: Number(input.replace("proxy-k", "")), context: { machine, budget: `${xs[0].budget_mib} MiB`, section: "docs/benchmarks.md#past-k--20" }, memory_kind: "peak_mib: the process's peak footprint", arms: [{ side: "ours", arm: "this library, paged, sealed scratch", status: warm.length ? "ok" : "dnf", time_s: stats(warm.map((x) => x.prove_ms / 1000)), peak_mib: stats(warm.map((x) => x.peak_rss_mib))?.max ?? null }] });
}

// The home page's chart (website/src/data/benchmarks.ts, `Benchmarks`): one scenario per
// setting and k, this library's default arm against Midnight's, memory first.
const MiB = 1048576;
const chartArm = (a, peakKey) => {
  if (!a) return { outcome: "did-not-finish", note: "not run" };
  const peak = a[peakKey] ?? a.peak_mib;
  const peakBytes = Number.isFinite(peak) ? Math.round(peak * MiB) : undefined;
  if (a.status === "ok" && a.time_s) return { outcome: "ok", time: { meanMs: Math.round(a.time_s.mean * 1000), medianMs: Math.round(a.time_s.median * 1000), minMs: Math.round(a.time_s.min * 1000), maxMs: Math.round(a.time_s.max * 1000), n: a.time_s.n }, ...(peakBytes ? { peakBytes } : {}) };
  return { outcome: a.status === "oom" ? "out-of-memory" : "did-not-finish", note: a.error ?? undefined, ...(peakBytes ? { peakBytes } : {}) };
};
const chart = [];
// A shielded transfer (the built-in circuits) leads, then the contract call by k.
const isTransfer = (x) => x.input === "fx-shielded-transfer";
const charted = scenarios.filter((x) => (x.setting === "browser" || x.setting === "android") && (x.k || isTransfer(x)));
for (const sc of [...charted.filter(isTransfer), ...charted.filter((x) => !isTransfer(x))]) {
  const browser = sc.setting === "browser";
  const transfer = isTransfer(sc);
  const ours = browser ? sc.arms.find((a) => a.side === "ours" && /defaults/.test(a.arm)) : sc.arms.find((a) => a.side === "ours");
  const upstream = sc.arms.find((a) => a.side === "midnight");
  chart.push({
    id: sc.id,
    title: transfer ? `Shielded transfer, ${browser ? "browser" : "Android phone"}` : `${browser ? "Browser" : "Android phone"}, k = ${sc.k}`,
    setting: browser && transfer
      ? `${env.toolchains?.chrome ?? "Chrome"}, ${machine}; this library at its defaults (WebGPU), Midnight's wasm prover one thread per proof, its four proofs in four workers at once; memory: the renderer's peak resident size (the page, its workers and their memories)`
      : browser
      ? `${env.toolchains?.chrome ?? "Chrome"}, ${machine}; this library at its defaults (WebGPU), Midnight's wasm prover one thread per proof; memory: each prover's WebAssembly memory`
      : `${sc.context.phone?.model ?? "phone"} (Android ${sc.context.phone?.android ?? "?"}); this library in an app (React Native, package defaults), Midnight's prover a CLI under adb; memory: each process's peak resident size`,
    ...(browser ? (transfer ? {} : { limitBytes: 4 * 1024 * MiB }) : sc.context.phone?.memTotalKiB ? { limitBytes: sc.context.phone.memTotalKiB * 1024 } : {}),
    // A transfer's Midnight arm runs its four proofs in four workers at once, so one worker's
    // WebAssembly memory understates it: the transfer is drawn by the renderer's peak instead.
    ours: chartArm(ours, browser ? (transfer ? "peak_renderer_mib" : "peak_wasm_mib") : "peak_mib"),
    upstream: chartArm(upstream, browser ? (transfer ? "peak_renderer_mib" : "peak_wasm_mib") : "peak_mib"),
    source: transfer ? { page: "benchmarks.md", anchor: "a-shielded-transfer", section: "A shielded transfer" } : { page: "benchmarks.md", anchor: browser ? "in-the-browser" : "on-an-android-phone", section: browser ? "In the browser" : "On an Android phone" },
  });
}
// chart-notes.json in the results directory, if present: per chart scenario id, a short note
// (and an outcome) for an arm, in the page's words, in place of the raw error text.
const notes = Object.assign({}, ...dirs.map((d) => (existsSync(path.join(d, "chart-notes.json")) ? JSON.parse(readFileSync(path.join(d, "chart-notes.json"), "utf8")) : {})));
for (const sc of chart) for (const side of ["ours", "upstream"]) if (notes[sc.id]?.[side]) Object.assign(sc[side], notes[sc.id][side]);
// The run's date: the results directory's name when it starts with one (local time), else env.json's.
const date = /^\d{4}-\d{2}-\d{2}/.exec(path.basename(dir))?.[0] ?? env.recordedAt?.slice(0, 10) ?? null;
const out = {
  upstreamName: "Midnight's prover",
  intro: `${chart.some((x) => x.source.anchor === "a-shielded-transfer") ? "A shielded transfer and one" : "One"} contract call at k = 16, 19 and 22, ${date ?? ""}: in Chrome on ${machine}, and on a Samsung Galaxy S23. Memory first, then time.`,
  scenarios: chart,
  details: { source: "docs/benchmarks.md", date, machine, statusValues: { ok: "proved", oom: "ran out of memory", dnf: "did not finish for another reason" }, scenarios },
};
writeFileSync(outFile, JSON.stringify(out, null, 2) + "\n");
console.log(`${chart.length} chart scenarios, ${scenarios.length} detailed -> ${outFile}`);
