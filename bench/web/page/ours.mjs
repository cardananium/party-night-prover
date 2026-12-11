// This library's arm in the browser: `@cardananium/prover-web`'s public API, as a
// dApp's page calls it, on the same saved unproven transaction as the Midnight
// arm. `Prover.create` at the package's defaults (ledger 9, the memory budget the
// package picks from `navigator.deviceMemory`, threads when the page is
// cross-origin isolated, `gpu: "auto"`), with the job's overrides (`gpu:
// false` for the CPU-only figure); the artefacts come from the local mirror.
// Each run is one `proveTransaction(tx, { keys })`; a contract call's key goes
// in as bytes, as a dApp hands it over, up to 1 GiB. A larger key (k = 22: 3.6 GB)
// is written into the prover's pool first with `uploadKey`, streamed from the
// server in 16 MiB pieces so the page never holds it whole (its time is
// `ms.upload`, apart from the proofs), and the proofs name it by reference.
// The driver is `../run-web.mjs`.
const T0 = performance.now();
const since = () => Math.round(performance.now() - T0);
const say = (tag, v) => console.log(`BENCH-${tag} ${typeof v === "string" ? v : JSON.stringify(v)}`);
const report = { arm: "ours", ok: false, ms: {}, caps: null, runs: [], errors: [] };
const bytesOf = async (url) => {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
};
try {
  const job = await (await fetch("/job.json")).json();
  report.job = { label: job.label, runs: job.runs, input: job.input, options: job.options };
  report.page = { crossOriginIsolated, hardwareConcurrency: navigator.hardwareConcurrency, deviceMemory: navigator.deviceMemory ?? null, userAgent: navigator.userAgent };
  const { Prover } = await import("/pnp/web/index.js");
  say("MARK", { what: "create", atMs: since() });
  let t = performance.now();
  const prover = await Prover.create({ network: "ledger-9", source: `${location.origin}/mirror`, ...(job.options ?? {}) });
  report.ms.create = Math.round(performance.now() - t);
  report.caps = JSON.parse(JSON.stringify(prover.caps));
  say("CAPS", { ms: report.ms.create, threads: prover.caps.threads, gpu: { installed: prover.caps.gpu?.installed, reason: prover.caps.gpu?.reason, device: prover.caps.gpu?.device }, module: prover.caps.module });
  t = performance.now();
  if (job.srsPaths?.length) await prover.fetchArtefacts({ paths: job.srsPaths });
  report.ms.fetchSrs = Math.round(performance.now() - t);
  const tx = await bytesOf("/tx.unproven.bin");
  const keys = {};
  report.keys = [];
  for (const c of job.calls) {
    if (!(c.bytes?.[0] > (job.uploadMinBytes ?? 2 ** 30))) {
      keys[c.keyLocation] = { proverKey: await bytesOf(c.prover), verifierKey: await bytesOf(c.verifier), irSource: await bytesOf(c.ir) };
      report.keys.push({ k: c.k, how: "bytes" });
      continue;
    }
    say("MARK", { what: "upload", atMs: since() });
    t = performance.now();
    const up = await prover.uploadKey(c.keyLocation, { sha256: c.sha256, bytes: c.bytes, k: c.k });
    if (up) {
      for (const [part, url] of [["proverKey", c.prover], ["verifierKey", c.verifier], ["irSource", c.ir]]) {
        if (!up.wants.includes(part)) continue;
        const r = await fetch(url);
        if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
        const reader = r.body.getReader();
        const PIECE = 16 << 20;
        let buf = new Uint8Array(PIECE), fill = 0;
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          for (let at = 0; at < value.length; ) {
            const n = Math.min(PIECE - fill, value.length - at);
            buf.set(value.subarray(at, at + n), fill);
            fill += n; at += n;
            if (fill === PIECE) { await up.write(part, buf); buf = new Uint8Array(PIECE); fill = 0; }
          }
        }
        if (fill) await up.write(part, buf.subarray(0, fill));
      }
      keys[c.keyLocation] = await up.close();
    } else {
      keys[c.keyLocation] = { sha256: c.sha256, bytes: c.bytes, k: c.k };
    }
    report.ms.upload = (report.ms.upload ?? 0) + Math.round(performance.now() - t);
    report.keys.push({ k: c.k, how: "uploadKey", ms: Math.round(performance.now() - t), pooledAlready: !up });
    say("MARK", { what: "uploaded", atMs: since(), ms: Math.round(performance.now() - t) });
  }
  let last = null;
  for (let i = 0; i < job.runs; i++) {
    say("MARK", { what: `prove ${i}`, atMs: since() });
    t = performance.now();
    const run = { i, ok: false };
    try {
      const r = await prover.proveTransaction(tx, { keys });
      run.ok = true;
      Object.assign(run, { moduleMs: r.ms, len: r.len, digest: r.digest, memMiB: r.memMiB, peakMiB: r.peakMiB, proofStats: r.proofStats, gpu: r.gpu, suppliedKeys: r.suppliedKeys ?? null });
      last = r.bytes;
      // Every run's proven bytes go back for the ledger's check, not only the last.
      await fetch(`/result?i=${i}`, { method: "POST", body: r.bytes });
    } catch (err) {
      run.error = String(err?.message ?? err).slice(0, 2000);
      report.errors.push(run.error);
    }
    run.ms = Math.round(performance.now() - t);
    run.ring = { maxN: prover.caps.gpu?.ringMaxN, bytes: prover.caps.gpu?.ringBytes };
    say("MARK", { what: `proved ${i}`, atMs: since() });
    say("DONE", { i, ok: run.ok, ms: run.ms, moduleMs: run.moduleMs, proofs: run.proofStats?.map((p) => ({ k: p.k, ms: p.proveMs })), memMiB: run.memMiB, peakMiB: run.peakMiB, gpu: run.gpu && { msm: `${run.gpu.gpu}/${(run.gpu.gpu ?? 0) + (run.gpu.cpu ?? 0)}`, ntt: `${run.gpu.ntt_gpu}/${(run.gpu.ntt_gpu ?? 0) + (run.gpu.ntt_cpu ?? 0)}` }, error: run.error });
    report.runs.push(run);
    if (!run.ok) break;
  }
  report.capsAfter = JSON.parse(JSON.stringify(prover.caps));
  prover.close();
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
