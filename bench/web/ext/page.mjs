// This library's extension arm: an extension page (cross-origin isolated by the
// manifest's COOP/COEP keys) proving through `@cardananium/prover-chrome`'s
// `PnpClient`, which hosts `@cardananium/prover-web`'s prover in an offscreen
// document. The job, the transaction and the keys come from the driver's server
// (`config.json`, written by `../run-web.mjs`, names it); a contract call's key
// goes in as bytes through the client, which frames it into the extension's
// messages.
import { PnpClient } from "./pnp/chrome/client.js";

const T0 = performance.now();
const since = () => Math.round(performance.now() - T0);
const say = (tag, v) => console.log(`BENCH-${tag} ${typeof v === "string" ? v : JSON.stringify(v)}`);
const report = { arm: "ours-ext", ok: false, ms: {}, caps: null, runs: [], errors: [] };
const config = await (await fetch(chrome.runtime.getURL("config.json"))).json();
const server = config.server;
const bytesOf = async (url) => {
  const r = await fetch(new URL(url, server));
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
};
try {
  const job = await (await fetch(new URL("/job.json", server))).json();
  report.job = { label: job.label, runs: job.runs, input: job.input, options: job.options };
  report.page = { crossOriginIsolated, hardwareConcurrency: navigator.hardwareConcurrency, deviceMemory: navigator.deviceMemory ?? null, userAgent: navigator.userAgent };
  const client = new PnpClient({ offscreenUrl: "pnp/chrome/offscreen.html", prover: { network: "ledger-9", source: new URL("/mirror", server).href, ...(job.options ?? {}) } });
  say("MARK", { what: "create", atMs: since() });
  let t = performance.now();
  report.caps = await client.caps();
  report.ms.create = Math.round(performance.now() - t);
  say("CAPS", { ms: report.ms.create, threads: report.caps.threads, gpu: { installed: report.caps.gpu?.installed, reason: report.caps.gpu?.reason } });
  t = performance.now();
  if (job.srsPaths?.length) await client.fetchArtefacts({ paths: job.srsPaths });
  report.ms.fetchSrs = Math.round(performance.now() - t);
  const tx = await bytesOf("/tx.unproven.bin");
  const keys = {};
  for (const c of job.calls) keys[c.keyLocation] = { proverKey: await bytesOf(c.prover), verifierKey: await bytesOf(c.verifier), irSource: await bytesOf(c.ir) };
  let last = null;
  for (let i = 0; i < job.runs; i++) {
    say("MARK", { what: `prove ${i}`, atMs: since() });
    t = performance.now();
    const run = { i, ok: false };
    try {
      const r = await client.proveTransaction(tx, Object.keys(keys).length ? { keys } : {});
      run.ok = true;
      Object.assign(run, { moduleMs: r.ms, len: r.len, digest: r.digest, memMiB: r.memMiB, peakMiB: r.peakMiB, proofStats: r.proofStats ?? null, gpu: r.gpu ?? null });
      last = r.bytes;
      await fetch(new URL(`/result?i=${i}`, server), { method: "POST", body: r.bytes });
    } catch (err) {
      run.error = String(err?.message ?? err).slice(0, 2000);
      report.errors.push(run.error);
    }
    run.ms = Math.round(performance.now() - t);
    say("MARK", { what: `proved ${i}`, atMs: since() });
    say("DONE", { i, ok: run.ok, ms: run.ms, moduleMs: run.moduleMs, proofs: run.proofStats?.map((p) => ({ k: p.k, ms: p.proveMs })), memMiB: run.memMiB, peakMiB: run.peakMiB, error: run.error });
    report.runs.push(run);
    if (!run.ok) break;
  }
  await client.close();
  if (last) await fetch(new URL("/result", server), { method: "POST", body: last });
  report.ok = report.runs.length > 0 && report.runs.every((r) => r.ok);
} catch (err) {
  report.errors.push(String(err?.stack ?? err));
  say("ERROR", String(err?.stack ?? err));
}
report.ms.page = since();
await fetch(new URL("/report", server), { method: "POST", body: JSON.stringify(report) });
say("REPORT", { ok: report.ok });
