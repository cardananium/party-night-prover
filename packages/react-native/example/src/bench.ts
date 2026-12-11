/**
 * The comparison benchmark's phone arm (`bench/android/run-rn.mjs` on the Mac drives it):
 * what a wallet built on the package does with a dApp's large contract call. The app is
 * built with `tools/generate.mjs --bench <server>`; on launch it reads `<server>/job.json`
 * (the inputs, their `k`, how many runs), then:
 *
 *   1. `Prover.create({ network: 'ledger-9', source: <server>/mirror })` at the package's
 *      defaults (the device's own memory budget, the profile's threads, `gpu: 'auto'`);
 *   2. per input: `prover.fetchSrs(k)` from the same mirror, the unproven transaction and
 *      the dApp's prover key, verifier key and IR fetched over HTTP as bytes, as a dApp
 *      hands them over, then `proveTransaction(tx, { keys })` `runs` times;
 *   3. every run's outcome (wall, length, the error's code and text) to `POST <server>/run`
 *      and every proven transaction to `POST <server>/result`, where the Mac reads it back
 *      with the ledger's deserializer and samples the app's memory (`dumpsys meminfo`).
 *
 * Every step is also a `PNP-BENCH …` line in the log (logcat), so a run that dies takes its
 * last step with it.
 */
import { NativeModules, Platform } from 'react-native';
import { Prover, SCRATCH_SUBDIR, appDirs, availableMemory, gpuStatus } from '@cardananium/prover-react-native';
import { CONFIG } from './generated/config';

type Log = (line: string) => void;
type Download = { route: string; name: string; size: number };
type Input = { name: string; k: number; runs: number; tx: string; keyLocation?: string; prover?: string; verifier?: string; ir?: string; keyFiles?: { proverKey: Download; verifierKey: Download; irSource: Download } };
const BenchFiles = NativeModules.BenchFiles as { download(url: string, name: string, size: number): Promise<string> };
type Job = { label: string; runs: number; inputs: Input[]; totalBytes?: number };

const errorText = (e: unknown): { code?: number; text: string } => {
  const err = e as { code?: number; message?: string; detail?: string };
  return { code: typeof err?.code === 'number' ? err.code : undefined, text: `${err?.message ?? String(e)}${err?.detail ? ` (${err.detail})` : ''}`.slice(0, 1000) };
};

// In pieces of 8 MiB with Range: React Native's networking fails a single response of tens
// of megabytes ("Network request failed"), where pieces of this size go through.
const PIECE = 8 << 20;
async function bytesOf(url: string): Promise<Uint8Array> {
  let out: Uint8Array | null = null;
  let total = Infinity;
  for (let at = 0; at < total; at += PIECE) {
    const res = await fetch(url, { headers: { range: `bytes=${at}-${at + PIECE - 1}` } });
    if (!(res.ok || res.status === 206)) throw new Error(`${url}: HTTP ${res.status}`);
    const piece = new Uint8Array(await res.arrayBuffer());
    if (res.status === 200) return piece; // the server sent the whole file
    if (!out) {
      total = Number(/\/(\d+)$/.exec(res.headers.get('content-range') ?? '')?.[1] ?? piece.length);
      out = new Uint8Array(total);
    }
    out.set(piece, at);
  }
  return out ?? new Uint8Array(0);
}

export async function runBench(log: Log): Promise<boolean> {
  const server = String((CONFIG as unknown as { bench: string }).bench);
  const post = async (route: string, body: unknown): Promise<void> => {
    try {
      await fetch(`${server}${route}`, { method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: body instanceof Uint8Array ? (body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength) as ArrayBuffer) : JSON.stringify(body) });
    } catch (e) {
      log(`PNP-BENCH post ${route} failed: ${errorText(e).text}`);
    }
  };
  const say = (what: string, v: Record<string, unknown> = {}): void => log(`PNP-BENCH ${JSON.stringify({ what, atMs: Date.now(), ...v })}`);
  let ok = true;
  try {
    const job = (await (await fetch(`${server}/job.json`)).json()) as Job;
    say('job', { label: job.label, inputs: job.inputs.map((i) => `${i.name}(k=${i.k})`), os: Platform.OS, version: Platform.Version, availableMemory: availableMemory() });
    await post('/mark', { what: 'create' });
    let t = Date.now();
    // The package's defaults, or a smaller memory budget when the job names one (`totalBytes`).
    // The scratch directory is named (the package's own default, `pnp-scratch` under the
    // app's cache directory): a key given as files keeps its index and digest record there.
    const dirs = appDirs();
    if (!dirs) throw new Error('the directories module is not registered: no scratch directory for the key files');
    const scratchDir = `${dirs.cacheDir.replace(/\/$/, '')}/${SCRATCH_SUBDIR}`;
    const prover = await Prover.create({ network: 'ledger-9', source: `${server}/mirror`, scratchDir, ...(job.totalBytes ? { totalBytes: job.totalBytes } : {}) });
    const gpu = gpuStatus();
    say('created', { ms: Date.now() - t, gpu, totalBytes: job.totalBytes ?? null, scratchDir: prover.scratchDir });
    await post('/created', { ms: Date.now() - t, memoryBudgetBytes: gpu.totalBytes, threads: gpu.threads, gpu: { backend: gpu.backend, reason: gpu.reason }, askedTotalBytes: job.totalBytes ?? null, availableMemory: availableMemory(), scratchDir: prover.scratchDir });
    for (const input of job.inputs) {
      try {
        t = Date.now();
        await prover.fetchSrs(input.k);
        const tx = await bytesOf(`${server}${input.tx}`);
        // The dApp's key as files: downloaded natively into the app's files directory (as a
        // wallet stores a key it fetched) and handed to the package by path, so it never
        // crosses JavaScript; or as bytes fetched over HTTP.
        let keys: Record<string, unknown> = {};
        if (input.keyLocation && input.keyFiles) {
          const f = input.keyFiles;
          const at = async (d: Download) => BenchFiles.download(`${server}${d.route}`, d.name, d.size);
          keys = { [input.keyLocation]: { proverKey: await at(f.proverKey), verifierKey: await at(f.verifierKey), irSource: await at(f.irSource) } };
        } else if (input.keyLocation) {
          keys = { [input.keyLocation]: { proverKey: await bytesOf(`${server}${input.prover}`), verifierKey: await bytesOf(`${server}${input.verifier}`), irSource: await bytesOf(`${server}${input.ir}`) } };
        }
        say('inputs', { input: input.name, ms: Date.now() - t, keyForm: input.keyFiles ? 'files' : 'bytes' });
        for (let i = 0; i < (input.runs ?? job.runs); i++) {
          await post('/mark', { what: `prove ${input.name} ${i}` });
          t = Date.now();
          try {
            const proven = await prover.proveTransaction(tx, { keys: keys as never });
            const ms = Date.now() - t;
            await post(`/result?input=${encodeURIComponent(input.name)}&i=${i}`, proven);
            await post('/run', { input: input.name, k: input.k, i, ok: true, ms, len: proven.length, gpu: gpuStatus(), availableMemory: availableMemory() });
            say('proved', { input: input.name, i, ms, len: proven.length });
          } catch (e) {
            ok = false;
            const err = errorText(e);
            await post('/run', { input: input.name, k: input.k, i, ok: false, ms: Date.now() - t, error: err.text, code: err.code, lastError: prover.lastError?.() ?? null });
            say('failed', { input: input.name, i, ms: Date.now() - t, ...err });
            break;
          } finally {
            await post('/mark', { what: `proved ${input.name} ${i}` });
          }
        }
      } catch (e) {
        ok = false;
        const err = errorText(e);
        await post('/run', { input: input.name, k: input.k, i: -1, ok: false, ms: Date.now() - t, error: `before proving: ${err.text}`, code: err.code });
        say('failed', { input: input.name, stage: 'inputs', ...err });
      }
    }
    prover.release();
  } catch (e) {
    ok = false;
    say('error', errorText(e));
  }
  await post('/done', { ok });
  say('done', { ok });
  return ok;
}
