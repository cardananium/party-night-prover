// THE THREADS GATE: the threaded module proves the same bytes as the native
// build, on 1 thread and on 4, and says how long each took.
//
//   node e2e/node/threads-gate.mjs [--wasm path] [--arms 1,4] [--runs 3] [--tx [fixture]] [--tx-max-pages 16384]
//
// Same claim as e2e/node/gate.mjs — the module proves through
// `pnp_conformance::proof_bytes`, the function the goldens were recorded
// through, and the digest is compared against
// `rust/crates/test/pnp-conformance/goldens/proofs.txt` read from disk — with one
// more variable: how many threads rayon has. A pool that changed a bit of the
// transcript would be a faster way of producing nothing.
//
// `--tx [fixture]` adds the TRANSACTION leg to every
// arm: the deployed artefacts copied out of the zk-params cache into a
// store of the arm's own, attached with their index slots, the deployed
// keys installed by the loader, and the fixture (`shielded-transfer` by
// default: zswap/spend k=15, two zswap/output k=14, dust/spend k=13)
// proved `--runs` times through `pnpw_prove_tx_seeded` at the seed
// `goldens/tx.txt` records — `pnp_tx::Prover` on the module's OpfsHost, the
// proofs one after another with the arm's rayon pool inside each — under
// `--tx-max-pages` (default 16384 = 1 GiB), the digest held against the
// golden on every arm and every run, the wall and the linear-memory peak
// printed per run and as mean / median / min–max per arm.
//
// Node's `worker_threads` play the part of Web Workers. The shape is the one
// the browser loader uses, deliberately: the main thread instantiates the
// module on a shared `WebAssembly.Memory`, `pnpw_threads_start(n)` builds the
// rayon pool, and each `pnpw_spawn` the pool makes starts a worker that
// instantiates the SAME module on the SAME memory, is given its own stack and
// TLS block, and enters rayon's main loop for good. `runThread` in
// packages/core/src/pnp-loader.mjs (@cardananium/prover-core) does the worker half in both hosts.
//
// Three roles in one file, chosen by how it was started:
//
//   * the DRIVER — no `--arm`: runs each arm as a child process (a global
//     rayon pool cannot be rebuilt with a different size, so one process is
//     one thread count), collects one JSON line per run, and prints the table;
//   * an ARM — `--arm N`: loads, starts N threads, proves `--runs` times;
//   * a THREAD — started by an arm through `worker_threads`: `runThread`.
//
// Wall time is `performance.now()` around the one `pnpw_prove` call, on a
// pool whose workers have all reported in first, so run 1 is a proof and not
// a proof plus worker start-up. Several runs per arm, all of them printed:
// a single number is not a measurement on this box (see web/README.md on
// idle %, which the driver samples and prints and does not otherwise judge).

import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync, execSync } from "node:child_process";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { performance } from "node:perf_hooks";
import { load, runThread, manifestFor, txBlobIds } from "../../packages/core/src/pnp-loader.mjs";
import { existsSync, copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { fileStore } from "../../packages/core/test/support/blob-store.mjs";
import { fixtureDir } from "../../packages/core/test/support/fixtures.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..");
const SELF = fileURLToPath(import.meta.url);
const GOLDENS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "goldens", "proofs.txt");
// The ledger 8 transactions are Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh).
const TX_FIXTURES = fixtureDir("conformance/tx");
const TX_GOLDENS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "goldens", "tx.txt");
const TX = process.argv.includes("--tx");
const TX_FIXTURE = (() => { const i = process.argv.indexOf("--tx"); const v = process.argv[i + 1]; return i >= 0 && v && !v.startsWith("--") ? v : "shielded-transfer"; })();
const TX_MAX_PAGES = Number(arg("--tx-max-pages", "16384"));

function txGolden(name) {
  if (!existsSync(TX_GOLDENS)) return null;
  for (const line of readFileSync(TX_GOLDENS, "utf8").split("\n")) {
    if (!line.trim() || line.startsWith("#")) continue;
    const [n, seed, proofs, sha] = line.trim().split(/\s+/);
    if (n === name) return { seed: Number(seed), proofs: Number(proofs), sha };
  }
  return null;
}

// The proof every arm makes: witness 24, seed 7, k = 13 — the first golden
// line, the one the browser gate and the extension harness both assert.
const WITNESS = 24;
const SEED = 7;
const K = 13;

function arg(name, dflt) {
  const i = process.argv.indexOf(name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : dflt;
}

function golden() {
  for (const line of readFileSync(GOLDENS, "utf8").split("\n")) {
    if (!line.trim() || line.startsWith("#")) continue;
    const [w, seed, hash] = line.trim().split(/\s+/);
    if (Number(w) === WITNESS && Number(seed) === SEED) return hash;
  }
  throw new Error(`no golden for witness ${WITNESS} seed ${SEED} in ${GOLDENS}`);
}

// ---------------------------------------------------------------------------
// A thread
// ---------------------------------------------------------------------------
if (!isMainThread) {
  const msg = workerData;
  // A module that could not be cloned into this thread is compiled again
  // from the file; the memory always clones, because it is shared.
  if (!(msg.module instanceof WebAssembly.Module)) {
    msg.module = await WebAssembly.compile(readFileSync(msg.wasm));
  }
  await runThread(msg, { onReady: () => parentPort.postMessage("ready") });
  // Not reached: runThread returns only when the pool is torn down.
}

// ---------------------------------------------------------------------------
// An arm
// ---------------------------------------------------------------------------
else if (process.argv.includes("--arm")) {
  const threads = Number(arg("--arm", "1"));
  const runs = Number(arg("--runs", "3"));
  const wasm = arg("--wasm", join(ROOT, "web", "out", "pnp_wasm_threads_stand.wasm"));
  const say = (o) => process.stdout.write(JSON.stringify(o) + "\n");

  let ready = 0;
  const workers = [];
  const spawn = (msg) => {
    let w;
    try {
      w = new Worker(SELF, { workerData: { ...msg, wasm } });
    } catch (e) {
      // Some engines refuse to clone a `WebAssembly.Module`; the memory is
      // never the problem. The thread recompiles from the path instead.
      w = new Worker(SELF, { workerData: { ...msg, module: null, wasm } });
    }
    w.on("message", (m) => {
      if (m === "ready") ready++;
    });
    w.on("error", (e) => say({ threads, error: `worker: ${e.message}` }));
    // The worker blocks in rayon's main loop for ever; it must not keep this
    // process alive once the arm is done.
    w.unref();
    workers.push(w);
  };

  // With `--tx` the one instance also carries the transaction leg: a
  // store of its own (the artefacts, the index slots, the scratch) under
  // `--tx-max-pages`; rayon's global pool is one per memory, so the
  // transaction runs on this arm's pool, not a second instance.
  const txStore = TX ? fileStore(mkdtempSync(join(tmpdir(), "pnp-threads-tx-"))) : null;
  const pnp = await load(readFileSync(wasm), txStore, null, TX ? { spawn, maxPages: TX_MAX_PAGES } : { spawn });
  say({
    threads,
    abi: pnp.e.pnpw_abi_version(),
    atomics: pnp.builtWithAtomics(),
    shared: pnp.sharedMemory(),
    selftest: pnp.selfTest(),
    seal: pnp.sealSelfTest(),
  });
  // A module with the simd128 scratch cipher must reproduce the reference
  // cipher's bytes: a proof would not notice (it opens what it sealed).
  if (pnp.sealSelfTest() !== null && pnp.sealSelfTest() !== 0) {
    say({ threads, error: `pnpw_seal_selftest failed at round ${pnp.sealSelfTest() - 1}` });
    process.exit(2);
  }
  pnp.journalAttachMemory();

  const rc = pnp.threadsStart(threads);
  if (rc !== threads) {
    say({ threads, error: `pnpw_threads_start(${threads}) returned ${rc}` });
    process.exit(2);
  }
  // Every worker up before the clock starts. A worker that has not
  // instantiated yet is a thread the first run would be measured without.
  const want = threads - 1;
  const t0 = performance.now();
  while (ready < want && performance.now() - t0 < 30000) {
    await new Promise((r) => setTimeout(r, 10));
  }
  if (ready < want) {
    say({ threads, error: `${ready} of ${want} workers reported ready within 30 s` });
    process.exit(3);
  }
  say({ threads, pool: pnp.threads(), workersReady: ready, startupMs: Math.round(performance.now() - t0) });

  for (let run = 1; run <= runs; run++) {
    const before = pnp.memMiB();
    const t = performance.now();
    // The resident prover, as this gate always measured it (a store attached
    // for the transaction leg would otherwise route `prove` to the paged prover).
    const r = pnp.prove({ witnessBytes: WITNESS, seed: SEED, tx: 1, step: run - 1, k: K, ...(TX ? { proverKind: "resident" } : {}) });
    const ms = performance.now() - t;
    say({ threads, run, ms: Math.round(ms * 10) / 10, len: r.len, digest: r.digest, memBefore: before, memAfter: r.peakMiB });
  }

  // The transaction leg on the same instance and pool.
  if (TX) {
    const cache = process.env.MIDNIGHT_PP ?? join(homedir(), ".cache", "midnight", "zk-params");
    const store = txStore;
    const manifest = manifestFor("testnet-02");
    const blobs = txBlobIds(manifest);
    let copied = 0;
    for (const [path, id] of Object.entries(blobs.ids)) {
      const src = join(cache, path);
      if (!existsSync(src)) continue;
      copyFileSync(src, store.path(id));
      copied++;
    }
    if (copied !== Object.keys(blobs.ids).length) {
      say({ threads, error: `tx: ${copied} of ${Object.keys(blobs.ids).length} deployed artefacts in ${cache} (./ci/fetch-artefacts.sh)` });
      process.exit(4);
    }
    const tx = pnp;
    // The goldens are ledger 8's: the epoch is named, as the network is (an instance starts on 9).
    tx.setLedgerVersion(8);
    const attached = tx.attachTxKeys({ keys: blobs.keys, srs: blobs.srs, indexes: blobs.indexes, threads });
    for (const location of Object.keys(blobs.keys)) {
      const t0 = performance.now();
      const r = tx.installDeployedKey({ location });
      say({ threads, txInstall: location, k: r.k, indexMiB: Math.round(r.indexBytes / 1048576 * 10) / 10, ms: Math.round(performance.now() - t0), reopened: r.reopened });
      tx.keyRelease(r.handle);
    }
    const unproven = new Uint8Array(readFileSync(join(TX_FIXTURES, `${TX_FIXTURE}.unproven`)));
    const golden = txGolden(TX_FIXTURE);
    const check = tx.checkTransaction({ tx: unproven });
    say({ threads, txFixture: TX_FIXTURE, proofs: check.proofs, kMin: check.kMin, kMax: check.kMax, pool: tx.threads(), totalMiB: Math.round(attached.totalBytes / 1048576) });
    for (let run = 1; run <= runs; run++) {
      const before = tx.memMiB();
      const pagesBefore = tx.memPages();
      let events = 0;
      const t = performance.now();
      const r = tx.proveTransaction({ tx: unproven, seed: golden?.seed ?? 42, onEvent: (e) => { if (e.kind === 9) events++; } });
      const ms = performance.now() - t;
      say({ threads, txRun: run, ms: Math.round(ms * 10) / 10, len: r.len, digest: r.digest, events, memBefore: before, memAfter: tx.memMiB(), pagesBefore, pagesAfter: tx.memPages(), golden: golden?.sha ?? null });
    }
    store.close();
    rmSync(store.dir, { recursive: true, force: true });
  }
  process.exit(0);
}

// ---------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------
else {
  const arms = arg("--arms", "1,4").split(",").map(Number);
  const runs = Number(arg("--runs", "3"));
  const wasm = arg("--wasm", join(ROOT, "web", "out", "pnp_wasm_threads_stand.wasm"));
  const want = golden();

  const idle = () => {
    // The repo's rule: quote idle % around any timing. macOS only; elsewhere
    // this prints nothing rather than a guess.
    try {
      const out = execSync("top -l 2 -n 0 -s 1", { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
      const m = [...out.matchAll(/CPU usage:.*?([\d.]+)% idle/g)];
      return m.length ? `${m[m.length - 1][1]}% idle` : null;
    } catch {
      return null;
    }
  };

  const bytes = readFileSync(wasm);
// The gate proves the golden circuit, which only a stand build carries: the module a
// wallet loads (`pnp_wasm*.wasm`) has no `pnpw_prove`, and says so here, not in a stack.
if (!WebAssembly.Module.exports(new WebAssembly.Module(bytes)).some((e) => e.name === "pnpw_prove")) {
  console.error(`error: ${wasm} is a product module: it has no golden prover (pnpw_prove). Build the stand module (scripts/build-wasm.sh stand-threads) and name it with --wasm.`);
  process.exit(2);
}
  console.log(`module   ${wasm}`);
  console.log(`         ${(bytes.length / 1048576).toFixed(2)} MiB`);
  console.log(`goldens  ${GOLDENS}`);
  console.log(`golden   witness ${WITNESS} seed ${SEED} -> ${want}`);
  console.log(`runs     ${runs} per arm, arms ${arms.join(",")} threads`);
  const txWant = TX ? txGolden(TX_FIXTURE) : null;
  if (TX) console.log(`tx       ${TX_FIXTURE} at seed ${txWant?.seed ?? 42} under ${TX_MAX_PAGES} pages -> ${txWant?.sha ?? "(no golden in the tree)"}`);
  console.log();

  let failures = 0;
  const ok = (cond, msg) => {
    console.log(`${cond ? "  ok  " : "  FAIL"}  ${msg}`);
    if (!cond) failures++;
  };
  const stats = (xs) => {
    const s = [...xs].sort((a, b) => a - b);
    const mean = s.reduce((a, b) => a + b, 0) / s.length;
    const median = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
    return { mean, median, min: s[0], max: s[s.length - 1] };
  };

  const summary = [];
  const txSummary = [];
  for (const n of arms) {
    const before = idle();
    const child = spawnSync(process.execPath, [SELF, "--arm", String(n), "--runs", String(runs), "--wasm", wasm, ...(TX ? ["--tx", TX_FIXTURE, "--tx-max-pages", String(TX_MAX_PAGES)] : [])], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "inherit"],
      maxBuffer: 1 << 24,
    });
    const after = idle();
    const lines = (child.stdout ?? "")
      .split("\n")
      .filter((l) => l.trim())
      .map((l) => {
        try {
          return JSON.parse(l);
        } catch {
          return { raw: l };
        }
      });
    const head = lines.find((l) => "abi" in l);
    const pool = lines.find((l) => "pool" in l);
    const runsOut = lines.filter((l) => "run" in l);
    const errors = lines.filter((l) => l.error || l.raw);

    console.log(`== ${n} thread${n === 1 ? "" : "s"}   (idle before ${before ?? "n/a"}, after ${after ?? "n/a"})`);
    if (head) console.log(`   abi ${head.abi}  atomics ${head.atomics}  shared memory ${head.shared}  selftest ${head.selftest}  seal cipher ${head.seal === null ? "reference" : head.seal === 0 ? "simd128 ok" : "simd128 FAILED"}`);
    if (pool) console.log(`   pool ${pool.pool} threads, ${pool.workersReady} worker(s) ready in ${pool.startupMs} ms`);
    for (const e of errors) console.log(`   ${e.error ?? e.raw}`);
    ok(child.status === 0, `arm ${n}: process exited ${child.status}${child.signal ? ` (${child.signal})` : ""}`);
    ok(head?.atomics === true && head?.shared === true, `arm ${n}: a threads build on a shared memory`);
    ok(pool?.pool === n, `arm ${n}: rayon reports ${pool?.pool ?? "?"} threads`);
    ok(runsOut.length === runs, `arm ${n}: ${runsOut.length} of ${runs} runs completed`);
    for (const r of runsOut) {
      console.log(`   run ${r.run}  ${String(r.ms.toFixed(1)).padStart(9)} ms  ${r.len} bytes  mem ${r.memBefore.toFixed(1)} -> ${r.memAfter.toFixed(1)} MiB  ${r.digest === want ? "IDENTICAL" : "*** " + r.digest + " ***"}`);
      ok(r.digest === want, `arm ${n} run ${r.run}: browser bytes == native bytes`);
    }
    if (runsOut.length) {
      const s = stats(runsOut.map((r) => r.ms));
      console.log(`   wall ms  mean ${s.mean.toFixed(0)}  median ${s.median.toFixed(0)}  min ${s.min.toFixed(0)}  max ${s.max.toFixed(0)}`);
      summary.push({ n, ...s });
    }
    if (TX) {
      const installs = lines.filter((l) => "txInstall" in l);
      const fixture = lines.find((l) => "txFixture" in l);
      const txRuns = lines.filter((l) => "txRun" in l);
      for (const i of installs) console.log(`   tx index ${i.txInstall}: k=${i.k}, ${i.indexMiB} MiB, ${i.reopened ? "reopened" : "installed"} in ${i.ms} ms`);
      if (fixture) console.log(`   tx ${fixture.txFixture}: ${fixture.proofs} proofs, k ${fixture.kMin}..${fixture.kMax}, pool ${fixture.pool}, memory budget ${fixture.totalMiB} MiB`);
      ok(fixture?.pool === n, `arm ${n} tx: the transaction instance runs on the arm's ${n}-thread pool (${fixture?.pool ?? "?"})`);
      ok(txRuns.length === runs, `arm ${n} tx: ${txRuns.length} of ${runs} transaction runs completed`);
      for (const r of txRuns) {
        const same = txWant ? r.digest === txWant.sha : null;
        console.log(`   tx run ${r.txRun}  ${String(r.ms.toFixed(1)).padStart(9)} ms  ${r.len} bytes  mem ${r.memBefore.toFixed(1)} -> ${r.memAfter.toFixed(1)} MiB (${r.pagesAfter} pages)  ${r.events} tx_proof events  ${same === null ? r.digest : same ? "IDENTICAL" : "*** " + r.digest + " ***"}`);
        if (txWant) ok(same, `arm ${n} tx run ${r.txRun}: browser bytes == golden bytes`);
        ok(r.events === (fixture?.proofs ?? -1) + 1, `arm ${n} tx run ${r.txRun}: the channel saw the plan and every proof (${r.events})`);
        ok(r.pagesAfter <= TX_MAX_PAGES, `arm ${n} tx run ${r.txRun}: linear memory under the ceiling (${r.pagesAfter} <= ${TX_MAX_PAGES} pages)`);
      }
      if (txRuns.length) {
        const s = stats(txRuns.map((r) => r.ms));
        const peak = Math.max(...txRuns.map((r) => r.memAfter));
        console.log(`   tx wall ms  mean ${s.mean.toFixed(0)}  median ${s.median.toFixed(0)}  min ${s.min.toFixed(0)}  max ${s.max.toFixed(0)}  linear-memory peak ${peak.toFixed(1)} MiB`);
        txSummary.push({ n, ...s, peak });
      }
    }
    console.log();
  }

  if (summary.length >= 2) {
    const base = summary[0];
    console.log("threads   median ms   mean ms   min..max ms   speed-up (median, vs first arm)");
    for (const s of summary) {
      console.log(
        `${String(s.n).padStart(7)}   ${s.median.toFixed(0).padStart(9)}   ${s.mean.toFixed(0).padStart(7)}   ${s.min.toFixed(0)}..${s.max.toFixed(0)}`.padEnd(52) +
          `${(base.median / s.median).toFixed(2)}x`
      );
    }
    console.log();
  }
  if (txSummary.length >= 1) {
    const base = txSummary[0];
    console.log(`tx ${TX_FIXTURE}: threads   median ms   mean ms   min..max ms   peak MiB   speed-up (median, vs first arm)`);
    for (const s of txSummary) {
      console.log(
        `${String(s.n).padStart(7)}   ${s.median.toFixed(0).padStart(9)}   ${s.mean.toFixed(0).padStart(7)}   ${s.min.toFixed(0)}..${s.max.toFixed(0)}`.padEnd(52) +
          `${s.peak.toFixed(1).padStart(8)}   ${(base.median / s.median).toFixed(2)}x`
      );
    }
    console.log();
  }
  console.log(failures === 0 ? "THREADS GATE PASSED" : `THREADS GATE FAILED (${failures})`);
  process.exit(failures === 0 ? 0 : 1);
}
