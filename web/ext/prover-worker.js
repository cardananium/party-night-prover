// The dedicated worker: the only context in an MV3 extension where a proof can
// both RUN and REACH A DURABLE STORE.
//
// Everything below happens inside one synchronous wasm call during which the
// event loop never turns, so every store operation must be synchronous. In a
// browser exactly one is: an OPFS `FileSystemSyncAccessHandle`, and only here.
//
// The handle is opened UP FRONT, before proving starts, because
// `createSyncAccessHandle()` is itself asynchronous — only its use is
// synchronous. A proof cannot open its own journal mid-run.

import { load, startThreadPool, announceCancelCell, PnpCancelledError, POOL, manifestFor, txBlobIds, deployedSet } from "./pnp-loader.mjs";

const say = (s) => postMessage(s);
const T0 = Date.now();

// ---------------------------------------------------------------------------
// Cancel (module ABI 6 and later). Two ways in, because a blocked worker reads
// no message:
//
//   * the page stores into the cell this worker announces right after
//     `load` (`{pnpCancelCell: SharedArrayBuffer | null}`, and again with
//     `pnpThreadsReady`) — `Atomics.store(cell, 0, 1)`, what
//     `ProverCancel.cancel()` does — and the proof stops at its next
//     checkpoint, wherever this worker is blocked;
//   * `{pnpCancel: true}` posted to this worker lands only when its queue
//     turns (between legs, or during an async setup); it sets the cell if
//     there is one and a local flag either way, and the next leg is skipped.
//
// A cancelled proof condemns the wasm instance (no unwinding on wasm32): the
// run reports `reason: "cancelled"`, closes the OPFS handles itself, and the
// page starts a fresh worker for the next job. Without a cell the page's only
// cancel is `terminate()`, and the browser closes the handles.
// ---------------------------------------------------------------------------
let cancelRequested = false;
let pnpForCancel = null;
const cancelled = () => cancelRequested || (pnpForCancel ? pnpForCancel.cancelRequested() : false);

// ---------------------------------------------------------------------------
// The synchronous store: a POOL of sync access handles, opened before the
// proof. One id per file — the journal, the key file, the key index, an SRS,
// the scratch — because `createSyncAccessHandle()` is asynchronous and a
// running proof cannot open anything.
//
// `readInto`/`writeFrom` hand the handle a view over the module's linear
// memory: `FileSystemSyncAccessHandle.read/write` take any ArrayBufferView,
// shared memory included (measured on Chrome 152), so a 128 MiB block read
// costs no JavaScript allocation and no second copy.
// ---------------------------------------------------------------------------
async function opfsStore(names) {
  const root = await navigator.storage.getDirectory();
  const handles = new Map();
  for (const [id, name] of names) {
    const fh = await root.getFileHandle(name, { create: true });
    handles.set(id, await fh.createSyncAccessHandle());
  }
  return {
    readInto(id, off, view) {
      return handles.get(id).read(view, { at: off });
    },
    writeFrom(id, off, view) {
      return handles.get(id).write(view, { at: off });
    },
    // The barrier the journal's whole claim rests on. What it guarantees is a
    // property of the host, not of the spec — the spec does not pin it down.
    flush(id) {
      handles.get(id).flush();
    },
    size(id) {
      return handles.get(id).getSize();
    },
    truncate(id, len) {
      handles.get(id).truncate(len);
    },
    close() {
      for (const h of handles.values()) h.close();
    },
  };
}

// ---------------------------------------------------------------------------
// The transaction leg: a SECOND job of this worker script, started by the
// offscreen document with `{wasm, tx}` after the goldens run — the host module
// again (it carries the transaction; there is no separate transaction module)
// in its own instance under its own OPFS pool, `pnp_tx::Prover` on the
// module's OpfsHost inside it. The built-in keys and SRS files are fetched
// into OPFS blobs (`fetchArtefacts`, resumable, digest-pinned; nothing is
// fetched twice across runs) and attached; every fixture the offscreen names
// is walked (`checkTransaction` — the walk the fixture's `.walk` pins, in the
// report), estimated, and proved through `proveTransaction` at the goldens'
// seed with the progress channel watched; the digest is held against
// `tx/goldens.txt` as `gate.mjs --tx` holds it. A cancel lands between the
// proofs, as everywhere.
// ---------------------------------------------------------------------------
async function runTxLeg({ wasm, tx }) {
  const { network = "testnet-02", source, fixtures, goldens, names = [], seed = 42, maxPages = 16384 } = tx;
  let store;
  let result;
  try {
    say(`## TRANSACTION LEG: the deployed ledger's Transaction::prove inside the module, under ${maxPages} pages`);
    const manifest = manifestFor(network);
    const blobs = txBlobIds(manifest);
    const names_ = [[POOL.journal, "pnp-tx-journal.bin"], [POOL.scratch, "pnp-tx-scratch.bin"]];
    for (const [path, id] of Object.entries(blobs.ids)) names_.push([id, `pnp-tx-${path.replace(/\//g, "_")}.bin`]);
    // One slot per proving location for the deployed key's index —
    // installed once, reopened on every later load, out of linear memory.
    for (const [location, id] of Object.entries(blobs.indexes)) names_.push([id, `pnp-tx-${location.replace(/\//g, "_")}.index.bin`]);
    store = await opfsStore(names_);
    say(`[+${Date.now() - T0}ms] OPFS pool open: ${names_.length} handles (journal, scratch, ${Object.keys(blobs.ids).length} artefacts, ${Object.keys(blobs.indexes).length} index slots)`);
    const bytes = await (await fetch(wasm)).arrayBuffer();
    const pnp = await load(new Uint8Array(bytes), store, null, { maxPages });
    pnpForCancel = pnp;
    announceCancelCell(pnp);
    say(`[+${Date.now() - T0}ms] transaction module loaded, ${(bytes.byteLength / 1048576).toFixed(2)} MiB, ABI ${pnp.abi}`);
    if (typeof pnp.e.pnpw_prove_tx !== "function") throw new Error("the module has no transaction prover (build the stand module with scripts/build-wasm.sh stand)");
    // The epoch follows the network (the fixtures and goldens are ledger 8's, testnet-02).
    pnp.setLedgerVersion(manifest.ledger === "9" ? 9 : 8);
    pnp.journalAttach(POOL.journal);
    // The artefacts: fetched once into OPFS (resumed, verified by the pin), then attached.
    const t0 = Date.now();
    const records = await pnp.fetchArtefacts({ network, source, ids: blobs.ids, paths: deployedSet(manifest), signal: undefined,
      onProgress: ({ path, done, total }) => { if (done === total) say(`  ${path}: ${(total / 1048576).toFixed(2)} MiB`); } });
    say(`[+${Date.now() - T0}ms] ${records.length} artefacts in OPFS in ${Date.now() - t0} ms (${records.filter((r) => r.state === "present").length} already present, ${records.filter((r) => r.state === "fetched").length} fetched, ${records.filter((r) => r.state === "resumed").length} resumed)`);
    const attached = pnp.attachTxKeys({ keys: blobs.keys, srs: blobs.srs, indexes: blobs.indexes, threads: 1 });
    say(`attached ${attached.locations} locations, ${attached.srs} SRS files, ${attached.indexes} index slots; memory budget ${(attached.totalBytes / 1048576).toFixed(0)} MiB`);
    for (const location of Object.keys(blobs.keys)) {
      const t1 = Date.now();
      const r = pnp.installDeployedKey({ location });
      say(`  ${location}: key index ${r.reopened ? "reopened" : "installed"} in slot ${r.slot} (k=${r.k}, ${(r.indexBytes / 1048576).toFixed(1)} MiB) in ${Date.now() - t1} ms`);
      pnp.keyRelease(r.handle);
    }
    const want = new Map();
    if (goldens) {
      const text = await (await fetch(goldens)).text();
      for (const line of text.split("\n")) {
        if (!line.trim() || line.startsWith("#")) continue;
        const [name, s, proofs, sha] = line.trim().split(/\s+/);
        want.set(name, { seed: Number(s), proofs: Number(proofs), sha });
      }
    }
    const legs = [];
    let failures = 0;
    for (const name of names) {
      if (cancelled()) { say(`## ${name}: cancelled before it started`); result = { ok: false, reason: "cancelled" }; break; }
      const unproven = new Uint8Array(await (await fetch(`${fixtures}/${name}.unproven`)).arrayBuffer());
      let check;
      try {
        check = pnp.checkTransaction({ tx: unproven });
      } catch (err) {
        say(`## ${name}: checkTransaction refused: ${err.message}`);
        legs.push({ name, skipped: String(err.message) });
        continue;
      }
      say(`## ${name}: ${check.proofs} proofs, k ${check.kMin}..${check.kMax}; walk ${check.walk.map((w) => w.location).join(" ") || "(none)"}`);
      const est = pnp.estimateTransaction({ tx: unproven, maxPages, threads: 1 });
      say(`  estimate ${est.wallMs} ms [${est.wallMsLo}, ${est.wallMsHi}], concurrency ${est.concurrency}, peak ${(est.peakBytes / 1048576).toFixed(0)} MiB of ${(est.totalBytes / 1048576).toFixed(0)}`);
      const golden = want.get(name);
      let events = 0;
      const before = pnp.memMiB();
      let r;
      try {
        r = pnp.proveTransaction({ tx: unproven, seed: golden?.seed ?? seed, onEvent: (e) => { if (e.kind === 9) events++; } });
      } catch (err) {
        if (err instanceof PnpCancelledError) { say(`## ${name}: CANCELLED at a checkpoint after ${err.elapsedMs} ms; the instance is condemned`); result = { ok: false, reason: err.reason, cancel: { leg: name, elapsedMs: err.elapsedMs ?? null } }; break; }
        throw err;
      }
      say(`  ${r.len} bytes in ${r.ms} ms, mem ${before.toFixed(2)} -> ${pnp.memMiB().toFixed(2)} MiB, proofs ${JSON.stringify(r.proofs)}, ${events} tx_proof events`);
      say(`  wasm   ${r.digest}`);
      const leg = { name, proofs: check.proofs, len: r.len, ms: r.ms, digest: r.digest, peakMiB: pnp.memMiB(), events };
      if (golden) {
        say(`  golden ${golden.sha}`);
        leg.golden = golden.sha;
        leg.same = r.digest === golden.sha;
        if (!leg.same) { failures++; say(`  *** DIFFERENT ***`); }
        else say(`  IDENTICAL`);
      }
      if (events !== check.proofs + 1) { failures++; say(`  *** the channel saw ${events} tx_proof events for ${check.proofs} proofs ***`); }
      legs.push(leg);
    }
    if (!result) {
      say(`[+${Date.now() - T0}ms] ${failures === 0 ? "TRANSACTION LEG PASSED" : `TRANSACTION LEG FAILED (${failures})`}`);
      result = { ok: failures === 0, tx: legs };
    }
  } catch (err) {
    result = err instanceof PnpCancelledError
      ? { ok: false, reason: err.reason, cancel: { reason: err.reason, before: !!err.before, elapsedMs: err.elapsedMs ?? null } }
      : { ok: false, error: String(err?.stack ?? err) };
  } finally {
    try {
      store?.close();
    } catch (err) {
      result = { ok: false, error: String(err?.stack ?? err) };
    }
  }
  self.postMessage({ pnpDone: true, ...result });
}

onmessage = async (e) => {
  if (e.data?.pnpThreadReady) return;
  if (e.data?.tx) return runTxLeg(e.data);
  if (e.data?.pnpCancel) {
    cancelRequested = true;
    if (pnpForCancel?.requestCancel()) say(`cancel requested: the cell is set, the proof stops at its next checkpoint`);
    else say(`cancel requested: no shared cell, the remaining legs are skipped (a running proof needs terminate())`);
    return;
  }
  const { wasm, goldens, ring, threads = 1, profile = null, paged = null } = e.data;
  let store;
  let result;
  // What a cancelled leg reports: the reason, where it was, and the
  // cancel→return latency the page can check.
  let cancelReport = null;
  const cancelledLeg = (err, leg) => {
    cancelReport = { reason: err.reason, leg, elapsedMs: err.elapsedMs ?? null, before: !!err.before };
    say(`## ${leg}: ${err.before ? "cancelled before it started" : `CANCELLED at a checkpoint after ${err.elapsedMs} ms; the instance is condemned`}`);
  };
  try {
    say(`## PROVER WORKER (dedicated)`);
    say(`createSyncAccessHandle on prototype = ${typeof FileSystemFileHandle.prototype.createSyncAccessHandle !== "undefined"}`);

    store = await opfsStore([
      [POOL.journal, "pnp-journal.bin"],
      [POOL.key, "pnp-key.bin"],
      [POOL.keyIndex, "pnp-key-index.bin"],
      [POOL.srs, "pnp-srs.bin"],
      [POOL.scratch, "pnp-scratch.bin"],
    ]);
    say(`[+${Date.now() - T0}ms] OPFS pool open: 5 synchronous access handles (journal, key, key index, SRS, scratch)`);

    const bytes = await (await fetch(wasm)).arrayBuffer();
    const pnp = await load(new Uint8Array(bytes), store, ring, profile ? {maxPages: profile.maxPages, profile} : {});
    say(`[+${Date.now() - T0}ms] module loaded, ${(bytes.byteLength / 1048576).toFixed(2)} MiB, ABI ${pnp.e.pnpw_abi_version()}`);
    pnpForCancel = pnp;
    announceCancelCell(pnp);
    say(`cancel: ${pnp.cancel ? "a shared cell (crossOriginIsolated) — the page can stop a running proof at its next checkpoint" : "no shared memory — the page's only stop is terminate()"}`);
    if (threads > 1) {
      await startThreadPool(pnp, threads);
      say(`[+${Date.now() - T0}ms] pool of ${pnp.threads()} thread(s) ready`);
    }
    if (cancelled()) throw new PnpCancelledError("cancelled", { before: true });
    say(`selftest = ${pnp.selfTest()} (0 = every measurement signal agrees with itself)`);
    // The GPU, through the ring the offscreen document set up. Below this size
    // the round trip loses to blst-in-wasm outright; above it the browser MSM
    // is measured 46x faster than blst compiled to wasm.
    //
    // The gate below is unchanged and is the point: whatever this installs, the
    // proof bytes must still equal the committed goldens. A GPU that is faster
    // and one bit different is worth nothing.
    say(`gpu backend installed = ${ring ? pnp.gpuInstall(profile?.minPoints ?? 8192, 0, profile) : false} (ring = ${ring ? "present" : "absent"})`);

    const scanned = pnp.journalAttach(1);
    say(`journal attached: ${scanned} record(s) survived the last run, durable = ${pnp.journal().durable}`);

    // The goldens, read from the file the whole repo gates on — not a constant
    // pasted into this harness, which would be free to drift from it.
    const text = await (await fetch(goldens)).text();
    const want = new Map();
    for (const line of text.split("\n")) {
      if (!line.trim() || line.startsWith("#")) continue;
      const [w, seed, hash] = line.trim().split(/\s+/);
      want.set(`${w} ${seed}`, hash);
    }

    // Where the high-water mark comes from. On this host the peak is permanent,
    // so the half that sets it is the half worth attacking — and a combined
    // figure cannot say which. Measured before the gate so the gate's own
    // numbers are unaffected.
    for (const w of [24]) {
      const setup = pnp.setupPeak({ witnessBytes: w, seed: 7 });
      pnp.e.pnp_metrics_reset_peak_live();
      say(`witness ${w}: setup alone peaks at ${(setup / 1048576).toFixed(2)} MiB live`);
    }

    if (profile) pnp.configureSrsCache(profile.srsCacheBytes);
    let failures = 0;
    let step = 0;
    for (const [key, hash] of want) {
      const [w, seed] = key.split(" ").map(Number);
      if (cancelled()) { cancelledLeg(new PnpCancelledError("cancelled", { before: true }), `resident witness ${w}`); break; }
      // The resident fixture body, explicitly: the anchor the paged legs
      // below are held against (`Pnp.prove`'s default body is the paged one).
      let r;
      try {
        r = pnp.prove({ witnessBytes: w, seed, tx: 1, step: step++, k: 13, proverKind: "resident" });
      } catch (err) {
        if (err instanceof PnpCancelledError) { cancelledLeg(err, `resident witness ${w}`); break; }
        throw err;
      }
      const ok = r.digest === hash;
      if (!ok) failures++;
      say(
        `witness ${w} seed ${seed}: ${r.len} bytes in ${r.ms} ms, peak ${r.peakMiB.toFixed(2)} MiB\n` +
          `  browser ${r.digest}\n  golden  ${hash}\n  ${ok ? "IDENTICAL" : "*** DIFFERENT ***"}`
      );
    }

    // The PAGED prover, in the same worker, on the pool.
    //
    // Two claims, each against bytes that exist independently of this run:
    // the k=13 goldens through the paged path equal `goldens.txt`, and the
    // k=15 proof (witness 512, no committed golden) through the paged path
    // at the configured budget equals the RESIDENT path's bytes from this
    // same module — the resident path having just reproduced the goldens.
    if (paged && pnp.abi >= 5 && !cancelReport) {
      const { witnessBytes = 512, seed = 7 } = paged;
      // Auto (the default) when no budget is pinned: `provePaged` without
      // `budgetBytes` derives the total and splits it; the row prints both.
      const auto = paged.auto === true || (paged.budgetMiB == null && !!pnp.e.pnpw_budget_split);
      const budgetMiB = paged.budgetMiB ?? 256;
      const budgetBytes = auto ? undefined : budgetMiB * 1048576;
      say(`## PAGED (${auto ? "AUTO budget: the total from the profile's ceiling, split by the module" : `budget ${budgetMiB} MiB`}, ${pnp.threads ? pnp.threads() : 1} thread(s)): key file -> key index -> paged SRS -> pnpw_prove_paged`);
      const legs = [];
      for (const [key, hash] of want) {
        const [w, s] = key.split(" ").map(Number);
        legs.push({ w, seed: s, want: hash, label: "golden" });
      }
      if (![...want.keys()].some((key) => key.startsWith(`${witnessBytes} `))) {
        const t0 = Date.now();
        const resident = pnp.prove({ witnessBytes, seed, tx: 2, step: step++, k: 15, proverKind: "resident" });
        say(`witness ${witnessBytes} seed ${seed} RESIDENT: ${resident.len} bytes in ${Date.now() - t0} ms, peak ${resident.peakMiB.toFixed(2)} MiB  ${resident.digest}`);
        legs.push({ w: witnessBytes, seed, want: resident.digest, label: "resident" });
      }
      for (const leg of legs) {
        if (cancelled()) { cancelledLeg(new PnpCancelledError("cancelled", { before: true }), `paged witness ${leg.w}`); break; }
        const t0 = Date.now();
        const k = pnp.goldenKeyWrite({ witnessBytes: leg.w, seed: leg.seed, id: POOL.key });
        const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: pnp.budgetPlan({ k, budgetBytes: budgetBytes ?? 0 }).blockRows });
        const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
        const setupMs = Date.now() - t0;
        let r;
        try {
          r = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, budgetBytes, threads: 0, seed: leg.seed, mode: "golden" });
        } catch (err) {
          if (err instanceof PnpCancelledError) { cancelledLeg(err, `paged witness ${leg.w} k=${k}`); break; }
          throw err;
        }
        const same = r.digest === leg.want;
        if (!same) failures++;
        const b = r.budget;
        say(
          `witness ${leg.w} seed ${leg.seed} PAGED k=${k}: key ${(store.size(POOL.key) / 1048576).toFixed(1)} MiB, ` +
            `index ${(store.size(POOL.keyIndex) / 1048576).toFixed(1)} MiB (${key.columns} columns, ${key.reopened ? "reopened" : `installed`}${b?.indexInRam ? ", in RAM" : ""}), ` +
            `setup ${setupMs} ms; ${r.len} bytes in ${r.ms} ms, peak ${r.peakMiB.toFixed(2)} MiB, ` +
            (b
              ? `auto total ${(b.auto.totalBytes / 1048576).toFixed(0)} MiB (${b.auto.source}) -> body ${(b.budget / 1048576).toFixed(0)} MiB (floor ${(b.floor / 1048576).toFixed(1)}, ${b.largestPhase}), ` +
                `tier ${(b.ramTier / 1048576).toFixed(1)} MiB of ${(b.scratchEstimate / 1048576).toFixed(1)} est, spare ${(b.spare / 1048576).toFixed(0)} MiB; `
              : `budget ${(r.budgetBytes / 1048576).toFixed(0)} MiB; `) +
            `scratch hw ${(r.scratch.highWater / 1048576).toFixed(1)} MiB, io r ${(r.scratch.ioRead / 1048576).toFixed(0)} w ${(r.scratch.ioWritten / 1048576).toFixed(0)} MiB ` +
            `(OPFS r ${r.scratch.diskRead} w ${r.scratch.diskWritten} B, route ${r.route}), ` +
            `srs read ${(r.srs.bytesRead / 1048576).toFixed(1)} MiB\n` +
            `  paged   ${r.digest}\n  ${leg.label.padEnd(7)} ${leg.want}\n  ${same ? "IDENTICAL" : "*** DIFFERENT ***"}`
        );
        pnp.keyRelease(key.handle);
        pnp.srsRelease(srs);
      }
    } else if (paged) {
      say(`## PAGED skipped: module ABI ${pnp.abi} has no paged prover`);
    }

    if (cancelReport) {
      // A condemned instance takes no further call; the handles close below.
      say(`[+${Date.now() - T0}ms] BROWSER GATE CANCELLED (${cancelReport.leg})`);
      result = { ok: false, reason: cancelReport.reason, cancel: cancelReport, cancelLatencyMs: cancelReport.elapsedMs };
    } else {
      pnp.trimSrsCache();
      pnp.gpuTrim();
      const j = pnp.journal();
      say(`journal: ${j.records} records, ${j.flushes} flushes, torn = ${j.torn}, durable = ${j.durable}`);
      say(`gpu: ${JSON.stringify(pnp.gpuStats())}`);
      say(`metrics: ${JSON.stringify(pnp.metrics())}`);
      say(`[+${Date.now() - T0}ms] ${failures === 0 ? "BROWSER GATE PASSED" : `BROWSER GATE FAILED (${failures})`}`);
      result = { ok: failures === 0 };
    }
  } catch (err) {
    result = err instanceof PnpCancelledError
      ? { ok: false, reason: err.reason, cancel: { reason: err.reason, before: !!err.before, elapsedMs: err.elapsedMs ?? null } }
      : { ok: false, error: String(err?.stack ?? err) };
  } finally {
    try {
      store?.close();
    } catch (err) {
      result = { ok: false, error: String(err?.stack ?? err) };
    }
  }
  // The parent may terminate us as soon as this arrives; release OPFS first.
  self.postMessage({ pnpDone: true, ...result });
};
