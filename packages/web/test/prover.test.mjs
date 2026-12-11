// `@cardananium/prover-web`'s `Prover`, end to end in Node (PLAN P2's gate under
// `maxPages`): the same `dist/prover-worker.js` a browser runs, in a
// `worker_threads` worker behind `self` (`worker-bootstrap.mjs`), the pool a
// file store (`file-store.mjs`, `packages/core/test/support/blob-store.mjs`'s), the deployed
// artefacts fetched from a local mirror of the zk-params cache (no network)
// into an empty pool and attached — then `checkTransaction` /
// `estimateTransaction` / `proveTransaction` of the fixtures through the
// page's own class: the walk against the fixture's `.walk`, the estimate's
// band, `claim-rewards` (no proofs: the walk and the framing alone)
// byte-identical to `goldens/tx.txt` at its seed, a cancel mid-proof and the
// fresh worker after it, a second `create` over the same pool finding every
// artefact present. The shielded transfer is held against its golden. `PNP_ROOT` names the repository when this file runs from an
// installed copy of the package (`packages/scripts/pack-gate.mjs`); the
// module is `web/out/pnp_wasm_stand.wasm` (`./scripts/build-wasm.sh stand`: the
// seeded proofs the goldens are held against need its entry point) or
// `PNP_WASM`.
import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Prover, PnpCancelledError } from "@cardananium/prover-web";
import { manifestFor, deployedSet } from "@cardananium/prover-core";
import { nodeWorkerFactory } from "./node-worker.mjs";
import { fixtureServer } from "./fixture-server.mjs";
import { fixtureDir, missingFixture } from "../../core/test/support/fixtures.mjs";

const ROOT = process.env.PNP_ROOT ?? fileURLToPath(new URL("../../../", import.meta.url));
// The ledger 8 transactions are Midnight-derived: the fixture cache's
// (ci/fetch-fixtures.sh). Their walks (`*.walk`) are pins and stay in the tree.
const FIXTURES = fixtureDir("conformance/tx");
const WALKS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "fixtures", "tx");
const GOLDENS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "goldens", "tx.txt");
const MAX_PAGES = Number(process.env.PNP_TX_MAX_PAGES ?? 16384);
const cacheDir = () =>
  process.env.MIDNIGHT_PP ??
  (process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "midnight", "zk-params") : join(homedir(), ".cache", "midnight", "zk-params"));

/**
 * The module: `PNP_WASM`, else the stand build of the host module
 * (`./scripts/build-wasm.sh stand`). The tests prove at the goldens' seeds
 * (`unstable.seed`), to hold the bytes against `goldens/tx.txt`, and only a
 * stand module has the seeded entry point; the module a wallet loads (`web/out/pnp_wasm.wasm`) refuses a seed.
 */
function findModule() {
  if (process.env.PNP_WASM) return process.env.PNP_WASM;
  const stand = join(ROOT, "web", "out", "pnp_wasm_stand.wasm");
  if (existsSync(stand)) {
    const exports = WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(stand)));
    if (exports.some((e) => e.name === "pnpw_prove_tx_seeded")) return stand;
  }
  return null;
}

const MODULE = findModule();
const manifest = manifestFor("testnet-02");
const paths = deployedSet(manifest);
const missing = paths.filter((p) => !existsSync(join(cacheDir(), p)));
const why = !MODULE
  ? "no stand module under web/out (./scripts/build-wasm.sh stand)"
  : missing.length ? `run ./ci/fetch-artefacts.sh (${missing.join(", ")} not in ${cacheDir()})`
  : missingFixture("conformance/tx", ...["shielded-transfer", "fallible-transfer", "contract-call", "empty-offer", "guaranteed-only"].map((n) => `${n}.unproven`)) || false;

function goldens() {
  const out = new Map();
  for (const line of readFileSync(GOLDENS, "utf8").split("\n")) {
    if (!line.trim() || line.startsWith("#")) continue;
    const [name, seed, proofs, sha256, erased] = line.trim().split(/\s+/);
    out.set(name, { seed: Number(seed), proofs: Number(proofs), sha256, erased });
  }
  return out;
}

const fixture = (name) => new Uint8Array(readFileSync(join(FIXTURES, `${name}.unproven`)));
const pinnedWalk = (name) =>
  readFileSync(join(WALKS, `${name}.walk`), "utf8").split("\n").filter((l) => l.startsWith("prove ")).map((l) => l.split(/\s+/)[2]);

test("resolveAssets: the package's assets/ by default, a base or a per-file override", async () => {
  const { resolveAssets, defaultAssets } = await import("@cardananium/prover-web");
  const d = defaultAssets();
  assert.ok(d.wasm.href.endsWith("/assets/pnp_wasm.wasm"), d.wasm.href);
  assert.ok(d.worker.href.endsWith("/prover-worker.js"), d.worker.href);
  const base = resolveAssets("https://cdn.example/pnp/");
  assert.equal(base.wasm.href, "https://cdn.example/pnp/pnp_wasm.wasm");
  assert.equal(base.wasmThreads.href, "https://cdn.example/pnp/pnp_wasm_threads.wasm");
  assert.equal(base.worker.href, d.worker.href, "the worker stays the package's unless named");
  const one = resolveAssets({ wasm: "https://cdn.example/x.wasm" });
  assert.equal(one.wasm.href, "https://cdn.example/x.wasm");
  assert.equal(one.gpuAgent.href, d.gpuAgent.href);
  // The SIMD variants sit beside the plain modules; a module named outright
  // has none unless one is named with it.
  assert.ok(d.wasmSimd.href.endsWith("/assets/pnp_wasm_simd.wasm"), d.wasmSimd.href);
  assert.ok(d.wasmThreadsSimd.href.endsWith("/assets/pnp_wasm_threads_simd.wasm"), d.wasmThreadsSimd.href);
  assert.equal(base.wasmSimd.href, "https://cdn.example/pnp/pnp_wasm_simd.wasm");
  assert.equal(base.wasmThreadsSimd.href, "https://cdn.example/pnp/pnp_wasm_threads_simd.wasm");
  assert.equal(one.wasmSimd, null, "a named module carries no implied variant");
  assert.equal(one.wasmThreadsSimd.href, d.wasmThreadsSimd.href, "the threads module was not named");
  const two = resolveAssets({ wasm: "https://cdn.example/x.wasm", wasmSimd: "https://cdn.example/x_simd.wasm", wasmThreadsSimd: null });
  assert.equal(two.wasmSimd.href, "https://cdn.example/x_simd.wasm");
  assert.equal(two.wasmThreadsSimd, null);
});

test("Prover.create refuses an unknown network by name, before any worker", async () => {
  await assert.rejects(Prover.create({ network: "nowhere", worker: nodeWorkerFactory() }), /nowhere/);
});

test(`Prover in Node under ${MAX_PAGES} pages: create over an empty pool, check / estimate / prove the fixtures, cancel, a fresh worker, a second create`, { skip: why, timeout: 1_800_000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-web-prover-"));
  const server = await fixtureServer(cacheDir());
  const lines = [];
  const log = (s) => lines.push(s);
  const want = goldens();
  const common = {
    assets: { wasm: pathToFileURL(MODULE) },
    network: "testnet-02",
    source: server.base,
    maxPages: MAX_PAGES,
    // Asked for four: Node is not a cross-origin isolated page, so the pool is one thread, REPORTED (caps.threads.reason), never thrown.
    threads: 4,
    store: { kind: "module", url: new URL("./file-store.mjs", import.meta.url).href, args: { dir } },
    worker: nodeWorkerFactory(),
    log,
  };
  let prover = null;
  try {
    const t0 = Date.now();
    const artefacts = [];
    prover = await Prover.create({ ...common, onArtefact: (p) => artefacts.push(p) });
    const createMs = Date.now() - t0;
    const { caps } = prover;
    t.diagnostic(`create ${createMs} ms: ${JSON.stringify(caps)}`);
    assert.equal(caps.crossOriginIsolated, false, "Node is not a cross-origin isolated page");
    assert.equal(caps.threads.requested, 4);
    assert.equal(caps.threads.running, 1);
    assert.match(caps.threads.reason ?? "", /isolated/, "one thread is REPORTED with the reason, never thrown");
    assert.equal(caps.gpu.ring, false);
    assert.equal(caps.gpu.ntt, false, "no ring, no device transforms");
    // `gpu` defaults to "auto": Node has no WebGPU, so no agent is started and the reason says so.
    assert.equal(caps.gpu.reason, "no WebGPU in this browser");
    assert.equal(caps.gpu.probe, null);
    assert.equal(caps.module.abi, 7);
    assert.equal(caps.module.tx, true, "the module carries the transaction prover");
    assert.equal(caps.module.maxPages, MAX_PAGES);
    assert.equal(caps.store, "module");
    assert.equal(caps.attached?.locations, 3, "three built-in locations attached");
    assert.equal(caps.attached?.srs, 3, "three SRS files attached");
    // The three deployed keys' indexes live in pool slots, installed
    // at create (an empty pool) — not in linear memory per load.
    assert.equal(caps.attached?.indexes, 3, "three key-index slots attached");
    assert.equal(Object.keys(caps.attached?.installed ?? {}).length, 3, "every deployed key's index was installed at create");
    assert.ok(Object.values(caps.attached.installed).every((i) => i.reopened === false && i.mib > 0), "an empty pool installs, never reopens");
    assert.equal(caps.artefacts.count, paths.length);
    assert.equal(caps.artefacts.fetched, paths.length, "an empty pool fetches everything");
    assert.equal(caps.artefacts.present, 0);
    assert.ok(artefacts.some((p) => p.done === p.total), "per-artefact progress reached the page");
    assert.ok(caps.cancel === "cell", "Node has SharedArrayBuffer: the cancel is the cooperative cell");

    // claim-rewards: no proofs. The walk, the framing and the seed-42 bytes
    // are the golden's on every provider.
    const name = "claim-rewards";
    const check = await prover.checkTransaction(fixture(name));
    assert.deepEqual(check.walk.map((w) => w.location), pinnedWalk(name), "the walk is the fixture's .walk");
    assert.equal(check.proofs, 0);
    const est = await prover.estimateTransaction(fixture(name));
    assert.equal(est.proofs, 0);
    assert.ok(est.fits, JSON.stringify(est));
    const events = [];
    const progress = [];
    const proven = await prover.proveTransaction(fixture(name), { unstable: { seed: want.get(name).seed }, onEvent: (e) => events.push(e), onProgress: (p) => progress.push(p) });
    assert.ok(proven.bytes instanceof Uint8Array && proven.len === proven.bytes.length);
    assert.equal(proven.digest, want.get(name).sha256, `${name}: browser bytes == golden bytes through Prover`);
    assert.deepEqual(proven.proofs, { done: 0, total: 0 });
    assert.equal(events.filter((e) => e.kind === 9).length, 1, "the plan's tx_proof event (0, 0)");
    t.diagnostic(`${name}: ${proven.len} bytes in ${proven.ms} ms, mem ${proven.memMiB.toFixed(1)} MiB, ${events.length} events`);

    // The walk of every fixture whose keys the pool holds (contract-call needs the dApp's key: refused by name).
    for (const other of ["empty-offer", "guaranteed-only", "fallible-transfer", "shielded-transfer"]) {
      const c = await prover.checkTransaction(fixture(other));
      assert.deepEqual(c.walk.map((w) => w.location), pinnedWalk(other), `${other}: the walk is the fixture's`);
      assert.equal(c.proofs, want.get(other).proofs);
    }
    await assert.rejects(prover.checkTransaction(fixture("contract-call")), /no key material|count/, "a location the pool does not hold is refused by name");
    assert.equal(prover.busy, false);

    // A cancel mid-proof: the caller gets PnpCancelledError, the instance is
    // condemned, and the next call runs on a fresh worker over the same pool.
    const ac = new AbortController();
    const cancelAt = 300;
    setTimeout(() => ac.abort(), cancelAt);
    const t1 = Date.now();
    await assert.rejects(
      prover.proveTransaction(fixture("empty-offer"), { unstable: { seed: 42 }, signal: ac.signal }),
      (err) => {
        assert.ok(err instanceof PnpCancelledError, `a PnpCancelledError, not ${err?.stack ?? err}`);
        assert.ok(["cancelled", "terminated"].includes(err.reason), err.reason);
        t.diagnostic(`cancel asked at ${cancelAt} ms: reason ${err.reason} (${err.how}) after ${Date.now() - t1} ms`);
        return true;
      },
    );
    // A signal already aborted is refused before any work, on the live worker (nothing is respawned for it).
    await assert.rejects(prover.proveTransaction(fixture(name), { signal: AbortSignal.abort() }), (err) => err instanceof PnpCancelledError && err.before === true);
    const again = await prover.proveTransaction(fixture(name), { unstable: { seed: want.get(name).seed } });
    assert.equal(again.digest, want.get(name).sha256, "the fresh worker proves the same bytes");
    assert.ok(lines.some((l) => /fresh worker/.test(l)), "the respawn was logged");
    assert.equal(prover.caps.artefacts.present, paths.length, "the fresh worker found every artefact present (nothing fetched twice)");
    assert.ok(Object.values(prover.caps.attached?.installed ?? {}).every((i) => i.reopened === true), "the fresh worker reopened every key index from its slot (no reinstall)");
    t.diagnostic(`respawn: ${lines.filter((l) => /artefacts in the pool/.test(l)).pop()}; indexes ${JSON.stringify(prover.caps.attached?.installed)}`);

    // The shielded transfer: byte-identical to the golden.
    const shielded = "shielded-transfer";
    const ev = [];
    const t2 = Date.now();
    const r = await prover.proveTransaction(fixture(shielded), { unstable: { seed: want.get(shielded).seed }, onEvent: (e) => ev.push(e) });
    t.diagnostic(`${shielded}: ${r.len} bytes in ${r.ms} ms (${Date.now() - t2} ms round trip), mem ${r.memMiB.toFixed(1)} MiB, proofs ${JSON.stringify(r.proofs)}`);
    assert.equal(r.digest, want.get(shielded).sha256, `${shielded}: browser bytes == golden bytes through Prover`);
    assert.deepEqual(r.proofs, { done: 4, total: 4 });
    assert.equal(ev.filter((e) => e.kind === 9).length, 5, "the plan and every proof's tx_proof event");
    // Each proof's own record in the result, in walk order; no ring in Node, so no device counters.
    t.diagnostic(`${shielded}: proofStats ${JSON.stringify(r.proofStats?.map((q) => ({ location: q.location, k: q.k, proverKind: q.proverKind, ms: q.proveMs, diskRead: q.diskRead, diskWritten: q.diskWritten, ramTier: q.ramTierUsed })))}`);
    assert.equal(r.proofStats?.length, 4);
    assert.deepEqual(r.proofStats.map((q) => q.k).sort((a, b) => a - b), [13, 14, 14, 15]);
    assert.ok(r.proofStats.every((q) => q.proverKind === "paged" && Number.isInteger(q.proveMs) && Number.isInteger(q.diskRead) && typeof q.location === "string"), JSON.stringify(r.proofStats));
    assert.equal(r.gpu, null);

    // A second Prover over the same pool: every artefact present, nothing fetched.
    prover.close();
    const t3 = Date.now();
    const second = await Prover.create(common);
    prover = second;
    t.diagnostic(`second create ${Date.now() - t3} ms: ${JSON.stringify(second.caps.artefacts)}`);
    assert.equal(second.caps.artefacts.present, paths.length);
    assert.equal(second.caps.artefacts.fetched, 0);
    assert.equal(second.caps.artefacts.transferred, 0);
    assert.ok(Object.values(second.caps.attached?.installed ?? {}).every((i) => i.reopened === true && i.ms < 1000), "a second create reopens the three indexes in ms");
    const installed = await second.keys.list();
    assert.equal(installed.filter(k => k.kind === "builtin").length, 3);
    assert.ok(installed.every(k => k.pinned));
    const dustId = "builtin:midnight/dust/spend";
    await assert.rejects(second.keys.remove(dustId), /pinned/);
    assert.equal(await second.keys.remove(dustId, { force: true }), true);
    assert.equal(await second.keys.get(dustId), null);
    await assert.rejects(second.checkTransaction(fixture("shielded-transfer")), /./);
    await second.fetchArtefacts();
    assert.equal((await second.keys.list()).length, 3);
    assert.equal((await second.checkTransaction(fixture("shielded-transfer"))).proofs, 4);
    const third = await second.proveTransaction(fixture(name), { unstable: { seed: want.get(name).seed } });
    assert.equal(third.digest, want.get(name).sha256);
    second.close();
    prover = null;
  } finally {
    prover?.close();
    server.close();
    // Give the workers their turn to close the handles before the directory goes.
    await new Promise((r) => setTimeout(r, 200));
    rmSync(dir, { recursive: true, force: true });
  }
});
