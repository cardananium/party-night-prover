// The Node twin of the browser's artefact fetch over OPFS-in-fs: the
// loader's `fetchArtefacts` against a local HTTP fixture server (no
// network) resolves the deployed set into an empty store, resumes a cut
// transfer with `Range` from the bytes the blob holds, refuses one flipped
// byte by name and never silently refetches a wrong blob, and calls the
// install hook for each verified `.prover`; `resolveKeys` answers for the
// built-in locations and for supplied material; the embedded manifests are
// the crate's JSON; the streaming SHA-256 is Node's over every chunking.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, mkdirSync, copyFileSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";
import {
  MANIFESTS, NETWORKS, PnpArtefactError, PnpStreamAbortedError, Sha256, deployedSet, fetchArtefacts, load, manifestEntry, manifestFor,
  manifestKey, resolveKeys, sha256Blob, sha256Hex,
} from "../../../packages/core/src/pnp-loader.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");
const MANIFEST_DIR = join(ROOT, "rust", "crates", "tx", "pnp-artefacts", "manifests");
const MANIFEST_JSON = join(MANIFEST_DIR, "testnet-02.json");
const MODULE = join(ROOT, "web", "out", "pnp_wasm.wasm");

// The same cache `pnp_zk_params::cache_dir()` uses, and the same env override.
const cacheDir = () =>
  process.env.MIDNIGHT_PP ??
  (process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "midnight", "zk-params") : join(homedir(), ".cache", "midnight", "zk-params"));

const NETWORK = "testnet-02";
const SRS13 = "bls_midnight_2p13";
const DUST = ["dust/9/spend.prover", "dust/9/spend.verifier", "dust/9/spend.bzkir"];
const PATHS = [SRS13, ...DUST];
const missing = PATHS.filter((p) => !existsSync(join(cacheDir(), p)));
const why = missing.length ? `run ./ci/fetch-artefacts.sh (${missing.join(", ")} not in ${cacheDir()})` : false;

test("the embedded manifests are the crate's JSON, and every entry is pinned", () => {
  const json = JSON.parse(readFileSync(MANIFEST_JSON, "utf8"));
  assert.deepEqual(MANIFESTS[NETWORK], json, "packages/core/src/manifests.mjs's MANIFESTS block drifted from manifests/testnet-02.json; rerun manifests/to-mjs.mjs");
  // Every JSON of the crate's directory is embedded, under its own network
  // name and in the generator's order (the files' names, sorted), and
  // nothing else is: a manifest added on one side only fails here by name.
  const files = readdirSync(MANIFEST_DIR).filter((f) => f.endsWith(".json")).sort();
  const crate = files.map((f) => JSON.parse(readFileSync(join(MANIFEST_DIR, f), "utf8")));
  assert.deepEqual(NETWORKS, crate.map((c) => c.network));
  assert.deepEqual(NETWORKS, ["ledger-9", "testnet-02"]);
  for (const c of crate) assert.deepEqual(MANIFESTS[c.network], c, `packages/core/src/manifests.mjs's MANIFESTS block drifted from manifests/${c.network}.json; rerun manifests/to-mjs.mjs`);
  // Ledger 9's set: generation 10 under the same locations and sizes of
  // circuit, every file pinned, the SRS the same files as generation 9's.
  const l9 = manifestFor("ledger-9");
  assert.equal(l9.generation, 10);
  assert.equal(l9.srs.length, 23, "2^3 .. 2^25: every SRS a circuit's k can name, as midnight-base-crypto pins them");
  assert.deepEqual(l9.srs, manifestFor(NETWORK).srs, "the SRS pins are the same files in both generations");
  assert.equal(l9.keys.length, 4);
  for (const k of l9.keys) for (const f of Object.values(k.files)) {
    assert.match(f.path, /^(zswap|dust)\/10\//, f.path);
    assert.match(f.sha256, /^[0-9a-f]{64}$/, f.path);
  }
  assert.deepEqual(["midnight/zswap/spend", "midnight/zswap/output", "midnight/dust/spend"].map((loc) => manifestKey(l9, loc).k), [15, 14, 13]);
  assert.equal(deployedSet(l9).length, 12);
  const m = manifestFor(NETWORK);
  assert.equal(m.srs.length, 23);
  assert.deepEqual(m.srs.map((s) => s.k), Array.from({ length: 23 }, (_, i) => i + 3));
  for (const s of m.srs) {
    assert.equal(s.path, `bls_midnight_2p${s.k}`);
    assert.equal(s.bytes, 4 + 2 * 2 ** s.k * 96 + 384);
    assert.match(s.sha256, /^[0-9a-f]{64}$/);
  }
  assert.equal(m.keys.length, 4);
  for (const k of m.keys) for (const f of Object.values(k.files)) assert.match(f.sha256, /^[0-9a-f]{64}$/, f.path);
  assert.deepEqual(deployedSet(m), [
    "bls_midnight_2p13", "bls_midnight_2p14", "bls_midnight_2p15",
    "zswap/9/spend.prover", "zswap/9/spend.verifier", "zswap/9/spend.bzkir",
    "zswap/9/output.prover", "zswap/9/output.verifier", "zswap/9/output.bzkir",
    "dust/9/spend.prover", "dust/9/spend.verifier", "dust/9/spend.bzkir",
  ]);
  assert.equal(manifestKey(m, "midnight/dust/spend").k, 13);
  assert.equal(manifestKey(m, "midnight/zswap/sign").k, undefined);
  assert.equal(manifestEntry(m, "nothing"), null);
  assert.throws(() => manifestFor("mainnet"), (e) => e instanceof PnpArtefactError && e.kind === "network" && /testnet-02/.test(e.message));
});

test("the streaming SHA-256 is Node's, over every chunking", () => {
  assert.equal(sha256Hex(new Uint8Array(0)), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(sha256Hex(new TextEncoder().encode("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  for (const len of [1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 1000, 65536, 100000, 1 << 20]) {
    const data = randomBytes(len);
    const want = createHash("sha256").update(data).digest("hex");
    assert.equal(sha256Hex(data), want, `len ${len}`);
    for (const chunk of [1, 7, 64, 100, 4096]) {
      if (chunk > len) continue;
      const h = new Sha256();
      for (let i = 0; i < len; i += chunk) h.update(data.subarray(i, Math.min(len, i + chunk)));
      assert.equal(h.hex(), want, `len ${len} chunk ${chunk}`);
    }
  }
  const h = new Sha256().update(new Uint8Array(3));
  h.hex();
  assert.throws(() => h.update(new Uint8Array(1)), /finalised/);
});

// ---------------------------------------------------------------------------
// A fixture server over a directory laid out like the bucket: `Range`
// honoured with 206 + Content-Range, a cut after N body bytes on the next
// request for a path, one byte flipped while serving, and a request log.
function fixtureServer(dir) {
  const state = { cut: new Map(), corrupt: new Map(), log: [] };
  const server = createServer((req, res) => {
    const path = decodeURIComponent(req.url.replace(/^\/+/, ""));
    state.log.push({ path, range: req.headers.range ?? null });
    const file = join(dir, path);
    if (req.method !== "GET" || !existsSync(file)) {
      res.writeHead(404, { "content-length": 0, connection: "close" });
      res.end();
      return;
    }
    let data = readFileSync(file);
    const at = state.corrupt.get(path);
    if (at != null && at < data.length) { data = Buffer.from(data); data[at] ^= 0xff; }
    const total = data.length;
    const m = /^bytes=(\d+)-/.exec(req.headers.range ?? "");
    let from = 0;
    if (m) {
      from = Number(m[1]);
      if (from >= total) {
        res.writeHead(416, { "content-range": `bytes */${total}`, "content-length": 0, connection: "close" });
        res.end();
        return;
      }
      res.writeHead(206, { "content-range": `bytes ${from}-${total - 1}/${total}`, "content-length": total - from, "content-type": "application/octet-stream", connection: "close" });
    } else {
      res.writeHead(200, { "content-length": total, "content-type": "application/octet-stream", connection: "close" });
    }
    const body = data.subarray(from);
    const cut = state.cut.get(path);
    if (cut != null) {
      state.cut.delete(path);
      res.write(body.subarray(0, Math.min(cut, body.length)), () => res.socket.destroy());
      return;
    }
    res.end(body);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        base: `http://127.0.0.1:${port}`,
        state,
        requestsFor: (p) => state.log.filter((r) => r.path === p),
        close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }),
      });
    });
  });
}

/** Copies of the fixture files out of the zk-params cache. */
function bucketDir(root) {
  const dir = join(root, "bucket");
  for (const p of PATHS) {
    mkdirSync(dirname(join(dir, p)), { recursive: true });
    copyFileSync(join(cacheDir(), p), join(dir, p));
  }
  return dir;
}

/** OPFS-in-fs: blob id → `<cache>/<path>`, the cache laid out like the bucket. */
function cacheStore(root, name) {
  const cache = join(root, name);
  const ids = Object.fromEntries(PATHS.map((p, i) => [p, 10 + i]));
  const paths = Object.fromEntries(PATHS.map((p) => [ids[p], join(cache, p)]));
  return { store: fileStore(join(cache, "blobs"), { paths }), ids, cache, fileOf: (p) => paths[ids[p]] };
}

const fileSha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");

test("fetchArtefacts: an empty store, a cut and its resume, one flipped byte, the install hook", { skip: why }, async (t) => {
  const root = mkdtempSync(join(tmpdir(), "pnp-artefacts-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bucket = bucketDir(root);
  const srv = await fixtureServer(bucket);
  t.after(() => srv.close());
  const m = manifestFor(NETWORK);

  // 1. Empty store: every file fetched, the digest taken on the stream.
  const a = cacheStore(root, "cache-a");
  t.after(() => a.store.close());
  const progress = [];
  const installs = [];
  const t0 = Date.now();
  const got = await fetchArtefacts({
    network: NETWORK, source: srv.base, store: a.store, ids: a.ids, paths: PATHS,
    onProgress: (p) => progress.push(p),
    install: (entry, id, record) => { installs.push([entry.path, id, record.state]); return { indexId: 99 }; },
  });
  const fetchMs = Date.now() - t0;
  assert.equal(got.length, 4);
  let total = 0;
  for (const r of got) {
    const e = manifestEntry(m, r.path);
    assert.equal(r.state, "fetched", r.path);
    assert.equal(r.transferred, e.bytes, r.path);
    assert.equal(r.resumedFrom, 0);
    assert.equal(statSync(a.fileOf(r.path)).size, e.bytes, `${r.path}: the blob is the file`);
    assert.equal(fileSha(a.fileOf(r.path)), e.sha256, `${r.path}: the store holds the pinned bytes`);
    assert.ok(progress.some((p) => p.path === r.path && p.done === e.bytes && p.total === e.bytes), `${r.path}: progress reached the end`);
    total += e.bytes;
  }
  assert.deepEqual(installs, [["dust/9/spend.prover", a.ids["dust/9/spend.prover"], "fetched"]], "the install hook ran once, for the .prover, after verification");
  assert.deepEqual(got.find((r) => r.path.endsWith(".prover")).install, { indexId: 99 });
  console.log(`  fetched ${got.length} files, ${total} bytes, in ${fetchMs} ms over loopback (load ${JSON.stringify((await import("node:os")).loadavg().map((x) => x.toFixed(2)))})`);

  // Again: present, hashed, nothing requested.
  const before = srv.state.log.length;
  const again = await fetchArtefacts({ network: NETWORK, source: srv.base, store: a.store, ids: a.ids, paths: PATHS });
  assert.ok(again.every((r) => r.state === "present" && r.transferred === 0));
  assert.equal(srv.state.log.length, before, "a verified blob is not refetched");
  // With a ledger: present without re-hashing (no reads at all).
  const seen = new Map();
  const ledger = { get: async (p) => seen.get(p) ?? null, set: async (p, rec) => { seen.set(p, rec); } };
  let reads = 0;
  const counting = { ...a.store, readInto: (...args) => { reads++; return a.store.readInto(...args); } };
  await fetchArtefacts({ network: NETWORK, source: srv.base, store: counting, ids: a.ids, paths: PATHS, ledger });
  assert.equal(seen.size, 4, "the ledger records each verified file");
  const readsAfterFirst = reads;
  assert.ok(readsAfterFirst > 0, "the first pass hashed the blobs");
  await fetchArtefacts({ network: NETWORK, source: srv.base, store: counting, ids: a.ids, paths: PATHS, ledger });
  assert.equal(reads, readsAfterFirst, "with the ledger's record the second pass read nothing");

  // resolveKeys over the records: the built-in, and supplied material.
  const supplied = { "dapp/contract/circuit": {
    proverKey: readFileSync(join(bucket, DUST[0])), verifierKey: new Blob([readFileSync(join(bucket, DUST[1]))]), irSource: `${srv.base}/${DUST[2]}`,
  } };
  const sIds = { "dapp/contract/circuit": { prover: 30, verifier: 31, ir: 32 } };
  const keys = await resolveKeys({ network: NETWORK, artefacts: got, supplied, store: a.store, ids: sIds });
  const dust = keys.resolve("midnight/dust/spend");
  assert.equal(dust.k, 13);
  assert.deepEqual([dust.prover.id, dust.verifier.id, dust.ir.id], DUST.map((p) => a.ids[p]));
  assert.equal(dust.prover.sha256, manifestEntry(m, DUST[0]).sha256);
  assert.equal(keys.resolve("midnight/zswap/spend"), null, "a built-in whose files were not fetched resolves to nothing — no fetch by surprise");
  const ext = keys.resolve("dapp/contract/circuit");
  assert.deepEqual([ext.prover.id, ext.verifier.id, ext.ir.id], [30, 31, 32]);
  assert.ok(ext.prover.supplied && ext.ir.supplied);
  assert.equal(ext.prover.sha256, manifestEntry(m, DUST[0]).sha256, "supplied bytes were streamed and digested");
  assert.equal(ext.ir.sha256, manifestEntry(m, DUST[2]).sha256, "a supplied URL was fetched and digested");
  assert.equal(a.store.size(31), manifestEntry(m, DUST[1]).bytes);
  assert.equal(keys.external("midnight/dust/spend"), null, "external answers for supplied material only");
  assert.deepEqual(keys.locations(), ["midnight/dust/spend", "dapp/contract/circuit"]);

  // 2. A cut connection, then the resume with Range from the bytes on disk.
  const b = cacheStore(root, "cache-b");
  t.after(() => b.store.close());
  const CUT = 700000;
  const reqBefore = srv.requestsFor(SRS13).length;
  srv.state.cut.set(SRS13, CUT);
  await assert.rejects(
    fetchArtefacts({ network: NETWORK, source: srv.base, store: b.store, ids: b.ids, paths: [SRS13] }),
    (e) => e instanceof PnpArtefactError && e.kind === "transport" && e.path === SRS13 && e.bytes > 0 && e.bytes <= CUT,
    "a cut connection is a transport error naming the file and the bytes kept",
  );
  const onDisk = b.store.size(b.ids[SRS13]);
  assert.ok(onDisk > 0 && onDisk <= CUT, `the blob holds what was written: ${onDisk}`);
  const resumed = await fetchArtefacts({ network: NETWORK, source: srv.base, store: b.store, ids: b.ids, paths: [SRS13] });
  assert.equal(resumed[0].state, "resumed");
  assert.equal(resumed[0].resumedFrom, onDisk);
  assert.equal(resumed[0].transferred, manifestEntry(m, SRS13).bytes - onDisk, "only the rest was transferred");
  const reqs = srv.requestsFor(SRS13).slice(reqBefore);
  assert.equal(reqs.length, 2, JSON.stringify(reqs));
  assert.equal(reqs[0].range, null);
  assert.equal(reqs[1].range, `bytes=${onDisk}-`, "the resume asked for the bytes it lacked");
  assert.equal(fileSha(b.fileOf(SRS13)), manifestEntry(m, SRS13).sha256, "the resumed blob hashes to its pin (the kept prefix re-hashed first)");
  console.log(`  resume: cut at ${onDisk} of ${manifestEntry(m, SRS13).bytes} bytes, resumed with Range: ${reqs[1].range}, ${resumed[0].transferred} bytes more`);

  // An abort keeps the bytes too (PnpStreamAbortedError, as fetchToBlob), and resumes.
  const ac = new AbortController();
  const dustPk = DUST[0];
  let aborted;
  await assert.rejects(
    fetchArtefacts({ network: NETWORK, source: srv.base, store: b.store, ids: b.ids, paths: [dustPk], signal: ac.signal, onProgress: (p) => { if (p.done > 0 && !aborted) { aborted = true; ac.abort(); } } }),
    (e) => e instanceof PnpStreamAbortedError && e.blobId === b.ids[dustPk],
  );
  const kept = b.store.size(b.ids[dustPk]);
  assert.ok(kept > 0 && kept < manifestEntry(m, dustPk).bytes);
  const after = await fetchArtefacts({ network: NETWORK, source: srv.base, store: b.store, ids: b.ids, paths: [dustPk] });
  assert.equal(after[0].state, "resumed");
  assert.equal(after[0].resumedFrom, kept);
  assert.equal(fileSha(b.fileOf(dustPk)), manifestEntry(m, dustPk).sha256);

  // 3. One flipped byte at the source: refused by name, the blob emptied.
  const c = cacheStore(root, "cache-c");
  t.after(() => c.store.close());
  srv.state.corrupt.set(dustPk, 1000);
  await assert.rejects(
    fetchArtefacts({ network: NETWORK, source: srv.base, store: c.store, ids: c.ids, paths: [dustPk] }),
    (e) => e instanceof PnpArtefactError && e.kind === "mismatch" && e.path === dustPk && e.expected === manifestEntry(m, dustPk).sha256
      && e.actual !== e.expected && e.bytes === manifestEntry(m, dustPk).bytes && /dust\/9\/spend\.prover/.test(e.message) && /refused/.test(e.message),
  );
  assert.equal(c.store.size(c.ids[dustPk]), 0, "a mismatched transfer leaves nothing in the blob");
  srv.state.corrupt.delete(dustPk);
  await fetchArtefacts({ network: NETWORK, source: srv.base, store: c.store, ids: c.ids, paths: [dustPk] });
  // A wrong blob of the right length: refused, left in place, not refetched.
  const p = c.fileOf(dustPk);
  const bytes = readFileSync(p);
  bytes[2000] ^= 0x01;
  writeFileSync(p, bytes);
  const reqBefore2 = srv.requestsFor(dustPk).length;
  await assert.rejects(
    fetchArtefacts({ network: NETWORK, source: srv.base, store: c.store, ids: c.ids, paths: [dustPk] }),
    (e) => e instanceof PnpArtefactError && e.kind === "mismatch" && e.path === dustPk,
  );
  assert.equal(srv.requestsFor(dustPk).length, reqBefore2, "a wrong blob is never silently refetched");
  assert.equal(c.store.size(c.ids[dustPk]), manifestEntry(m, dustPk).bytes, "and is left for the app to decide");
  assert.notEqual(sha256Blob(c.store, c.ids[dustPk], manifestEntry(m, dustPk).bytes), manifestEntry(m, dustPk).sha256);
  // A longer blob is started over.
  writeFileSync(p, Buffer.concat([readFileSync(p), Buffer.alloc(1)]));
  const over = await fetchArtefacts({ network: NETWORK, source: srv.base, store: c.store, ids: c.ids, paths: [dustPk] });
  assert.equal(over[0].state, "fetched");
  assert.equal(fileSha(p), manifestEntry(m, dustPk).sha256);

  // Errors that name what is wrong before any transfer.
  await assert.rejects(fetchArtefacts({ network: NETWORK, source: srv.base, store: c.store, ids: c.ids, paths: ["zswap/9/absent.prover"] }), (e) => e.kind === "unknown");
  await assert.rejects(fetchArtefacts({ network: NETWORK, source: srv.base, store: c.store, ids: {}, paths: [SRS13] }), /no blob id/);
  await assert.rejects(fetchArtefacts({ network: "mainnet", store: c.store, ids: c.ids }), (e) => e.kind === "network");
  const d = cacheStore(root, "cache-d");
  t.after(() => d.store.close());
  await assert.rejects(
    fetchArtefacts({ network: NETWORK, source: srv.base, store: d.store, ids: () => 50, paths: ["bls_midnight_2p14"] }),
    (e) => e instanceof PnpArtefactError && e.kind === "http" && e.status === 404, "a file the source lacks is named with the status",
  );
});

test("Pnp.fetchArtefacts threads installTo into installKey", { skip: why || (!existsSync(MODULE) && "build with scripts/build-wasm.sh host") }, async (t) => {
  const root = mkdtempSync(join(tmpdir(), "pnp-artefacts-pnp-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const srv = await fixtureServer(bucketDir(root));
  t.after(() => srv.close());
  const a = cacheStore(root, "cache");
  t.after(() => a.store.close());
  const pnp = await load(readFileSync(MODULE), a.store);
  assert.equal(typeof pnp.fetchArtefacts, "function");
  assert.equal(typeof pnp.resolveKeys, "function");
  // The module's `pnpw_key_install` reads its own key-file format (the
  // golden ShaDyn key: `[u64 bytes][u32 k][SRS][pk]`), not a deployed
  // `.prover`: the hook is wired — the install is attempted after the
  // digest verified — and the module's refusal is what comes back until
  // the transaction hosts land the deployed keys on wasm32.
  await assert.rejects(
    pnp.fetchArtefacts({ network: NETWORK, source: srv.base, ids: a.ids, paths: [DUST[0]], installTo: { indexId: 3, block: 4096 } }),
    (e) => /installKey/.test(e.message),
    "installKey was called on the verified .prover blob and the module refused the format",
  );
  assert.equal(statSync(a.fileOf(DUST[0])).size, manifestEntry(manifestFor(NETWORK), DUST[0]).bytes, "the verified blob is intact regardless");
  const noInstall = await pnp.fetchArtefacts({ network: NETWORK, source: srv.base, ids: a.ids, paths: [DUST[0]] });
  assert.equal(noInstall[0].state, "present");
  const keys = await pnp.resolveKeys({ network: NETWORK, artefacts: noInstall });
  assert.equal(keys.resolve("midnight/dust/spend"), null, "the verifier and the IR were not fetched: the location does not resolve yet");
});
