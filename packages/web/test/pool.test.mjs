// A dApp's keys in the pool (`supplied-pool.ts`), with the module, in Node: the
// ledger-9 fixture's ZKIR 3 contract (`count`, k=11) proved from the pool with
// the bytes its own frame proves; the pool's records across workers (nothing
// orphaned, nothing resent, no IndexedDB); the key manager's reach; the
// origin's storage refusing a write (framed instead, or `PnpStorageFullError`);
// a page whose digests are not the bytes'; a blob gone bad on disk. The pool is
// the test file store (`file-store.mjs`, `quotaBytes` for the storage-full arms).
import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, openSync, readSync, writeSync, closeSync, truncateSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Prover, PnpStorageFullError, PnpCancelledError } from "@cardananium/prover-web";
import { deployedSet, manifestFor } from "@cardananium/prover-core";
import { nodeWorkerFactory } from "./node-worker.mjs";
import { fixtureServer } from "./fixture-server.mjs";
import { fixtureDir, missingFixture } from "../../core/test/support/fixtures.mjs";

const root = process.env.PNP_ROOT ?? fileURLToPath(new URL("../../../", import.meta.url));
const wasm = process.env.PNP_WASM ?? join(root, "web/out/pnp_wasm_stand.wasm");
const cache = process.env.PNP_LEDGER9_ARTEFACTS ?? process.env.MIDNIGHT_PP ?? join(process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "midnight/zk-params");
// The ledger 9 fixtures are Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh).
const fixtures = fixtureDir("ledger9");
const missing = [wasm, join(cache, "dust/10/spend.prover"), join(cache, "bls_midnight_2p11")].filter((p) => !existsSync(p));
const noFixture = missingFixture("ledger9", "contract-call.unproven", "claim-rewards.unproven", "keys/count.prover", "keys/count.verifier", "keys/count.bzkir");
const stand = !missing.length && !noFixture && WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(wasm))).some((e) => e.name === "pnpw_prove_tx_seeded");
const skip = missing.length ? `missing: ${missing.join(", ")}` : noFixture ? noFixture : !stand ? "build the stand module (./scripts/build-wasm.sh stand)" : false;

const read = (ext) => new Uint8Array(readFileSync(join(fixtures, `keys/count.${ext}`)));
const count = () => ({ proverKey: read("prover"), verifierKey: read("verifier"), irSource: read("bzkir") });
const tx = noFixture ? new Uint8Array() : new Uint8Array(readFileSync(join(fixtures, "contract-call.unproven")));
const pooled = (dir) => readdirSync(dir).filter((f) => /^supplied-[0-9a-f]{64}\./.test(f)).sort();

/** A pool directory and a fixture server; `make(unstable, args)` creates a prover over them. */
async function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), "pnp-sdk-pool-"));
  const server = await fixtureServer(cache);
  const provers = [];
  const lines = [];
  const make = async (unstable = {}, { args = {}, totalBytes = 512 * 1048576, fetch = true, extra = {} } = {}) => {
    const p = await Prover.create({
      network: "ledger-9", source: server.base, paths: [...deployedSet(manifestFor("ledger-9")), "bls_midnight_2p11"],
      assets: { wasm: pathToFileURL(wasm) }, gpu: false, threads: 1, ledger: false, totalBytes, unstable, fetch,
      store: { kind: "module", url: new URL("./file-store.mjs", import.meta.url).href, args: { dir, ...args } },
      worker: nodeWorkerFactory(), log: (line) => lines.push(line), ...extra,
    });
    provers.push(p);
    return p;
  };
  t.after(() => {
    for (const p of provers) p.close();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, make, lines };
}

let reference = null;
/** The contract call proved at seed 42 with the key in the call (no pool): the bytes every pooled proof is held against. */
async function framedBytes(make) {
  if (reference) return reference;
  const p = await make({ suppliedKeyBlobMinBytes: Infinity });
  const r = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.deepEqual(r.suppliedKeys, {}, "nothing attached from the pool");
  p.close();
  return (reference = r.bytes);
}

test("a supplied key from the pool proves the frame's bytes; a fresh worker without IndexedDB finds it by its record (nothing resent); prepareKeys reopens its index; the key manager lists and removes it", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const framed = await framedBytes(make);
  let prover = await make({ suppliedKeyBlobMinBytes: 0 });
  const keys = { count: count() };
  const check = await prover.checkTransaction(tx, { keys });
  assert.equal(check.external, 1);
  const first = await prover.proveTransaction(tx, { keys, unstable: { seed: 42 } });
  assert.equal(first.suppliedKeys.count.state, "attached", "the check put it in the pool");
  assert.equal(first.suppliedKeys.count.k, 11);
  assert.deepEqual(first.bytes, framed, "the same bytes as the frame's");
  const blobs = pooled(dir);
  assert.equal(blobs.length, 4, `three parts and an index slot: ${blobs.join(", ")}`);
  assert.ok(statSync(join(dir, blobs.find((f) => f.endsWith(".index.bin")))).size > 65536, "the index is in its slot, not in linear memory");
  const prepared = await prover.prepareKeys(keys);
  assert.deepEqual(prepared.failed, []);
  assert.equal(prepared.locations.count.k, 11);
  assert.equal(prepared.locations.count.reopened, true);
  prover.close();
  // A fresh worker, no ledger: the pool's own record says the files are whole.
  prover = await make({ suppliedKeyBlobMinBytes: 0 });
  const warm = await prover.prepareKeys(keys);
  assert.equal(warm.locations.count.state, "present", "found by the pool's record: no bytes resent, nothing rewritten");
  assert.equal(warm.locations.count.reopened, true);
  assert.equal(warm.locations.count.hinted, true, "reopened on the digest the pool recorded");
  const again = await prover.proveTransaction(tx, { keys, unstable: { seed: 42 } });
  assert.equal(again.suppliedKeys.count.state, "attached");
  assert.deepEqual(again.bytes, framed);
  // A built-in location is not the pool's: that location's error, the others' answers beside it.
  const mixed = await prover.prepareKeys({ count: keys.count, "midnight/dust/spend": keys.count });
  assert.deepEqual(mixed.failed, ["midnight/dust/spend"]);
  assert.match(mixed.locations["midnight/dust/spend"].error, /built-in location/);
  assert.equal(mixed.locations.count.reopened, true);
  // The key manager lists it and removes it, index slot and all.
  const listed = (await prover.keys.list()).find((k) => k.id === "supplied:count");
  assert.equal(listed?.kind, "supplied");
  assert.equal(listed.bytes, keys.count.proverKey.length + keys.count.verifierKey.length + keys.count.irSource.length);
  await assert.rejects(prover.proveTransaction(tx, { keyIds: ["supplied:count"] }), /pass that material as keys/);
  assert.equal(await prover.keys.remove("supplied:count"), true);
  assert.deepEqual(pooled(dir), [], "removed with its index slot");
  const rewritten = await prover.proveTransaction(tx, { keys, unstable: { seed: 42 } });
  assert.equal(rewritten.suppliedKeys.count.state, "written", "asked for and written again");
  assert.deepEqual(rewritten.bytes, framed);
  assert.deepEqual(await prover.keys.clear(), ["supplied:count"], "clear reaches it (the deployed keys are pinned)");
  assert.deepEqual(pooled(dir), []);
});

test("a location whose key changes releases the old one, in one worker and across workers", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const v1 = { count: count() };
  const vk2 = read("verifier");
  vk2[vk2.length - 1] ^= 1;
  const v2 = { count: { ...count(), verifierKey: vk2 } };
  const verifiers = () => pooled(dir).filter((f) => f.endsWith(".verifier"));
  let prover = await make({ suppliedKeyBlobMinBytes: 0 });
  await prover.checkTransaction(tx, { keys: v1 }).catch(() => {});
  await prover.checkTransaction(tx, { keys: v2 }).catch(() => {});
  assert.equal(verifiers().length, 1, "one worker: the old verifier released");
  prover.close();
  prover = await make({ suppliedKeyBlobMinBytes: 0 });
  await prover.checkTransaction(tx, { keys: v1 }).catch(() => {});
  assert.equal(verifiers().length, 1, `a fresh worker: v2's verifier released from the pool's record: ${verifiers().join(", ")}`);
  assert.equal(pooled(dir).filter((f) => f.endsWith(".prover")).length, 1);
  assert.ok(pooled(dir).filter((f) => f.endsWith(".index.bin")).length <= 1, "at most the one index slot (a check installs none)");
});

test("the origin's storage refuses the key: into the call where it fits the module's memory, else PnpStorageFullError, the prover usable", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const framed = await framedBytes(make);
  const prover = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { quotaBytes: 1024 } });
  const r = await prover.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.equal(r.suppliedKeys.count.state, "framed");
  assert.deepEqual(r.bytes, framed, "the same bytes, from the call");
  assert.deepEqual(pooled(dir).filter((f) => !f.endsWith(".index.bin") && statSync(join(dir, f)).size > 0), [], "nothing partial left");
  // Room for the key's parts but not for its index: the proof's index install is refused by the storage, the
  // location released, its bytes asked for again and proved in the call; the same bytes.
  const room = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { quotaBytes: 3 << 20 } });
  const viaIndex = await room.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.equal(viaIndex.suppliedKeys.count.state, "framed");
  assert.deepEqual(viaIndex.bytes, framed);
  const prepared = await room.prepareKeys({ count: count() });
  assert.deepEqual(prepared.failed, ["count"]);
  assert.match(prepared.locations.count.error, /no room/);
  // Too large for the call beside a small memory budget: refused by name, before any proof.
  const small = await make({}, { args: { quotaBytes: 1024 }, totalBytes: 64 * 1048576, fetch: false });
  const big = { fake: { proverKey: new Uint8Array(16 << 20).fill(7), verifierKey: new Uint8Array([1]), irSource: new Uint8Array([2]) } };
  for (const attempt of [1, 2]) {
    const err = await small.checkTransaction(tx, { keys: big }).then(() => null, (e) => e);
    assert.ok(err instanceof PnpStorageFullError, `attempt ${attempt}: ${err}`);
    assert.match(err.message, /no room for its 16 MiB key/);
  }
});

test("bytes that are not the digests the page named them by are refused and nothing is written; a pooled blob gone bad on disk is checked and asked for again", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const framed = await framedBytes(make);
  let prover = await make({ suppliedKeyBlobMinBytes: 0 });
  const subtle = globalThis.crypto.subtle;
  const digest = subtle.digest;
  subtle.digest = async (alg, data) => (data.byteLength > 100_000 ? new Uint8Array(32).fill(0xab).buffer : digest.call(subtle, alg, data));
  try {
    await assert.rejects(prover.proveTransaction(tx, { keys: { count: count() } }), /not the digests the page named/);
  } finally {
    subtle.digest = digest;
  }
  assert.deepEqual(pooled(dir).filter((f) => statSync(join(dir, f)).size > 0), [], "nothing written under a wrong name");
  const good = await prover.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.deepEqual(good.bytes, framed);
  prover.close();
  // A byte of the pooled prover key's relation flipped on disk, its record unchanged.
  const file = join(dir, pooled(dir).find((f) => f.endsWith(".prover")));
  const fd = openSync(file, "r+");
  const b = Buffer.alloc(1);
  readSync(fd, b, 0, 1, 80);
  b[0] ^= 0xff;
  writeSync(fd, b, 0, 1, 80);
  closeSync(fd);
  prover = await make({ suppliedKeyBlobMinBytes: 0 });
  await assert.rejects(prover.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } }), /count/);
  const healed = await prover.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.equal(healed.suppliedKeys.count.state, "written", "the record dropped, the file checked, the bytes asked for and written");
  assert.deepEqual(healed.bytes, framed);
});

const sha = (b) => createHash("sha256").update(b).digest("hex");
/** Flip one byte of a pooled file on disk (its length kept). */
function flip(file, at) {
  const fd = openSync(file, "r+");
  const b = Buffer.alloc(1);
  readSync(fd, b, 0, 1, at);
  b[0] ^= 0xff;
  writeSync(fd, b, 0, 1, at);
  closeSync(fd);
}

test("R1: a storage refusal is this call's: a later failure of another kind (a malformed transaction) neither releases another pooled key nor reads as PnpStorageFullError", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { refuseIndexOf: sha(read("prover")) } });
  const first = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.equal(first.suppliedKeys.count.state, "framed", "its index refused: proved in the call");
  const other = { proverKey: new Uint8Array(1 << 20).fill(9), verifierKey: new Uint8Array([1]), irSource: new Uint8Array([2]) };
  const ok = await p.prepareKeys({ other });
  assert.ok(ok.locations.other.staged, JSON.stringify(ok.locations.other));
  assert.ok((await p.keys.list()).some((k) => k.id === "supplied:other"));
  const err = await p.checkTransaction(new Uint8Array(64).fill(3), { keys: { count: count(), other } }).then(() => null, (e) => e);
  assert.ok(err && !(err instanceof PnpStorageFullError), `a malformed transaction is its own error: ${err?.name}: ${err?.message}`);
  assert.doesNotMatch(String(err.message), /store: .*quota/, "no stale storage text on it");
  assert.ok((await p.keys.list()).some((k) => k.id === "supplied:other"), "the other key stays in the pool");
  assert.ok(pooled(dir).some((f) => f === `supplied-${sha(other.proverKey)}.prover`));
});

test("R7: a pooled blob gone bad on disk past the walk (the verifier key: the proof fails at its end) is found, dropped and healed on the next call, in this worker and a fresh one", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const framed = await framedBytes(make);
  let p = await make({ suppliedKeyBlobMinBytes: 0 });
  await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  p.close();
  const file = join(dir, pooled(dir).find((f) => f.endsWith(".verifier")));
  flip(file, statSync(file).size - 1);
  p = await make({ suppliedKeyBlobMinBytes: 0 });
  await assert.rejects(p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } }));
  const healed = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.equal(healed.suppliedKeys.count.state, "written", "the bad blob dropped, its bytes asked for and written");
  assert.deepEqual(healed.bytes, framed);
  p.close();
  p = await make({ suppliedKeyBlobMinBytes: 0 });
  const fresh = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.equal(fresh.suppliedKeys.count.state, "present");
  assert.deepEqual(fresh.bytes, framed);
});

test("R10: after PnpStorageFullError, freeing storage through the key manager lets the same prover put the key in the pool", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  const fake = (mib, b) => ({ proverKey: new Uint8Array(mib << 20).fill(b), verifierKey: new Uint8Array([b]), irSource: new Uint8Array([b + 1]) });
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { quotaBytes: 20 << 20 }, totalBytes: 64 * 1048576, fetch: false });
  await p.prepareKeys({ A: fake(10, 1) });
  // Pinned, so no room is made by letting A go (the eviction's own tests are below).
  await p.keys.pin("supplied:A");
  const b1 = await p.checkTransaction(tx, { keys: { B: fake(16, 3) } }).then(() => null, (e) => e);
  assert.ok(b1 instanceof PnpStorageFullError, String(b1));
  await p.keys.pin("supplied:A", false);
  assert.deepEqual(await p.keys.clear(), ["supplied:A"]);
  // (B is no real key: its index install fails, by name; what is asked here is that it reached the pool.)
  const b2 = await p.prepareKeys({ B: fake(16, 3) });
  assert.equal(b2.locations.B.staged, true, `in the pool after clear(), same prover: ${JSON.stringify(b2.locations.B)}`);
  assert.equal(b2.locations.B.state, "written");
});

test("R2, R3, item 9: the record survives a torn slot; parts a refused write left are taken back; files no record names are swept; a refused record write leaves no torn record and frames the key", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const framed = await framedBytes(make);
  let p = await make({ suppliedKeyBlobMinBytes: 0 });
  await p.checkTransaction(tx, { keys: { count: count() } });
  await p.prepareKeys({ count: count() }); // its index digest recorded: a second record written, in the other slot
  p.close();
  // A slot cut short: the other slot (the record before it) stands.
  const slots = readdirSync(dir).filter((f) => /^supplied-pool\.[ab]\.json$/.test(f)).map((f) => join(dir, f)).sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs);
  assert.equal(slots.length, 2);
  truncateSync(slots[0], Math.floor(statSync(slots[0]).size / 2));
  p = await make({ suppliedKeyBlobMinBytes: 0 });
  const vk2 = read("verifier");
  vk2[vk2.length - 1] ^= 1;
  await p.checkTransaction(tx, { keys: { count: { ...count(), verifierKey: vk2 } } }).catch(() => {});
  assert.equal(pooled(dir).filter((f) => f.endsWith(".verifier")).length, 1, `the key change released the old verifier: the record was read from the other slot: ${pooled(dir).join(", ")}`);
  assert.deepEqual(await p.keys.clear(), ["supplied:count"]);
  assert.deepEqual(pooled(dir).filter((f) => statSync(join(dir, f)).size > 0), [], "nothing left that the key manager cannot reach");
  p.close();
  // A file no record names (left by another worker) is swept when a pool opens.
  writeFileSync(join(dir, `supplied-${"ab".repeat(32)}.prover`), "x");
  p = await make({ suppliedKeyBlobMinBytes: 0 });
  assert.ok(!existsSync(join(dir, `supplied-${"ab".repeat(32)}.prover`)), "swept at open");
  p.close();
  // Room for the prover key alone: the part written is taken back, nothing unrecorded stays.
  const k = count();
  p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { quotaBytes: k.proverKey.length + 100 } });
  const r = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.equal(r.suppliedKeys.count.state, "framed");
  assert.deepEqual(r.bytes, framed);
  assert.deepEqual(pooled(dir).filter((f) => statSync(join(dir, f)).size > 0), [], "the written part taken back");
  p.close();
  // The record itself refused: the key framed, nothing written left, the record (the newest valid slot) as it was.
  const record = () => readdirSync(dir).filter((f) => /^supplied-pool\./.test(f)).map((f) => { try { return JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { return null; } })
    .filter((x) => x && sha(Buffer.from(x.body)) === x.sum).sort((a, b) => b.seq - a.seq)[0];
  const before = record();
  assert.ok(before, "a valid record");
  p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { refuseRecord: true } });
  const rr = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.equal(rr.suppliedKeys.count.state, "framed");
  assert.deepEqual(rr.bytes, framed);
  assert.deepEqual(pooled(dir).filter((f) => statSync(join(dir, f)).size > 0), []);
  assert.deepEqual(record(), before, "the newest valid record as it was (a refused write cuts only the other slot)");
});

test("R4, R5: a registered key above the threshold is read in place from the key manager's file (listed and counted once); its index refused reads as PnpStorageFullError, then it is proved in the call", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const framed = await framedBytes(make);
  let p = await make({ suppliedKeyBlobMinBytes: 0 });
  await p.keys.register({ id: "count:v1", location: "count", version: "1", material: count() });
  const r = await p.proveTransaction(tx, { keyIds: ["count:v1"], unstable: { seed: 42 } });
  assert.equal(r.suppliedKeys.count.state, "registered");
  assert.equal(r.suppliedKeys.count.k, 11);
  assert.deepEqual(r.bytes, framed);
  const listed = (await p.keys.list()).filter((k) => k.kind !== "builtin").map((k) => k.id);
  assert.deepEqual(listed, ["count:v1"], "listed once");
  assert.deepEqual(pooled(dir).filter((f) => !f.endsWith(".index.bin")), [], "no copy of its parts in the pool");
  assert.equal(pooled(dir).filter((f) => f.endsWith(".index.bin")).length, 1, "its index slot only");
  const again = await p.proveTransaction(tx, { keyIds: ["count:v1"], unstable: { seed: 42 } });
  assert.equal(again.suppliedKeys.count.state, "attached");
  // A sweep keeps a registered key's index slot; removing the key frees it.
  assert.deepEqual(await p.keys.prune(), []);
  assert.equal(pooled(dir).filter((f) => f.endsWith(".index.bin")).length, 1);
  assert.equal(await p.keys.remove("count:v1"), true);
  assert.deepEqual(pooled(dir), [], "its index slot swept with it");
  p.close();
  // Its index refused by the storage: the documented error (never an internal one), then into the call.
  p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { refuseIndexOf: sha(read("prover")) } });
  await p.keys.register({ id: "count:v1", location: "count", version: "1", material: count() });
  const err = await p.proveTransaction(tx, { keyIds: ["count:v1"], unstable: { seed: 42 } }).then(() => null, (e) => e);
  assert.ok(err instanceof PnpStorageFullError, `${err?.constructor?.name}: ${err?.message}`);
  const next = await p.proveTransaction(tx, { keyIds: ["count:v1"], unstable: { seed: 42 } });
  assert.equal(next.suppliedKeys.count.state, "framed", "read into the call");
  assert.deepEqual(next.bytes, framed);
});

test("R9: a transaction carved from the same buffer as a pooled key's parts survives the key's buffers going back", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  const framed = await framedBytes(make);
  const p = await make({ suppliedKeyBlobMinBytes: 0 });
  const k = count();
  const all = new Uint8Array(tx.length + k.proverKey.length + k.verifierKey.length + k.irSource.length);
  let at = 0;
  const carve = (b) => { all.set(b, at); const v = all.subarray(at, at + b.length); at += b.length; return v; };
  const txv = carve(tx);
  const keys = { count: { proverKey: carve(k.proverKey), verifierKey: carve(k.verifierKey), irSource: carve(k.irSource) } };
  const r = await p.proveTransaction(txv, { keys, unstable: { seed: 42 } });
  assert.deepEqual(r.bytes, framed);
  assert.equal(all.length > 0, true, "the page's buffer is the page's");
});

test("R8: close() while a proof runs in the worker settles the call (terminated, how closed) and busy goes false", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  const p = await make({});
  const run = p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } }).then(() => null, (e) => e);
  await new Promise((r) => setTimeout(r, 1500));
  assert.equal(p.busy, true);
  p.close();
  const err = await run;
  assert.ok(err instanceof PnpCancelledError, String(err));
  assert.equal(err.reason, "terminated");
  assert.equal(err.how, "closed");
  assert.equal(p.busy, false);
});

const digest12 = (b) => sha(b).slice(0, 12);

test("R11, item 1: a registered key read in place proves after every re-attach (a supplied key removed, a clear, a registered key removed) and after a call that did not name it", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  const framed = await framedBytes(make);
  const p = await make({ suppliedKeyBlobMinBytes: 0 });
  await p.keys.register({ id: "count:v1", location: "count", version: "1", material: count() });
  await p.keys.pin("count:v1");
  const prove = async (what) => {
    const r = await p.proveTransaction(tx, { keyIds: ["count:v1"], unstable: { seed: 42 } }).then((x) => x, (e) => assert.fail(`${what}: ${e.message}`));
    assert.equal(digest12(r.bytes), digest12(framed), what);
    return r.suppliedKeys.count.state;
  };
  assert.equal(await prove("first"), "registered");
  assert.equal(await prove("again"), "attached", "attached once a worker, while nothing detaches it");
  const other = { proverKey: new Uint8Array(1 << 20).fill(9), verifierKey: new Uint8Array([1]), irSource: new Uint8Array([2]) };
  // An unrelated supplied key removed (the module detached and re-attached).
  await p.prepareKeys({ other });
  assert.equal(await p.keys.remove("supplied:other"), true);
  assert.equal(await prove("after a supplied key's removal"), "registered", "attached again by the call that names it");
  // A clear (the registered key pinned, the supplied one evicted).
  await p.prepareKeys({ other });
  assert.deepEqual(await p.keys.clear(), ["supplied:other"]);
  assert.equal(await prove("after a clear"), "registered");
  // Another registered key read in place, then removed (its view forgotten, the module re-attached).
  await p.keys.register({ id: "spare:v1", location: "spare", version: "1", material: other });
  await p.proveTransaction(tx, { keyIds: ["count:v1", "spare:v1"], unstable: { seed: 42 } });
  assert.equal(await p.keys.remove("spare:v1"), true);
  assert.equal(await prove("after a registered key's removal"), "registered");
  // R12: a call that names no key for the location finds none there (not a closed file), and the next that names it proves.
  const err = await p.checkTransaction(tx, {}).then(() => null, (e) => e);
  assert.ok(err, "a call without the key does not prove with it");
  assert.match(err.message, /failed with -22: count: no key material/, err.message);
  assert.equal(await prove("after a call that did not name it"), "attached", "kept attached, hidden from the call that did not name it");
});

test("R14, item 3: a scratch write the storage refuses is PnpStorageFullError, and the pool (a pooled key, its index) is left as it is", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make, lines } = await setup(t);
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { refuseScratch: true }, totalBytes: 24 * 1048576 });
  const prep = await p.prepareKeys({ count: count() });
  assert.equal(prep.locations.count.staged, true);
  const before = pooled(dir).map((f) => `${f}:${statSync(join(dir, f)).size}`);
  assert.equal(before.length, 4);
  const err = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } }).then(() => null, (e) => e);
  assert.ok(err instanceof PnpStorageFullError, `${err?.name}: ${err?.message}`);
  assert.match(err.message, /refused a write of the proof/);
  assert.deepEqual(pooled(dir).map((f) => `${f}:${statSync(join(dir, f)).size}`), before, "the pool untouched");
  assert.ok((await p.keys.list()).some((k) => k.id === "supplied:count"));
  assert.ok(!lines.some((l) => /its key goes into the call|their keys go into the call/.test(l)), "no key framed for a scratch refusal");
});

test("item 4: a registered key of k=20 read in place asks for the ring before its proof (its k from the stored file's first bytes)", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  // The prover worker is the real one; the GPU agent a stand-in that answers ready (no device is driven: the key is a k=20 header, its proof fails at its index).
  const agents = [];
  const node = nodeWorkerFactory();
  const factory = (url, opts) => {
    if (!/gpu-agent/.test(String(url))) return node(url, opts);
    const w = {
      onmessage: null, onerror: null, onmessageerror: null,
      terminate() {},
      postMessage(m) {
        if (m?.cmd === "attach") {
          agents.push(m.profile);
          setTimeout(() => w.onmessage?.({ data: { ready: true, gpu: true, device: `stand-in ${agents.length}` } }), 0);
        }
      },
    };
    return w;
  };
  const enc = new TextEncoder();
  const tag = enc.encode("midnight:prover-key[v7](ir-source[v3-generic]):");
  const pk = new Uint8Array(tag.length + 1 + 64);
  pk.set(tag);
  pk[tag.length] = 64 << 2;
  pk[tag.length + 1] = 20;
  const p = await make({ suppliedKeyBlobMinBytes: 0, gpuNttMinLogN: 0, gpuNttListMinLogN: null }, { extra: { gpu: true, worker: factory, profile: { memoryBudgetBytes: 3072 * 1048576 } } });
  assert.equal(p.caps.gpu.ringMaxN, 1 << 15, "the create's ring");
  await p.keys.register({ id: "big:v1", location: "count", version: "1", material: { proverKey: pk, verifierKey: new Uint8Array([1]), irSource: new Uint8Array([2]) } });
  const err = await p.proveTransaction(tx, { keyIds: ["big:v1"], unstable: { seed: 42 } }).then(() => null, (e) => e);
  assert.ok(err, "the stand-in key does not prove");
  assert.equal(agents.length, 2, "a second agent, on a larger ring");
  assert.equal(p.caps.gpu.ringGrownForK, 20);
  assert.equal(p.caps.gpu.ringMaxN, 1 << 20);
});

test("R15, item 7: the record slots gone with the files intact: a pool that opens sweeps what no record names, and the key is written again", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make, lines } = await setup(t);
  let p = await make({ suppliedKeyBlobMinBytes: 0 });
  await p.checkTransaction(tx, { keys: { count: count() } });
  p.close();
  for (const f of readdirSync(dir).filter((f) => /^supplied-pool\./.test(f))) rmSync(join(dir, f));
  assert.equal(pooled(dir).length, 3, "the three parts (a check installs no index)");
  p = await make({ suppliedKeyBlobMinBytes: 0 });
  assert.equal(pooled(dir).length, 0, "swept at open: no record names them");
  assert.ok(lines.some((l) => /swept 3 supplied-key file\(s\) no record names/.test(l)));
  const r = await p.checkTransaction(tx, { keys: { count: count() } });
  assert.ok(r);
  assert.equal(pooled(dir).length, 3, "written again");
});

test("R2b: both record slots torn: the files are kept and checked by their digest, nothing swept in that worker; the next pool to open sweeps what the rebuilt record does not name", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make, lines } = await setup(t);
  let p = await make({ suppliedKeyBlobMinBytes: 0 });
  await p.checkTransaction(tx, { keys: { count: count() } });
  p.close();
  for (const f of readdirSync(dir).filter((f) => /^supplied-pool\./.test(f))) truncateSync(join(dir, f), Math.floor(statSync(join(dir, f)).size / 2));
  p = await make({ suppliedKeyBlobMinBytes: 0 });
  assert.equal(pooled(dir).length, 3, "kept while the record does not read");
  assert.ok(lines.some((l) => /record does not read: rebuilt as calls come, every file checked by its digest before use, nothing swept/.test(l)));
  const vk2 = read("verifier");
  vk2[vk2.length - 1] ^= 1;
  await p.checkTransaction(tx, { keys: { count: { ...count(), verifierKey: vk2 } } }).catch(() => {});
  assert.equal(pooled(dir).filter((f) => f.endsWith(".verifier")).length, 2, "the old verifier: no record named it, nothing swept in this worker");
  assert.deepEqual(await p.keys.clear(), ["supplied:count"]);
  p.close();
  p = await make({ suppliedKeyBlobMinBytes: 0 });
  assert.deepEqual(pooled(dir).filter((f) => statSync(join(dir, f)).size > 0), [], "the next pool to open swept the rest");
});

test("item 9: a failure the material cannot cause (a transaction that does not decode) checks nothing; one it can (a verifier gone bad) checks what the call read", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make, lines } = await setup(t);
  let p = await make({ suppliedKeyBlobMinBytes: 0 });
  await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  p.close();
  // Gone bad on disk, under a fresh worker (nothing of it cached in a module).
  const file = join(dir, pooled(dir).find((f) => f.endsWith(".verifier")));
  flip(file, statSync(file).size - 1);
  p = await make({ suppliedKeyBlobMinBytes: 0 });
  const n = lines.length;
  await assert.rejects(p.checkTransaction(new Uint8Array(64).fill(3), { keys: { count: count() } }));
  assert.ok(!lines.slice(n).some((l) => /checking what the call read/.test(l)), "a transaction that does not decode checks no material");
  const m = lines.length;
  await assert.rejects(p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } }));
  assert.ok(lines.slice(m).some((l) => /checking what the call read of count/.test(l)), lines.slice(m).join("\n"));
  assert.ok(lines.slice(m).some((l) => /does not verify against its record: dropped/.test(l)));
});

test("item 10: a registered key whose index slot the storage refuses gives the slot up while it is proved in the call", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { refuseIndexOf: sha(read("prover")) } });
  await p.keys.register({ id: "count:v1", location: "count", version: "1", material: count() });
  await assert.rejects(p.proveTransaction(tx, { keyIds: ["count:v1"], unstable: { seed: 42 } }), PnpStorageFullError);
  assert.deepEqual(pooled(dir).filter((f) => f.endsWith(".index.bin")), [], "its index slot released");
  const r = await p.proveTransaction(tx, { keyIds: ["count:v1"], unstable: { seed: 42 } });
  assert.equal(r.suppliedKeys.count.state, "framed");
  assert.deepEqual(pooled(dir).filter((f) => f.endsWith(".index.bin")), [], "none made while it is proved in the call");
});

test("R18, item 1: bytes prepared for a location with a registered key read in place, and the reverse: each call proves with the key it names", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  const framed = await framedBytes(make);
  const bad = () => {
    const vk = read("verifier");
    vk[vk.length - 1] ^= 1;
    return { ...count(), verifierKey: vk };
  };
  // Registered first, then other bytes prepared at the same location: the next keyIds proofs use the registered key.
  let p = await make({ suppliedKeyBlobMinBytes: 0 });
  await p.keys.register({ id: "count:v1", location: "count", version: "1", material: count() });
  const named = () => p.proveTransaction(tx, { keyIds: ["count:v1"], unstable: { seed: 42 } });
  assert.equal((await named()).suppliedKeys.count.state, "registered");
  const prep = await p.prepareKeys({ count: bad() });
  assert.equal(prep.locations.count.staged, true);
  for (const i of [1, 2]) {
    const r = await named().then((x) => x, (e) => assert.fail(`keyIds after prepareKeys #${i}: ${e.message}`));
    assert.equal(digest12(r.bytes), digest12(framed), `keyIds after prepareKeys #${i}: the registered key`);
  }
  p.close();
  // The reverse: pooled bytes at the location first, then a registered key named by keyIds, then the bytes again.
  p = await make({ suppliedKeyBlobMinBytes: 0 });
  await p.keys.register({ id: "count:v2", location: "count", version: "2", material: count() });
  await assert.rejects(p.proveTransaction(tx, { keys: { count: bad() }, unstable: { seed: 42 } }), "the pooled bytes' own proof does not verify");
  const r = await p.proveTransaction(tx, { keyIds: ["count:v2"], unstable: { seed: 42 } });
  assert.equal(r.suppliedKeys.count.state, "registered");
  assert.equal(digest12(r.bytes), digest12(framed), "the registered key, not the pooled bytes");
  await assert.rejects(p.proveTransaction(tx, { keys: { count: bad() }, unstable: { seed: 42 } }), "the bytes named again are the bytes used");
  const again = await p.proveTransaction(tx, { keyIds: ["count:v2"], unstable: { seed: 42 } });
  assert.equal(digest12(again.bytes), digest12(framed));
});

test("R16, item 2: a call that does not name a key read in place keeps every warm state: the next call that names it reads the key no more than a warm one", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { countSize: read("prover").length } });
  const total = () => (existsSync(join(dir, "reads.json")) ? Object.values(JSON.parse(readFileSync(join(dir, "reads.json"), "utf8"))).reduce((a, b) => a + b, 0) : 0);
  await p.keys.register({ id: "count:v1", location: "count", version: "1", material: count() });
  const other = new Uint8Array(readFileSync(join(fixtures, "claim-rewards.unproven")));
  const named = () => p.proveTransaction(tx, { keyIds: ["count:v1"], unstable: { seed: 42 } });
  const reads = async (f) => { const before = total(); await f(); return total() - before; };
  await named();
  const warm = await reads(named);
  assert.ok(warm > 0, "a proof reads its key");
  for (const i of [1, 2]) {
    assert.equal(await reads(() => p.checkTransaction(other, {})), 0, "a call that does not name it reads none of it");
    const after = await reads(named);
    assert.equal(after, warm, `alternation ${i}: ${after} bytes read against ${warm} warm`);
  }
  // And a call that needs the location without naming it finds no key material there (not a closed file).
  const err = await p.checkTransaction(tx, {}).then(() => null, (e) => e);
  assert.match(String(err?.message), /failed with -22: count: no key material/);
  assert.equal(await reads(named), warm, "named again: still warm");
});

test("item 3: storage exactly full: the refused index slot is the call's refusal, not the journal append the failed step makes after it", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const framed = await framedBytes(make);
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { refuseIndexOf: sha(read("prover")), fullAfterIndex: true } });
  const r = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  const refusals = readFileSync(join(dir, "refusals.log"), "utf8").trim().split("\n");
  assert.ok(refusals[0].endsWith(".index.bin") && refusals.includes("journal.bin"), `the index slot first, then the journal: ${refusals.join(", ")}`);
  assert.equal(r.suppliedKeys.count.state, "framed", "released and proved in the call");
  assert.deepEqual(r.bytes, framed);
});

test("a journal the storage refuses is not the call's failure: a good key proves, and a verifier gone bad is checked, dropped and healed as with room", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make, lines } = await setup(t);
  const framed = await framedBytes(make);
  let p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { refuseJournal: true } });
  const good = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.deepEqual(good.bytes, framed, "the journal's appends refused, the proof goes on");
  assert.ok(readFileSync(join(dir, "refusals.log"), "utf8").includes("journal.bin"), "the journal was refused");
  p.close();
  const file = join(dir, pooled(dir).find((f) => f.endsWith(".verifier")));
  flip(file, statSync(file).size - 1);
  p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { refuseJournal: true } });
  const n = lines.length;
  const err = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } }).then(() => null, (e) => e);
  assert.ok(err && !(err instanceof PnpStorageFullError), `the proof's own failure, not the journal's refusal: ${err?.name}: ${err?.message}`);
  assert.ok(lines.slice(n).some((l) => /does not verify against its record: dropped/.test(l)), lines.slice(n).join("\n"));
  const healed = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.equal(healed.suppliedKeys.count.state, "written");
  assert.deepEqual(healed.bytes, framed);
});

test("item 4: an index slot refused for a pooled key the call used without naming it (attached by an earlier call) releases that key", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const framed = await framedBytes(make);
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { refuseIndexOf: sha(read("prover")) } });
  await p.checkTransaction(tx, { keys: { count: count() } });
  assert.ok((await p.keys.list()).some((k) => k.id === "supplied:count"), "pooled and attached by the check");
  const err = await p.proveTransaction(tx, { unstable: { seed: 42 } }).then(() => null, (e) => e);
  assert.ok(err instanceof PnpStorageFullError, `${err?.name}: ${err?.message}`);
  assert.match(err.message, /attached by an earlier call: released/);
  assert.ok(!(await p.keys.list()).some((k) => k.id === "supplied:count"), "released");
  assert.deepEqual(pooled(dir).filter((f) => statSync(join(dir, f)).size > 0), []);
  const r = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.equal(r.suppliedKeys.count.state, "framed");
  assert.deepEqual(r.bytes, framed);
});


// ---------------------------------------------------------------------------
// Room made by letting the least recently used pooled keys go (`usedAt`), once
// per refused write, only where that can make room: never the call's own key, a
// key this worker holds attached (a transaction may walk it unnamed), a pinned
// one or a registered one. Keys pooled by an earlier worker are what is let go.
// ---------------------------------------------------------------------------
const fakeKey = (mib, b) => ({ proverKey: new Uint8Array(mib << 20).fill(b), verifierKey: new Uint8Array([b]), irSource: new Uint8Array([b + 1]) });
/** Pool `keys` (in turn) with a prover of its own, then close it: a later prover's worker holds none of them attached. */
async function pooledBefore(make, opts, ...keys) {
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  for (const k of keys) { await p.prepareKeys(k); await new Promise((r) => setTimeout(r, 5)); }
  p.close();
}

test("eviction: a key the storage has no room for takes the room of the least recently used pooled keys (pooled by an earlier worker), and the call says which", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make, lines } = await setup(t);
  const opts = { args: { quotaBytes: 24 << 20 }, totalBytes: 64 * 1048576, fetch: false };
  await pooledBefore(make, opts, { A: fakeKey(12, 1) }, { C: fakeKey(4, 5) });
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  // A is the older, and its 12 MiB are what B's 12 MiB need: C stays.
  const r = await p.prepareKeys({ B: fakeKey(12, 3) });
  assert.equal(r.locations.B.staged, true, JSON.stringify(r.locations.B));
  assert.equal(r.locations.B.state, "written");
  assert.deepEqual(r.evicted.map((e) => e.location), ["A"]);
  assert.ok(r.evicted[0].bytes >= 12 << 20);
  const listed = (await p.keys.list()).map((k) => k.id);
  assert.ok(!listed.includes("supplied:A") && listed.includes("supplied:C") && listed.includes("supplied:B"), listed.join(", "));
  assert.ok(lines.some((l) => /A: its pooled key let go for room/.test(l)));
  assert.ok(!pooled(dir).some((f) => f.includes(sha(fakeKey(12, 1).proverKey))), "A's files gone");
});

test("eviction never lets go of a key this worker holds attached: a transaction that walks it without naming it proves as before (the bytes of the first call)", { skip, timeout: 300_000 }, async (t) => {
  const { make, lines } = await setup(t);
  const parts = read("prover").length + read("verifier").length + read("bzkir").length;
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { quotaBytes: parts + (14 << 20) } });
  const r1 = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  // The second call names only an unrelated B the storage refuses; count is attached from the first and walked unnamed.
  const r2 = await p.proveTransaction(tx, { keys: { B: fakeKey(8, 3) }, unstable: { seed: 42 } });
  assert.deepEqual(Buffer.from(r2.bytes), Buffer.from(r1.bytes));
  assert.deepEqual(r2.evicted ?? [], []);
  assert.ok(!lines.some((l) => /count: its pooled key let go/.test(l)));
});

test("eviction that cannot make room lets nothing go: the key into the call or PnpStorageFullError, as before", { skip, timeout: 300_000 }, async (t) => {
  const { make, lines } = await setup(t);
  const opts = { args: { quotaBytes: 20 << 20 }, totalBytes: 64 * 1048576, fetch: false };
  await pooledBefore(make, opts, { A: fakeKey(10, 1) });
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  // 30 MiB cannot fit a 20 MiB quota even with A gone.
  const r1 = await p.prepareKeys({ B: fakeKey(30, 3) });
  assert.equal(r1.locations.B.staged, false);
  assert.deepEqual(r1.evicted, []);
  // Asked again (B framed by now): still nothing let go.
  const r2 = await p.prepareKeys({ B: fakeKey(30, 3) });
  assert.deepEqual(r2.evicted, []);
  assert.ok((await p.keys.list()).some((k) => k.id === "supplied:A"), "A stays");
  assert.ok(!lines.some((l) => /let go for room/.test(l)));
});

test("eviction that cannot make room (the other key pinned): nothing let go", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  const opts = { args: { quotaBytes: 20 << 20 }, totalBytes: 64 * 1048576, fetch: false };
  await pooledBefore(make, opts, { A: fakeKey(10, 1) });
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  await p.keys.pin("supplied:A");
  const r = await p.prepareKeys({ B: fakeKey(16, 3) });
  assert.equal(r.locations.B.staged, false);
  assert.match(r.locations.B.error, /no room/);
  assert.deepEqual(r.evicted, []);
  assert.ok((await p.keys.list()).some((k) => k.id === "supplied:A"), "the pinned key stays");
});

test("pins that cannot be read (a catalogue that does not parse): nothing is let go", { skip, timeout: 300_000 }, async (t) => {
  const { dir, make } = await setup(t);
  const opts = { args: { quotaBytes: 24 << 20 }, totalBytes: 64 * 1048576, fetch: false };
  await pooledBefore(make, opts, { A: fakeKey(12, 1) });
  writeFileSync(join(dir, "managed-keys", "catalogue.json"), "{ not json");
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  const r = await p.prepareKeys({ B: fakeKey(12, 3) });
  assert.deepEqual(r.evicted, []);
  assert.equal(r.locations.B.staged, false);
  assert.ok(pooled(dir).some((f) => f.includes(sha(fakeKey(12, 1).proverKey))), "A's files stay");
});

test("eviction leaves registered keys alone, and never the call's own key", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  // (The test store counts the pool's files against its quota, not the key manager's. Where the store says nothing of its
  // room, what may be let go must cover the whole need: A is as large as B.)
  const opts = { args: { quotaBytes: 18 << 20 }, totalBytes: 64 * 1048576, fetch: false };
  await pooledBefore(make, opts, { A: fakeKey(12, 1) });
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  await p.keys.register({ id: "reg:v1", location: "reg", version: "1", material: fakeKey(8, 7) });
  // The call names A and B: A is the call's own and is not let go for B.
  const own = await p.prepareKeys({ A: fakeKey(12, 1), B: fakeKey(12, 3) });
  assert.deepEqual(own.evicted, [], "the call's own key kept");
  assert.equal(own.locations.B.staged, false);
  // A fresh worker, a call naming only B: A goes; the registered key is not the pool's to let go.
  p.close();
  const q = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  const r = await q.prepareKeys({ B: fakeKey(12, 3) });
  assert.deepEqual(r.evicted.map((e) => e.location), ["A"]);
  assert.equal(r.locations.B.state, "written");
  assert.ok((await q.keys.list()).map((k) => k.id).includes("reg:v1"), "the registered key stays");
});

for (const order of [["A", "count"], ["count", "A"]]) {
  test(`one prepareKeys naming ${order.join(" then ")}: its own A is never let go for count's index, whatever the order`, { skip, timeout: 300_000 }, async (t) => {
    const { dir, make } = await setup(t);
    const parts = read("prover").length + read("verifier").length + read("bzkir").length;
    const p = await make({ suppliedKeyBlobMinBytes: 0 }, { args: { quotaBytes: (8 << 20) + parts + (6 << 20) } });
    const keys = {};
    for (const l of order) keys[l] = l === "A" ? fakeKey(8, 9) : count();
    const r = await p.prepareKeys(keys);
    assert.ok(!r.evicted.some((e) => e.location === "A"), JSON.stringify(r.evicted));
    assert.ok(pooled(dir).some((f) => f.includes(sha(fakeKey(8, 9).proverKey))) || r.locations.A.staged === false, "A's files there if it says written");
  });
}

test("eviction for a key index the storage refused during prepareKeys: room made from a key an earlier worker pooled, the install tried once more", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  // Room for an older 16 MiB key and the count key's parts, not for its 9.8 MiB index beside them; X covers the index's
  // estimated need (twice the prover key, at least 16 MiB, less what the refused install wrote).
  const parts = read("prover").length + read("verifier").length + read("bzkir").length;
  const opts = { args: { quotaBytes: (16 << 20) + parts + (6 << 20) }, totalBytes: 512 * 1048576 };
  await pooledBefore(make, opts, { X: fakeKey(16, 9) });
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  const r = await p.prepareKeys({ count: count() });
  assert.equal(r.locations.count.staged, true, JSON.stringify(r.locations.count));
  assert.equal(r.locations.count.error, undefined, JSON.stringify(r.locations.count));
  assert.equal(r.locations.count.k, 11);
  assert.deepEqual(r.evicted.map((e) => e.location), ["X"]);
});

test("eviction for a key index the storage refused during a proof: room made, the call tried once more in the same worker, the same bytes", { skip, timeout: 300_000 }, async (t) => {
  const { make, lines } = await setup(t);
  const framed = await framedBytes(make);
  const parts = read("prover").length + read("verifier").length + read("bzkir").length;
  const opts = { args: { quotaBytes: (12 << 20) + parts + (6 << 20) }, totalBytes: 512 * 1048576 };
  await pooledBefore(make, opts, { X: fakeKey(12, 9) });
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  const r = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.deepEqual(r.evicted.map((e) => e.location), ["X"]);
  assert.equal(r.suppliedKeys.count.state, "written", JSON.stringify(r.suppliedKeys.count));
  assert.ok(lines.some((l) => /room made for the key index of count: the call tried once more/.test(l)), "retried in the worker");
  assert.deepEqual(Buffer.from(r.bytes), Buffer.from(framed), "the bytes of the key in the call");
  assert.ok(!(await p.keys.list()).some((k) => k.id === "supplied:X"));
});

test("a call that fails after letting keys go still says which (evicted on its rejection)", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  const opts = { args: { quotaBytes: 24 << 20 }, totalBytes: 64 * 1048576, fetch: false };
  await pooledBefore(make, opts, { A: fakeKey(12, 1) });
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  // B goes to the pool (A let go for it), then the transaction does not decode.
  const err = await p.proveTransaction(new Uint8Array([1, 2, 3]), { keys: { B: fakeKey(12, 3) } }).then(() => null, (e) => e);
  assert.ok(err instanceof Error, String(err));
  assert.deepEqual((err.evicted ?? []).map((e) => e.location), ["A"]);
});

test("a proof is the same bytes at another memory budget (the ladder's step down changes the worker's memory budget and ceiling, never the proof)", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  const framed = await framedBytes(make);
  const p = await make({ suppliedKeyBlobMinBytes: Infinity }, { totalBytes: 96 * 1048576 });
  const r = await p.proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } });
  assert.deepEqual(Buffer.from(r.bytes), Buffer.from(framed));
});

test("an estimate that lets a key go says so itself; the next, unrelated call reports nothing it did not do", { skip, timeout: 300_000 }, async (t) => {
  const { make } = await setup(t);
  const opts = { args: { quotaBytes: 24 << 20 }, totalBytes: 64 * 1048576, fetch: false };
  await pooledBefore(make, opts, { A: fakeKey(12, 1) });
  const p = await make({ suppliedKeyBlobMinBytes: 0 }, opts);
  const claim = new Uint8Array(readFileSync(join(fixtures, "claim-rewards.unproven")));
  const est = await p.estimateTransaction(claim, { keys: { B: fakeKey(12, 3) } }).then((r) => r, (e) => e);
  const reported = est instanceof Error ? est.evicted : est.evicted;
  assert.deepEqual((reported ?? []).map((e) => e.location), ["A"], String(est instanceof Error ? est.message : JSON.stringify(est).slice(0, 200)));
  const chk = await p.checkTransaction(claim).then((r) => r, (e) => e);
  assert.equal(chk.evicted, undefined, "the check let nothing go");
});
