import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, writeFile, rename, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KeyManager } from "@cardananium/prover-core/keys";

const material = (byte = 1) => ({ proverKey: new Uint8Array([byte, 2, 3]), verifierKey: new Uint8Array([4, byte]), irSource: new Uint8Array([byte]) });
const entry = (id, extra = {}) => ({ id, location: "app/" + id, material: material(), ...extra });
async function setup(t) {
  const directory = await mkdtemp(join(tmpdir(), "pnp-managed-keys-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const storage = {
    scope: directory,
    async read(name) { try { return new Uint8Array(await readFile(join(directory, name))); } catch (e) { if (e.code === "ENOENT") return null; throw e; } },
    async write(name, bytes) { await writeFile(join(directory, name + ".tmp"), bytes); await rename(join(directory, name + ".tmp"), join(directory, name)); },
    async remove(name) { await rm(join(directory, name), { force: true }); },
    list: () => readdir(directory),
  };
  return { storage, manager: new KeyManager(storage), directory };
}

test("registered public material survives a new manager, resolves by id, and is physically removed", async t => {
  const { manager, storage } = await setup(t);
  const first = await manager.register(entry("counter:v1", { version: "v1", location: "app/counter" }));
  assert.equal(first.bytes, 6);
  assert.deepEqual(Object.keys(first.sha256).sort(), ["irSource", "proverKey", "verifierKey"]);
  const reopened = new KeyManager(storage);
  assert.deepEqual(await reopened.list(), [first]);
  await reopened.withKeys([first.id], undefined, async keys => assert.deepEqual(keys["app/counter"], material()));
  assert.equal(await reopened.remove(first.id), true);
  assert.equal(await manager.get(first.id), null);
  assert.deepEqual(await storage.list(), ["catalogue.json"]);
});

test("identities are immutable, trusted hashes are checked, and damaged material never reaches proving", async t => {
  const { manager, storage } = await setup(t);
  const first = await manager.register(entry("one"));
  assert.deepEqual(await manager.register(entry("one")), first);
  await assert.rejects(manager.register(entry("one", { material: material(8) })), /another key/);
  assert.throws(() => manager.register(entry("bad", { sha256: { proverKey: "0".repeat(64) } })), /SHA-256/);
  assert.throws(() => manager.register(entry("builtin:bad")), /built-in/);
  assert.throws(() => manager.register(entry("bad", { location: "midnight/zswap/spend" })), /built-in/);
  const file = (await storage.list()).find(n => n.endsWith(".bin"));
  await storage.write(file, new Uint8Array([1]));
  let called = false;
  await assert.rejects(manager.withKeys(["one"], undefined, async () => { called = true; }), /corrupt/);
  assert.equal(called, false);
});

test("quota persists, evicts least recently used keys, and protects pinned material", async t => {
  const { manager, storage } = await setup(t);
  await manager.register(entry("a"));
  await manager.register(entry("b"));
  await new Promise(resolve => setTimeout(resolve, 5));
  await manager.withKeys(["a"], undefined, async () => {});
  const stats = await manager.setQuota(6);
  assert.equal(stats.quotaBytes, 6);
  assert.deepEqual((await manager.list()).map(k => k.id), ["a"]);
  await manager.pin("a");
  await assert.rejects(manager.register(entry("c")), /quota/);
  await assert.rejects(manager.setQuota(0), /quota/);
  assert.equal((await new KeyManager(storage).stats()).quotaBytes, 6);
  await assert.rejects(manager.remove("a"), /pinned/);
  assert.deepEqual(await manager.clear(), []);
  assert.equal(await manager.remove("a", { force: true }), true);
  assert.deepEqual(await storage.list(), ["catalogue.json"]);
});

test("remove waits for the proof using that key, including across manager instances", async t => {
  const { manager, storage } = await setup(t);
  await manager.register(entry("one"));
  let finish, entered;
  const inside = new Promise(resolve => { entered = resolve; });
  const proof = manager.withKeys(["one"], undefined, async () => { entered(); await new Promise(resolve => { finish = resolve; }); });
  await inside;
  let removed = false;
  const removal = new KeyManager(storage).remove("one").then(() => { removed = true; });
  await new Promise(resolve => setTimeout(resolve, 5));
  assert.equal(removed, false);
  assert.ok((await storage.list()).some(n => n.endsWith(".bin")));
  finish(); await proof; await removal;
  assert.equal(await manager.get("one"), null);
});

test("a failed catalogue commit preserves previous keys; the next mutation collects abandoned blobs", async t => {
  const { manager, storage } = await setup(t);
  await manager.register(entry("one")); await manager.setQuota(6);
  const write = storage.write;
  storage.write = async (name, bytes) => { if (name === "catalogue.json") throw new Error("disk full"); return write(name, bytes); };
  await assert.rejects(manager.register(entry("two")), /disk full/);
  storage.write = write;
  assert.deepEqual((await manager.list()).map(k => k.id), ["one"]);
  await manager.withKeys(["one"], undefined, async keys => assert.deepEqual(keys["app/one"], material()));
  await manager.prune();
  assert.equal((await storage.list()).filter(n => n.endsWith(".bin")).length, 1);
});

test("unknown and ambiguous key ids fail before proving; versions coexist", async t => {
  const { manager } = await setup(t);
  await manager.register(entry("v1", { location: "app/counter", version: "1" }));
  await manager.register(entry("v2", { location: "app/counter", version: "2", material: material(2) }));
  const fail = () => { throw new Error("must not prove"); };
  await assert.rejects(manager.withKeys(["missing"], undefined, fail), /unknown key/);
  await assert.rejects(manager.withKeys(["v1", "v2"], undefined, fail), /multiple keys/);
  await assert.rejects(manager.withKeys(["v1"], { "app/counter": material() }, fail), /multiple keys/);
  await manager.withKeys(["v2"], undefined, async keys => assert.deepEqual(keys["app/counter"], material(2)));
});

test("built-ins are listed from the host and protected until explicitly unpinned or force-removed", async t => {
  const { manager, storage } = await setup(t);
  let present = true;
  storage.builtins = async () => present ? [{ id: "builtin:midnight/test", location: "midnight/test", version: "network", kind: "builtin", bytes: 50, pinned: true, createdAt: 0, lastUsedAt: 0, sha256: { proverKey: "a".repeat(64), verifierKey: "b".repeat(64), irSource: "c".repeat(64) } }] : [];
  storage.removeBuiltin = async () => { present = false; };
  assert.equal((await manager.list())[0].kind, "builtin");
  await assert.rejects(manager.setQuota(0), /quota/);
  await assert.rejects(manager.remove("builtin:midnight/test"), /pinned/);
  await manager.pin("builtin:midnight/test", false);
  assert.deepEqual(await manager.prune({ maxBytes: 0 }), ["builtin:midnight/test"]);
  assert.equal((await manager.stats()).bytes, 0);
});

test("withKeys' byFile: a large registered key comes as its stored file (not read, not hashed), the rest as bytes; storedFiles names the files", async t => {
  const { manager, storage } = await setup(t);
  const big = await manager.register(entry("big:v1", { location: "app/big", material: { proverKey: new Uint8Array(64).fill(5), verifierKey: new Uint8Array([6]), irSource: new Uint8Array([7]) } }));
  const small = await manager.register(entry("small:v1", { location: "app/small" }));
  let read = 0;
  const counted = new KeyManager({ ...storage, async read(name) { if (name !== "catalogue.json") read++; return storage.read(name); } });
  await counted.withKeys([big.id, small.id], undefined, async (keys, files) => {
    assert.deepEqual(Object.keys(keys), ["app/small"]);
    assert.deepEqual(Object.keys(files), ["app/big"]);
    const f = files["app/big"];
    assert.equal(f.id, big.id);
    assert.equal(f.bytes, 66);
    assert.deepEqual(f.sha256, big.sha256);
    assert.match(f.file, /^key-[0-9a-f]{64}-[0-9a-f]{64}\.bin$/);
    const raw = await storage.read(f.file);
    assert.equal(raw.length, f.bytes + 12, "the parts each behind a u32 length");
    assert.equal(new DataView(raw.buffer, raw.byteOffset).getUint32(0, true), 64);
  }, { byFile: (r) => r.bytes >= 64 });
  assert.equal(read, 1, "only the small key's file was read");
  assert.equal((await counted.get(big.id)).lastUsedAt >= big.lastUsedAt, true, "its use recorded");
  assert.deepEqual((await counted.storedFiles()).length, 2);
});

test("a supplied key's pin is the manager's, its last use stays its host's (pin does not freeze it)", async t => {
  const { storage } = await setup(t);
  let usedAt = 1000;
  const supplied = () => [{ id: "supplied:app/x", location: "app/x", version: "supplied", kind: "supplied", bytes: 10, pinned: false, sha256: { proverKey: "a".repeat(64), verifierKey: "b".repeat(64), irSource: "c".repeat(64) }, createdAt: usedAt, lastUsedAt: usedAt }];
  const manager = new KeyManager({ ...storage, builtins: async () => supplied(), removeBuiltin: async () => {} });
  const pinned = await manager.pin("supplied:app/x");
  assert.equal(pinned.pinned, true);
  usedAt = 5000;
  const now = (await manager.list()).find((k) => k.id === "supplied:app/x");
  assert.equal(now.pinned, true);
  assert.equal(now.lastUsedAt, 5000);
  await assert.rejects(manager.withKeys(["supplied:app/x"], undefined, async () => {}), /pass that material as keys/);
});

test("a key given as files is imported by the storage and recorded as its bytes would be", async t => {
  const { storage, directory } = await setup(t);
  const { createHash } = await import("node:crypto");
  const sha = b => createHash("sha256").update(b).digest("hex");
  const imports = [];
  // The host's import: the files streamed into the stored file `<prefix>-<digest>.bin`
  // (here read whole; a host never holds them), the digest the packed form's.
  storage.importFiles = async (prefix, files) => {
    imports.push([prefix, files]);
    const parts = await Promise.all([files.proverKey, files.verifierKey, files.irSource].map(p => readFile(p)));
    const packed = Buffer.concat(parts.flatMap(b => { const n = Buffer.alloc(4); n.writeUInt32LE(b.length); return [n, b]; }));
    const digest = sha(packed);
    const file = `${prefix}-${digest}.bin`;
    await writeFile(join(directory, file), packed);
    return { file, digest, bytes: parts.map(b => b.length), sha256: { proverKey: sha(parts[0]), verifierKey: sha(parts[1]), irSource: sha(parts[2]) } };
  };
  const manager = new KeyManager(storage);
  const m = material(7);
  const dir = await mkdtemp(join(tmpdir(), "pnp-key-files-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const files = { proverKey: join(dir, "k.prover"), verifierKey: join(dir, "k.verifier"), irSource: join(dir, "k.bzkir") };
  for (const p of ["proverKey", "verifierKey", "irSource"]) await writeFile(files[p], m[p]);
  const fromFiles = await manager.register({ id: "files:v1", location: "app/files", material: files });
  assert.equal(imports.length, 1);
  assert.equal(fromFiles.bytes, 6);
  assert.deepEqual(fromFiles.sha256, { proverKey: sha(m.proverKey), verifierKey: sha(m.verifierKey), irSource: sha(m.irSource) });
  // The same key from bytes is the same record: one digest for both forms.
  assert.deepEqual(await manager.register({ id: "files:v1", location: "app/files", material: m }), fromFiles);
  await manager.withKeys(["files:v1"], undefined, async keys => assert.deepEqual(keys["app/files"], m));
  // Other files under the id are refused and not kept; a pinned digest that does not match is refused.
  const other = { ...files, proverKey: join(dir, "other.prover") };
  await writeFile(other.proverKey, new Uint8Array([9, 9]));
  await assert.rejects(manager.register({ id: "files:v1", location: "app/files", material: other }), /another key/);
  await assert.rejects(manager.register({ id: "files:v2", location: "app/files", material: files, sha256: { irSource: "0".repeat(64) } }), /SHA-256 mismatch/);
  assert.equal((await storage.list()).filter(n => n.endsWith(".bin")).length, 1);
  // A host without an import takes bytes only.
  delete storage.importFiles;
  await assert.rejects(new KeyManager(storage).register({ id: "files:v3", location: "app/files", material: files }), /bytes only/);
});
