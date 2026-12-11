// The deployed keys' indexes, installed by the loader: `installDeployedKey` on
// each of the three proving locations — `pnpw_key_install` on the network's own
// `.prover` framing, `pnp_tx::install_index` into the location's pool slot —
// leaves, past the slot's 64 KiB header, exactly the bytes
// `pnp_artefacts::index::install` (and `pnp_context_prepare`) leave in
// `pnp-key-index/<digest>.index` beside the artefact, and in the header exactly
// the `.head` file: the SHA-256 of both is compared with the cache's copies,
// per key. A second `installDeployedKey` reopens (no reinstall); `keyRelease`
// and a fresh instance over the same store reopen too; a stale slot (its header
// zeroed, or its index another format's or another artefact's) is installed
// again, not trusted and not refused. Skipped by name without the module, the
// artefacts, or the native index files (those come from any native prepare
// of the three keys — `cargo test --release -p pnp-ffi --test tx` leaves
// them).
import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, openSync, readSync, writeSync, closeSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";
import { load, manifestFor, txBlobIds, deployedSet } from "../../../packages/core/src/pnp-loader.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");
const MODULE = join(ROOT, "web", "out", "pnp_wasm.wasm");
const cacheDir = () =>
  process.env.MIDNIGHT_PP ??
  (process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "midnight", "zk-params") : join(homedir(), ".cache", "midnight", "zk-params"));
const HEADER = 65536;
const sha = (b) => createHash("sha256").update(b).digest("hex");

const manifest = manifestFor("testnet-02");
const paths = deployedSet(manifest);
const missing = paths.filter((p) => !existsSync(join(cacheDir(), p)));
const why = !existsSync(MODULE) ? `no ${MODULE} (./scripts/build-wasm.sh)` : missing.length ? `run ./ci/fetch-artefacts.sh (${missing.join(", ")} not in ${cacheDir()})` : false;

test("the loader-installed index of each deployed key is the native install's, byte for byte", { skip: why }, async () => {
  const store = fileStore(mkdtempSync(join(tmpdir(), "pnp-tx-index-")));
  const blobs = txBlobIds(manifest);
  for (const [path, id] of Object.entries(blobs.ids)) copyFileSync(join(cacheDir(), path), store.path(id));
  const pnp = await load(new Uint8Array(readFileSync(MODULE)), store, null, { maxPages: 16384 });
  pnp.setLedgerVersion(8); // the testnet-02 (ledger 8) keys
  const attached = pnp.attachTxKeys({ keys: blobs.keys, srs: blobs.srs, indexes: blobs.indexes, threads: 1 });
  assert.deepEqual([attached.locations, attached.srs, attached.indexes], [3, 3, 3]);
  const pinned = [];
  for (const [location, key] of Object.entries(blobs.keys)) {
    const t0 = Date.now();
    const r = pnp.installDeployedKey({ location });
    const ms = Date.now() - t0;
    assert.equal(r.reopened, false, `${location}: installed into an empty slot`);
    assert.equal(r.deployed, true);
    assert.equal(r.k, key.k);
    assert.equal(r.slot, blobs.indexes[location]);
    assert.ok(r.columns > 0 && r.indexBytes > 0);
    const slot = readFileSync(store.path(r.slot));
    // The slot's header: a zero word (a build of the key index's format
    // before reads it as "no head" and installs over the slot), the head's
    // length, the head.
    assert.equal(slot.readUInt32LE(0), 0, `${location}: the slot begins with the zero word`);
    const headLen = slot.readUInt32LE(4);
    const head = slot.subarray(8, 8 + headLen), index = slot.subarray(HEADER);
    assert.ok(headLen > 44 && headLen <= HEADER - 8, `a head of ${headLen} bytes`);
    assert.equal(index.length, r.indexBytes, "the index past the header is exactly the store's reserved bytes");
    const prover = join(cacheDir(), manifest.keys.find((k) => k.location === location).files.prover.path);
    const native = join(dirname(prover), "pnp-key-index");
    const ni = join(native, `${r.digest}.index`), nh = join(native, `${r.digest}.head`);
    if (existsSync(ni) && existsSync(nh)) {
      const a = readFileSync(ni), b = readFileSync(nh);
      assert.equal(index.length, a.length, `${location}: the index length is the native file's`);
      assert.equal(sha(index), sha(a), `${location}: the index bytes are the native ${r.digest.slice(0, 12)}….index`);
      assert.equal(sha(head), sha(b), `${location}: the head is the native .head`);
      pinned.push(location);
    }
    console.log(`  ${location}: k=${r.k}, ${r.columns} columns, ${(r.indexBytes / 1048576).toFixed(1)} MiB in ${ms} ms; index sha256 ${sha(index).slice(0, 16)}… head sha256 ${sha(head).slice(0, 16)}… ${existsSync(ni) ? "== native" : "(no native index beside the artefact; not pinned)"}`);
    pnp.keyRelease(r.handle);
    const again = pnp.installDeployedKey({ location });
    assert.equal(again.reopened, true, `${location}: the second install reopens`);
    assert.equal(again.digest, r.digest);
    pnp.keyRelease(again.handle);
    // A zeroed header is "not installed": the next call installs again
    // and the bytes are the same. (Both of its words: the first is zero as
    // it stands, the head's length is the second.)
    const fd = openSync(store.path(r.slot), "r+");
    writeSync(fd, Buffer.alloc(8), 0, 8, 0);
    closeSync(fd);
    const third = pnp.installDeployedKey({ location });
    assert.equal(third.reopened, false, `${location}: a zeroed header is installed again`);
    assert.equal(sha(readFileSync(store.path(r.slot)).subarray(HEADER)), sha(index), `${location}: the reinstall writes the same bytes`);
    pnp.keyRelease(third.handle);
    // So is a slot whose index these bytes cannot use: one of another
    // format (the head's magic ends in the format; a build of the format
    // before left its own index there) and one for other bytes (the head's
    // digest: the location's key was replaced). With or without the
    // remembered digest the open answers "not installed" and the install
    // goes over the slot — a store error here would end the product's start
    // for everyone who kept an index across a build.
    const flip = (at) => (fd) => {
      const byte = Buffer.alloc(1);
      readSync(fd, byte, 0, 1, at);
      byte[0] ^= 3;
      writeSync(fd, byte, 0, 1, at);
    };
    // A slot as a build of the format before wrote it: the head's length
    // first, the head — its magic's format 1 — right after it.
    const formatBefore = (fd) => {
      const old = Buffer.concat([Buffer.alloc(4), Buffer.from(head)]);
      old.writeUInt32LE(headLen, 0);
      old[4 + 7] = 1;
      writeSync(fd, old, 0, old.length, 0);
    };
    for (const [what, spoil] of [["a slot of the format before", formatBefore], ["another format's head", flip(8 + 7)], ["another artefact's index", flip(8 + 8)]]) {
      for (const digestHint of [null, r.digest]) {
        const fd = openSync(store.path(r.slot), "r+");
        spoil(fd);
        closeSync(fd);
        const next = pnp.installDeployedKey({ location, digestHint });
        assert.equal(next.reopened, false, `${location}: ${what} in the slot is installed over, not reopened (hint ${digestHint ? "given" : "none"})`);
        assert.equal(next.digest, r.digest);
        const after = readFileSync(store.path(r.slot));
        assert.equal(sha(after.subarray(8, 8 + after.readUInt32LE(4))), sha(head), `${location}: ${what}: the head after the reinstall`);
        assert.equal(sha(after.subarray(HEADER)), sha(index), `${location}: ${what}: the index after the reinstall`);
        pnp.keyRelease(next.handle);
      }
    }
  }
  console.log(`  pinned against the native install: ${pinned.length} of 3 (${pinned.join(", ") || "none — no pnp-key-index beside the artefacts"})`);
  // A fresh instance over the same store reopens every slot: the index
  // outlives the module, which is what the slot is for.
  pnp.detachTxKeys();
  const pnp2 = await load(new Uint8Array(readFileSync(MODULE)), store, null, { maxPages: 16384 });
  pnp2.setLedgerVersion(8);
  pnp2.attachTxKeys({ keys: blobs.keys, srs: blobs.srs, indexes: blobs.indexes, threads: 1 });
  for (const location of Object.keys(blobs.keys)) {
    const t0 = Date.now();
    const r = pnp2.installDeployedKey({ location });
    assert.equal(r.reopened, true, `${location}: a fresh instance reopens the slot`);
    console.log(`  ${location}: reopened by a fresh instance in ${Date.now() - t0} ms`);
    pnp2.keyRelease(r.handle);
  }
  pnp2.detachTxKeys();
  store.close();
  rmSync(store.dir, { recursive: true, force: true });
});
