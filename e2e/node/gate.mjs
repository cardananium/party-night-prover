// THE GATE: a proof produced off-native must be byte-identical to the native
// one.
//
// It is not a "similar number" check and it is not a self-comparison. The
// module proves through `pnp_conformance::proof_bytes` — the same function the
// committed goldens were recorded through — and this script
// compares the digest it produces against
// `rust/crates/test/pnp-conformance/goldens/proofs.txt`, read from disk. So a pass means
// the wasm build reproduced the exact transcript the native build committed,
// and the two cannot drift apart without this failing.
//
//   node e2e/node/gate.mjs [path/to/pnp_wasm_stand.wasm]
//   node e2e/node/gate.mjs --paged [--budgets 262144,67108864]
//   node e2e/node/gate.mjs --tx [--tx-max-pages 16384] [--tx-keys web/out/tx-keys] [path/to/pnp_wasm_stand.wasm]
//
// `--tx` adds the TRANSACTION
// gate: the one module (the stand build, `pnp_wasm_stand.wasm`: it carries the
// transaction exports and the seeded entry point; `scripts/build-wasm.sh stand`)
// proves every fixture of
// `pnp-conformance/fixtures/tx/*.unproven` through `pnpw_prove_tx_seeded`
// at the seed `goldens/tx.txt` records for it — `pnp_tx::Prover` on the
// module's `OpfsHost`, the same paged contexts and provider as natively —
// over the built-in keys and SRS files copied out of the zk-params cache
// into the store (one blob per file, `txBlobIds`), under `--tx-max-pages`
// (default 16384 = 1 GiB), and compares the SHA-256 of the proven bytes
// with the golden — the same number `pnp-ffi/tests/tx.rs` and
// `pnp-conformance`'s `tx_goldens` hold natively: a mismatch is a FAILURE
// (every proof is the paged provider's on `OpfsHost`).
// `checkTransaction` on each fixture must list the walk the fixture's
// `.walk` file pins. The `contract-call` fixture needs the dApp's `count`
// key, which the module cannot keygen: `--tx-keys` names a directory
// holding `count.{prover,verifier,bzkir}` as `cargo run --release -p pnp-tx
// --example tx_keys -- web/out/tx-keys` writes them (their SHA-256s must be
// `fixtures/tx/keys.txt`'s), and its SRS `bls_midnight_2p12` is copied
// beside the deployed set; without the directory that fixture is refused
// by name, as before, and the gate says so. Before the fixtures, each deployed key's index is
// installed by the loader (`installDeployedKey`) into its pool slot and
// held against the native install: where the cache holds
// `pnp-key-index/<digest>.{index,head}` beside the artefact (what
// `pnp_context_prepare` or `pnp-artefacts` left), the slot's bytes past
// the header must be the `.index` file's and the header's head the
// `.head` file's, byte for byte (SHA-256 of both), and a second
// `installDeployedKey` must reopen, not reinstall.
//
// `--paged` adds the byte gate for the PAGED prover: the
// goldens' key is written as a file into the store, installed into a key
// index (both forms of every column, on disk), its SRS opened paged where
// it lies in that file, and each golden proved through `pnpw_prove_paged` at
// every budget in `--budgets` (bytes; the defaults are 256 KiB — 2^10-row
// blocks at k=13 — and 64 MiB, block = n). Same goldens file, same
// comparison: the paged path either reproduces the committed bytes or it
// does not. It then proves each golden on the AUTO path (no budget given —
// `autoBudget` derives the total from the module's
// ceiling, the module splits it between the prover and a RAM tier, the index
// goes into memory) and holds that the file under the scratch store was
// never touched: `diskRead === diskWritten === 0`.
// The first loop above it is the RESIDENT prover, explicitly (`proverKind:
// "resident"`): the anchor the paged bytes are held against.
//
// Node is used rather than a browser because it is the same wasm engine (V8),
// it can be scripted, and peak linear memory is a property of the MODULE and
// not of the engine. The browser run in `web/ext/` asserts the same digests
// against the same file; this one is what CI can run unattended.

import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { load, POOL, manifestFor, txBlobIds } from "../../packages/core/src/pnp-loader.mjs";
import { existsSync, copyFileSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { fileStore as fileStoreIn } from "../../packages/core/test/support/blob-store.mjs";
import { fixtureDir } from "../../packages/core/test/support/fixtures.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..");
const PAGED = process.argv.includes("--paged");
const TX = process.argv.includes("--tx");
const txPagesArg = process.argv.indexOf("--tx-max-pages");
const TX_MAX_PAGES = txPagesArg === -1 ? 16384 : Number(process.argv[txPagesArg + 1]);
const txKeysArg = process.argv.indexOf("--tx-keys");
const TX_KEYS = txKeysArg === -1 ? join(ROOT, "web", "out", "tx-keys") : process.argv[txKeysArg + 1];
const budgetsArg = process.argv.indexOf("--budgets");
const BUDGETS = budgetsArg === -1 ? [256 * 1024, 64 * 1048576] : process.argv[budgetsArg + 1].split(",").map(Number);
const WASM = process.argv.slice(2).find((a) => a.endsWith(".wasm")) ?? join(ROOT, "web", "out", "pnp_wasm_stand.wasm");
// The goldens live under rust/crates/test/pnp-conformance.
const GOLDENS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "goldens", "proofs.txt");

// ---------------------------------------------------------------------------
// A synchronous store, so the journal is exercised on the same code path a
// browser takes. `fsyncSync` is the analogue of `FileSystemSyncAccessHandle
// .flush()`; both are the barrier the journal's whole claim rests on. The
// store is `packages/core/test/support/blob-store.mjs`'s: reads land in linear memory, as the
// paged prover needs them to.
// ---------------------------------------------------------------------------
function fileStore() {
  return fileStoreIn(mkdtempSync(join(tmpdir(), "pnp-gate-")));
}

function goldens() {
  const out = new Map();
  for (const line of readFileSync(GOLDENS, "utf8").split("\n")) {
    if (!line.trim() || line.startsWith("#")) continue;
    const [w, seed, hash] = line.trim().split(/\s+/);
    out.set(`${w} ${seed}`, hash);
  }
  return out;
}

const K_OF = { 24: 13, 128: 13 }; // recorded for the journal, not derived

let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "  ok  " : "  FAIL"}  ${msg}`);
  if (!cond) failures++;
};

const bytes = readFileSync(WASM);
// The gate proves the golden circuit, which only a stand build carries: the module a
// wallet loads (`pnp_wasm*.wasm`) has no `pnpw_prove`, and says so here, not in a stack.
if (!WebAssembly.Module.exports(new WebAssembly.Module(bytes)).some((e) => e.name === "pnpw_prove")) {
  console.error(`error: ${WASM} is a product module: it has no golden prover (pnpw_prove). Build the stand module (scripts/build-wasm.sh stand) and pass it as the argument.`);
  process.exit(2);
}
console.log(`module   ${WASM}`);
console.log(`         ${(bytes.length / 1048576).toFixed(2)} MiB`);
console.log(`goldens  ${GOLDENS}`);
console.log();

const store = fileStore();
const pnp = await load(bytes, store);

console.log(`ABI      ${pnp.e.pnpw_abi_version()}`);
console.log(`atomics  ${pnp.builtWithAtomics()}`);
console.log(`selftest ${pnp.selfTest()} (0 = every measurement signal agrees with itself)`);
ok(pnp.selfTest() === 0, "the measurement layer's self test passes on this host");

// The journal, on a real synchronous store, attached before any proving.
const scanned = pnp.journalAttach(1);
ok(scanned >= 0, `journal attached to a synchronous store (${scanned} records survived)`);
ok(pnp.journal().durable, "the attached journal is the durable kind");
console.log();

const want = goldens();
const results = [];
for (const [key, hash] of want) {
  const [w, seed] = key.split(" ").map(Number);
  const before = pnp.memMiB();
  const r = pnp.prove({ witnessBytes: w, seed, tx: 1, step: results.length, k: K_OF[w] ?? 0, proverKind: "resident" });
  results.push({ w, seed, ...r });
  console.log(
    `witness ${String(w).padStart(3)}  seed ${seed}  ${String(r.len).padStart(5)} bytes  ` +
      `${String(r.ms).padStart(6)} ms  mem ${before.toFixed(2)} -> ${r.peakMiB.toFixed(2)} MiB`
  );
  console.log(`         wasm   ${r.digest}`);
  console.log(`         golden ${hash}`);
  ok(r.digest === hash, `witness ${w} seed ${seed}: browser bytes == native bytes`);
}
console.log();

// The journal recorded both legs of every proof: intent, then outcome.
const j = pnp.journal();
ok(
  j.records === results.length * 2,
  `the journal holds ${j.records} records for ${results.length} proofs (an Attempt and an outcome each)`
);
ok(!j.torn, "no torn tail");
ok(j.flushes >= j.records, `${j.flushes} flushes for ${j.records} records — one per append, before it returned`);

// The measurement layer answers what it can and refuses what it cannot.
const m = pnp.metrics();
console.log();
console.log("metrics:", JSON.stringify(m, null, 2).replace(/\n/g, "\n         "));
ok(m.linearMemoryBytes > 0, "linear memory is readable");
ok(
  m.availableMemory === null,
  "available memory is None — there is no browser API for it, and a fabricated number is worse than an honest null"
);

// The verdict, for the context that cannot do this at all.
const sw = JSON.parse(
  readFileSync(join(ROOT, "rust", "crates", "web", "pnp-wasm", "tests", "mv3-service-worker.json"), "utf8")
);
const plan = pnp.planTransaction(sw);
console.log();
console.log(`MV3 service worker verdict: ${plan.feasibility}, deadline action ` + `${plan.governing?.deadline?.action}`);
ok(
  plan.governing?.deadline?.action === "move-to-persistent-context",
  "the service worker is told to move the work, not to try it"
);

// ---------------------------------------------------------------------------
// The paged prover, against the same goldens.
// ---------------------------------------------------------------------------
if (PAGED) {
  console.log();
  console.log(`paged    the goldens' key as a file -> key index -> paged SRS -> pnpw_prove_paged`);
  console.log(`         budgets ${BUDGETS.map((b) => `${b} B`).join(", ")}`);
  ok(pnp.abi >= 5, `module ABI ${pnp.abi} has the paged prover`);
  for (const [key, hash] of want) {
    const [w, seed] = key.split(" ").map(Number);
    const t0 = Date.now();
    const k = pnp.goldenKeyWrite({ witnessBytes: w, seed, id: POOL.key });
    const keyBytes = store.size(POOL.key);
    const installed = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: 1024 });
    const indexBytes = store.size(POOL.keyIndex);
    console.log(
      `witness ${String(w).padStart(3)}  seed ${seed}  k=${k}  key file ${(keyBytes / 1048576).toFixed(2)} MiB  ` +
        `index ${(indexBytes / 1048576).toFixed(2)} MiB (${installed.columns} columns, ${installed.forms})  ` +
        `${installed.reopened ? "reopened" : "installed"} in ${Date.now() - t0} ms`
    );
    ok(!installed.reopened, `witness ${w}: the index was installed, not found`);
    const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
    for (const budget of BUDGETS) {
      const plan = pnp.budgetPlan({ k, budgetBytes: budget, threads: 1 });
      const before = pnp.memMiB();
      const r = pnp.provePaged({ key: installed.handle, srs, scratchId: POOL.scratch, budgetBytes: budget, threads: 1, seed, mode: "golden" });
      results.push({ w, seed, ...r, paged: budget });
      console.log(
        `         budget ${String(budget).padStart(9)} B  block ${String(plan.blockRows).padStart(5)} rows  ${String(r.len).padStart(5)} bytes  ` +
          `${String(r.ms).padStart(6)} ms  mem ${before.toFixed(2)} -> ${r.peakMiB.toFixed(2)} MiB  ` +
          `scratch hw ${(r.scratch.highWater / 1048576).toFixed(1)} MiB reserved ${(r.scratch.reserved / 1048576).toFixed(1)} MiB ` +
          `io r ${(r.scratch.ioRead / 1048576).toFixed(0)} w ${(r.scratch.ioWritten / 1048576).toFixed(0)} MiB  srs read ${(r.srs.bytesRead / 1048576).toFixed(1)} MiB`
      );
      console.log(`         wasm   ${r.digest}`);
      console.log(`         golden ${hash}`);
      ok(r.digest === hash, `witness ${w} seed ${seed} paged at ${budget} B: browser bytes == native bytes`);
      // The scratch file is sealed. Layout v2
      // (pnp-store sealed.rs): groups of one 64 KiB tag chunk
      // (4096 x 16-byte tags) followed by up to 4096 payload chunks of
      // 64 KiB ciphertext, so the file is `c + ceil(c / 4096)` units of
      // 64 KiB for `c` payload chunks — always one unit more than a plain
      // store's 64 KiB-aligned columns would be below 4097 chunks. The
      // store's counters above are plaintext bytes; the file holds more.
      {
        const bytes = store.size(POOL.scratch);
        const UNIT = 65536, GROUP = 4096;
        const units = bytes / UNIT;
        let payload = 0;
        if (Number.isInteger(units) && units >= 2) {
          for (let g = 1; g <= Math.ceil(units / (GROUP + 1)) + 1; g++) {
            const c = units - g;
            if (c >= 1 && Math.ceil(c / GROUP) === g) { payload = c; break; }
          }
        }
        ok(payload > 0,
          `witness ${w} seed ${seed} paged at ${budget} B: the scratch file is sealed chunks v2 (${bytes} B = ${units} x 64 KiB = ${payload} payload + ${payload ? units - payload : "?"} tag chunks)`);
      }
    }
    // The auto path: no budget, the total from the module's ceiling, the
    // split's tier holding every scratch column, the index in memory —
    // the same bytes, and nothing written to or read from the scratch file.
    {
      const before = pnp.memMiB();
      const r = pnp.provePaged({ key: installed.handle, srs, scratchId: POOL.scratch, threads: 1, seed, mode: "golden" });
      results.push({ w, seed, ...r, paged: "auto" });
      const b = r.budget;
      console.log(
        `         auto   total ${(b.auto.totalBytes / 1048576).toFixed(0)} MiB (${b.auto.source}) -> resident budget ${(b.budget / 1048576).toFixed(0)} MiB ` +
          `(floor ${(b.floor / 1048576).toFixed(1)}, ${b.largestPhase}), tier ${(b.ramTier / 1048576).toFixed(1)} MiB of ${(b.scratchEstimate / 1048576).toFixed(1)} est, ` +
          `spare ${(b.spare / 1048576).toFixed(0)} MiB, index ${b.indexInRam ? "in RAM" : "on disk"} (${(b.indexBytes / 1048576).toFixed(1)} MiB); block ${b.blockRows} rows; ` +
          `${r.len} bytes in ${r.ms} ms, mem ${before.toFixed(2)} -> ${r.peakMiB.toFixed(2)} MiB, ` +
          `scratch hw ${(r.scratch.highWater / 1048576).toFixed(1)} MiB, RAM io r ${(r.scratch.ramRead / 1048576).toFixed(0)} w ${(r.scratch.ramWritten / 1048576).toFixed(0)} MiB, ` +
          `disk io r ${r.scratch.diskRead} w ${r.scratch.diskWritten} B, route ${r.route}`
      );
      console.log(`         wasm   ${r.digest}`);
      console.log(`         golden ${hash}`);
      ok(r.digest === hash, `witness ${w} seed ${seed} paged (auto): browser bytes == native bytes`);
      ok(r.scratch.diskRead === 0 && r.scratch.diskWritten === 0, `witness ${w} seed ${seed} paged (auto): no byte reached the scratch file (${r.scratch.diskRead} / ${r.scratch.diskWritten})`);
      ok(b.route === "in-core (tiered)" && r.route === "in-core (tiered)", `witness ${w} seed ${seed} paged (auto): the route is in-core (tiered), as planned and as run`);
      ok(store.size(POOL.scratch) === 0, `witness ${w}: the scratch file is empty after the auto proof (${store.size(POOL.scratch)} B)`);
      const idx = pnp.keyInfo(installed.handle);
      ok(idx.inRam === true, `witness ${w}: the key index is in memory`);
    }
    // The goldens harness on its default path (`Pnp.prove`, proverKind "auto"):
    // the same bytes through the paged prover.
    {
      const r = pnp.prove({ witnessBytes: w, seed, k: K_OF[w] ?? 0 });
      results.push({ w, seed, ...r, paged: "prove-auto" });
      ok(r.proverKind === "paged" && r.digest === hash, `witness ${w} seed ${seed}: Pnp.prove's default prover is the paged one and reproduces the golden (${r.ms} ms, disk io ${r.scratch.diskRead} / ${r.scratch.diskWritten} B)`);
    }
    // The index outlives the handle: reopened, not reinstalled, and the same
    // bytes again.
    pnp.keyRelease(installed.handle);
    const again = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: 1024 });
    ok(again.reopened && again.digest === installed.digest, `witness ${w}: the key index reopens without an install`);
    const r = pnp.provePaged({ key: again.handle, srs, scratchId: POOL.scratch, budgetBytes: BUDGETS[0], threads: 1, seed, mode: "golden" });
    results.push({ w, seed, ...r, paged: BUDGETS[0], reopened: true });
    ok(r.digest === hash, `witness ${w} seed ${seed} after reopen: browser bytes == native bytes`);
    pnp.keyRelease(again.handle);
    pnp.srsRelease(srs);
  }
  const j2 = pnp.journal();
  ok(j2.records === results.length * 2, `the journal holds ${j2.records} records for ${results.length} proofs, paged ones included`);
}

// ---------------------------------------------------------------------------
// The transaction: the fixtures through the deployed ledger's own
// walk inside the module, against goldens/tx.txt.
// ---------------------------------------------------------------------------
if (TX) {
  console.log();
  console.log(`tx       the deployed ledger's Transaction::prove over pnp_tx::Prover on the module's OpfsHost -> pnpw_prove_tx_seeded, under ${TX_MAX_PAGES} pages (${(TX_MAX_PAGES / 16384).toFixed(2)} GiB)`);
  // The transactions are Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh);
  // their pins (keys.txt, the walks) stay in the tree.
  const FIXTURES = fixtureDir("conformance/tx");
  const PINS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "fixtures", "tx");
  const TX_GOLDENS = join(ROOT, "rust", "crates", "test", "pnp-conformance", "goldens", "tx.txt");
  const cache = process.env.MIDNIGHT_PP ?? join(homedir(), ".cache", "midnight", "zk-params");
  // An instance of its own under the ceiling: the artefacts' blobs are
  // files copied out of the cache into a fresh store (never the cache
  // itself); the index slots start empty.
  const txStore = fileStore();
  const txBytes = readFileSync(WASM);
  const tx = await load(txBytes, txStore, null, { maxPages: TX_MAX_PAGES });
  ok(typeof tx.e.pnpw_prove_tx === "function", `the module has the transaction prover (pnpw_prove_tx); ABI ${tx.abi}`);
  ok(tx.abi === 7, `the module is ABI 7 — the ledger epoch is the first argument of the transaction entry points (${tx.abi})`);
  ok(typeof tx.e.pnpw_tx_interim === "undefined", "the module has no interim provider export (pnpw_tx_interim): the provider is pnp-tx's paged one on OpfsHost");
  const manifest = manifestFor("testnet-02");
  // The goldens are ledger 8's: the epoch is named, as the network is (an instance starts on 9).
  tx.setLedgerVersion(8);
  const blobs = txBlobIds(manifest);
  let copied = 0;
  for (const [path, id] of Object.entries(blobs.ids)) {
    const src = join(cache, path);
    if (!existsSync(src)) { console.log(`         missing ${src}`); continue; }
    copyFileSync(src, txStore.path(id));
    copied++;
  }
  ok(copied === Object.keys(blobs.ids).length, `the ${Object.keys(blobs.ids).length} deployed artefacts are in the cache (${copied} copied into the store)`);
  // The dApp's key for the contract fixture (tx_keys), verified against
  // fixtures/tx/keys.txt, and its SRS beside the deployed set's.
  const { createHash } = await import("node:crypto");
  const sha = (b) => createHash("sha256").update(b).digest("hex");
  const KEYS_TXT = join(PINS, "keys.txt");
  const dappKeys = {};
  const srs = { ...blobs.srs };
  {
    const pins = existsSync(KEYS_TXT)
      ? readFileSync(KEYS_TXT, "utf8").split("\n").filter((l) => l.trim() && !l.startsWith("#")).map((l) => l.trim().split(/\s+/))
      : [];
    for (const [loc, k, shaProver, shaVerifier, shaIr] of pins) {
      const files = ["prover", "verifier", "bzkir"].map((ext) => join(TX_KEYS, `${loc}.${ext}`));
      if (!files.every(existsSync)) {
        console.log(`         ${loc}: no ${files[0]} (cargo run --release -p pnp-tx --example tx_keys -- web/out/tx-keys); the contract fixture will be refused by name`);
        continue;
      }
      const [proverKey, verifierKey, irSource] = files.map((f) => new Uint8Array(readFileSync(f)));
      ok(sha(proverKey) === shaProver && sha(verifierKey) === shaVerifier && sha(irSource) === shaIr, `${loc}: the dApp key in ${TX_KEYS} is fixtures/tx/keys.txt's (sha256 ${shaProver.slice(0, 12)}…, k=${k})`);
      const srsFile = join(cache, `bls_midnight_2p${k}`);
      if (!existsSync(srsFile)) { console.log(`         ${loc}: no ${srsFile}`); continue; }
      const id = blobs.next + Object.keys(dappKeys).length;
      copyFileSync(srsFile, txStore.path(id));
      srs[k] = id;
      dappKeys[loc] = { proverKey, verifierKey, irSource };
    }
  }
  const attached = tx.attachTxKeys({ keys: blobs.keys, srs, indexes: blobs.indexes, threads: 1 });
  ok(attached.locations === Object.keys(blobs.keys).length && attached.srs === Object.keys(srs).length && attached.indexes === Object.keys(blobs.indexes).length,
    `attached ${attached.locations} locations, ${attached.srs} SRS files and ${attached.indexes} index slots (${Object.keys(blobs.keys).join(", ")}); memory budget ${(attached.totalBytes / 1048576).toFixed(0)} MiB`);
  // The deployed keys' indexes, installed by the loader into their slots
  // and held against the native install where the cache has one.
  const HEADER = 65536;
  for (const [location, key] of Object.entries(blobs.keys)) {
    const t0 = Date.now();
    const r = tx.installDeployedKey({ location });
    const ms = Date.now() - t0;
    ok(!r.reopened && r.deployed === true && r.k === key.k && r.slot === blobs.indexes[location],
      `${location}: the loader installed the deployed key's index (k=${r.k}, ${r.columns} columns, ${(r.indexBytes / 1048576).toFixed(1)} MiB) into slot ${r.slot} in ${ms} ms`);
    const slotBytes = readFileSync(txStore.path(blobs.indexes[location]));
    // The slot's header: a zero word, the head's length, the head.
    const headLen = slotBytes.readUInt32LE(4);
    const head = slotBytes.subarray(8, 8 + headLen);
    const index = slotBytes.subarray(HEADER);
    const proverPath = join(cache, manifest.keys.find((k) => k.location === location).files.prover.path);
    const native = join(dirname(proverPath), "pnp-key-index");
    const nativeIndex = join(native, `${r.digest}.index`), nativeHead = join(native, `${r.digest}.head`);
    if (existsSync(nativeIndex) && existsSync(nativeHead)) {
      const ni = readFileSync(nativeIndex), nh = readFileSync(nativeHead);
      ok(sha(index) === sha(ni) && index.length === ni.length, `${location}: the slot's index bytes == the native ${r.digest.slice(0, 12)}….index (${ni.length} B, sha256 ${sha(ni).slice(0, 16)}…)`);
      ok(sha(head) === sha(nh) && head.length === nh.length, `${location}: the slot's head == the native .head (${nh.length} B, sha256 ${sha(nh).slice(0, 16)}…)`);
    } else {
      console.log(`         ${location}: no native index beside ${proverPath} (a pnp_context_prepare or pnp-artefacts install would leave one); digest pin skipped by name, index sha256 ${sha(index).slice(0, 16)}… head sha256 ${sha(head).slice(0, 16)}…`);
    }
    tx.keyRelease(r.handle);
    const again = tx.installDeployedKey({ location });
    ok(again.reopened && again.digest === r.digest, `${location}: a second installDeployedKey reopens the slot's index (${again.digest.slice(0, 12)}…)`);
    tx.keyRelease(again.handle);
  }
  const goldens = new Map();
  if (existsSync(TX_GOLDENS)) {
    for (const line of readFileSync(TX_GOLDENS, "utf8").split("\n")) {
      if (!line.trim() || line.startsWith("#")) continue;
      const [name, seed, proofs, sha] = line.trim().split(/\s+/);
      goldens.set(name, { seed: Number(seed), proofs: Number(proofs), sha });
    }
  } else {
    console.log(`         SKIPPING the golden comparison: ${TX_GOLDENS} is not in the tree yet`);
  }
  const fixtures = existsSync(FIXTURES) ? readdirSync(FIXTURES).filter((f) => f.endsWith(".unproven")).sort() : [];
  ok(fixtures.length > 0, `${fixtures.length} fixtures under ${FIXTURES} (ci/fetch-fixtures.sh makes them)`);
  for (const file of fixtures) {
    const name = file.replace(/\.unproven$/, "");
    const unproven = new Uint8Array(readFileSync(join(FIXTURES, file)));
    // The walk the fixture pins: `prove <index> <location> ...` lines.
    const walkFile = join(PINS, `${name}.walk`);
    const pinned = existsSync(walkFile)
      ? readFileSync(walkFile, "utf8").split("\n").filter((l) => l.startsWith("prove ")).map((l) => l.split(/\s+/)[2])
      : null;
    // The contract fixture's dApp key is keygen'd natively (tx_keys, above)
    // and supplied beside the transaction as a wallet would; without it the
    // module has no keygen, so that fixture's check reports the missing
    // location by name and is not proved here.
    const keys = dappKeys;
    let check;
    try {
      check = tx.checkTransaction({ tx: unproven, keys });
    } catch (e) {
      const missing = /no key material/.test(String(e.message));
      ok(missing, `${name}: checkTransaction refused by name (${e.message.slice(0, 120)})`);
      console.log(`         ${name}: ${missing ? "skipped — a location the store does not hold (the dApp's key; run tx_keys)" : "FAILED"}`);
      continue;
    }
    const walk = check.walk.map((w) => w.location);
    console.log(`         ${name}: ${check.proofs} proofs, k ${check.kMin}..${check.kMax}, ${check.bytesIn} bytes in; walk ${walk.join(" ") || "(none)"}`);
    if (pinned) ok(JSON.stringify(walk) === JSON.stringify(pinned), `${name}: the walk is the fixture's .walk (${pinned.length} proofs)`);
    const golden = goldens.get(name);
    const seed = golden?.seed ?? 42;
    const est = tx.estimateTransaction({ tx: unproven, keys, maxPages: TX_MAX_PAGES, threads: 1 });
    console.log(`         ${name}: estimate ${est.wallMs} ms [${est.wallMsLo}, ${est.wallMsHi}] for ${est.proofs} proofs, concurrency ${est.concurrency}, peak ${(est.peakBytes / 1048576).toFixed(0)} MiB of ${(est.totalBytes / 1048576).toFixed(0)}`);
    let events = 0, lastProofs = null;
    const before = tx.memMiB();
    const r = tx.proveTransaction({ tx: unproven, keys, seed, onEvent: (e) => { if (e.kind === 9) { events++; lastProofs = [e.a, e.b]; } } });
    console.log(`         ${name}: seed ${seed} -> ${r.len} bytes in ${r.ms} ms, mem ${before.toFixed(2)} -> ${tx.memMiB().toFixed(2)} MiB (ceiling ${(TX_MAX_PAGES / 16).toFixed(0)} MiB), proofs ${JSON.stringify(r.proofs)}, ${events} tx_proof events`);
    console.log(`         wasm   ${r.digest}`);
    ok(r.len > unproven.length || check.proofs === 0, `${name}: the proven bytes are longer than the unproven (${r.len} > ${unproven.length}) or there was nothing to prove`);
    ok(events === check.proofs + 1 && (check.proofs === 0 || (lastProofs[0] === check.proofs && lastProofs[1] === check.proofs)),
      `${name}: the progress channel saw the plan and every proof (${events} events, last ${JSON.stringify(lastProofs)})`);
    ok(tx.memPages() <= TX_MAX_PAGES, `${name}: linear memory stayed under the ceiling (${tx.memPages()} <= ${TX_MAX_PAGES} pages)`);
    if (golden) {
      console.log(`         golden ${golden.sha}`);
      ok(r.digest === golden.sha, `${name}: browser bytes == golden bytes`);
    }
  }
  txStore.close();
  rmSync(txStore.dir, { recursive: true, force: true });
}

store.close();
rmSync(store.dir, { recursive: true, force: true });
console.log();
console.log(failures === 0 ? "GATE PASSED" : `GATE FAILED (${failures})`);
process.exit(failures === 0 ? 0 : 1);
