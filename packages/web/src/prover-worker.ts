import { KeyManager, keyManagerCall } from "@cardananium/prover-core/keys";
import type { ProvingKeyInfo, StoredKeyFile } from "@cardananium/prover-core/keys";
import { openKeyStorage } from "./key-store.js";
// The dedicated worker: the only context in a browser where a proof can both
// RUN and REACH A DURABLE STORE (`web/ext/prover-worker.js` is the reference
// extension's worker of the same shape).
//
// Everything below happens inside one synchronous wasm call during which the
// event loop never turns, so every store operation must be synchronous. In a
// browser exactly one store is: an OPFS `FileSystemSyncAccessHandle`, and
// only in a dedicated worker. The handles are opened UP FRONT, at init,
// because `createSyncAccessHandle()` is itself asynchronous — only its use is
// synchronous. A proof cannot open its own scratch mid-run.
//
// The page (`index.ts`, `Prover`) posts `{pnpInit}` once, then one `{pnpTx}`
// at a time; the answer is `{pnpDone}`. Cancel (ABI 6): the page
// stores into the cell this worker announces after `load` — the proof stops
// at its next checkpoint wherever this worker is blocked — and the run
// reports `reason: "cancelled"`, closes the handles and marks the instance
// condemned (no unwinding on wasm32). The page then starts a fresh worker for
// the next job; the artefacts are already in the pool and the ledger (below)
// says they were verified, so the fresh worker hashes nothing, and the module
// arrives as the page's compiled `WebAssembly.Module`, so it compiles nothing.
//
// Under Node (the package's own test, `test/prover.test.mjs`) the same file
// runs in a `worker_threads` worker behind a `self` the test's bootstrap
// defines, the module is read from a `file:` URL and the pool is a
// `{kind: "module"}` store — `packages/core/test/support/blob-store.mjs` behind one line.
// Nothing here branches on the host beyond those two seams.
import { load, startThreadPool, announceCancelCell, PnpCancelledError, PnpScratchLimitError, POOL, manifestFor, manifestKey, txBlobIds, deployedSet } from "@cardananium/prover-core";
import type { ArtefactLedger, Pnp } from "@cardananium/prover-core";
// The tuning knobs sit outside the package's semver (`@cardananium/prover-core/unstable`):
// the device probes, the batch and split switches, the transaction prover and the
// key index forms. This worker is where the page's options reach them.
import { gpuProbe, gpuSplit, gpuNttFloor, gpuNttListFloor, gpuNttMany, gpuNttListFrom, txProverKind, keyIndexForms, proveTransactionSeeded } from "@cardananium/prover-core/unstable";
import type { BlobStore } from "@cardananium/prover-core/paged";
import type { SuppliedKeys, TxProgress } from "@cardananium/prover-core/tx";
import type { ProofEvent } from "@cardananium/prover-core/paged";
import type {
  ArtefactRecord, ArtefactSummary, FetchRequest, InitRequest, KeyRef, LedgerSpec, PrepareRequest, PreparedLocation, StagedKey, StoreSpec, TxRequest, UploadAnswer, UploadRequest, WorkerCaps, WorkerMessage, WorkerRequest,
} from "./messages.js";
import { counted, measured } from "./counters.js";
import { SUPPLIED_BLOB_MIN_BYTES, proverKeyK, ringHolds, suppliedSizes } from "./supplied.js";
import { CorruptKeyError, StorageFullError, SuppliedPool, UploadBusyError, UploadLostError, indexSlotName, isQuota } from "./supplied-pool.js";
import type { PoolStore } from "./supplied-pool.js";

/**
 * The pool: one synchronous handle per blob id, opened up front. `add`
 * opens one more between jobs (a supplied key's blobs and its index slot)
 * and `remove` closes and deletes one; a module store without them keeps
 * every supplied key in the call, as before.
 */
type Pool = PoolStore & { close(): void };
type PoolNames = Array<[number, string]>;

const scope = self as unknown as DedicatedWorkerGlobalScope;
const post = (m: WorkerMessage, transfer?: Transferable[]) => (transfer ? scope.postMessage(m, transfer) : scope.postMessage(m));
const T0 = Date.now();

// A dynamic import by a VARIABLE specifier: invisible to a bundler (nothing to
// resolve at build time) and never evaluated in a browser — it is reached only
// for a `file:` module URL or a `{kind: "module"}` store, both Node's.
const dynamicImport = (spec: string): Promise<any> => import(/* @vite-ignore */ /* webpackIgnore: true */ spec);

async function readBytes(url: string): Promise<Uint8Array> {
  if (url.startsWith("file:")) {
    const fs = await dynamicImport("node:fs/promises");
    const buf = await fs.readFile(new URL(url));
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  const r = await fetch(url);
  if (!r.ok) throw new Error(`pnp: ${url}: HTTP ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
}

// ---------------------------------------------------------------------------
// The synchronous store: a POOL of sync access handles, opened before the
// proof. One id per file — the journal, the scratch, one per
// deployed artefact (`txBlobIds`) — because `createSyncAccessHandle()` is
// asynchronous and a running proof cannot open anything. `readInto` /
// `writeFrom` hand the handle a view over the module's linear memory:
// `FileSystemSyncAccessHandle.read/write` take any ArrayBufferView, shared
// memory included (measured on Chrome 152), so a block read costs no
// JavaScript allocation and no second copy.
// ---------------------------------------------------------------------------
async function opfsPool(names: PoolNames, prefix: string): Promise<Pool> {
  const root = await navigator.storage.getDirectory();
  const handles = new Map<number, FileSystemSyncAccessHandle>();
  const byName = new Map<string, number>();
  for (const [id, name] of names) {
    const fh = await root.getFileHandle(prefix + name, { create: true });
    handles.set(id, await fh.createSyncAccessHandle());
    byName.set(name, id);
  }
  // Read-only windows of the key manager's files (a registered key read in place), one handle a file.
  const views = new Map<number, { file: string; offset: number; length: number }>();
  const viewHandles = new Map<string, FileSystemSyncAccessHandle>();
  let keysDir: FileSystemDirectoryHandle | null = null;
  const h = (id: number) => {
    const handle = handles.get(id);
    if (!handle) throw new Error(`pnp: blob ${id} is not in the pool`);
    return handle;
  };
  const readOnly = (id: number) => {
    if (views.has(id)) throw new Error(`pnp: blob ${id} is a registered key's stored file, read-only here`);
  };
  return {
    readInto: (id, off, view) => {
      const v = views.get(id);
      if (!v) return h(id).read(view, { at: off });
      const vh = viewHandles.get(v.file);
      if (!vh) throw new Error(`pnp: blob ${id} (a registered key's file) is not open`);
      const n = Math.max(0, Math.min(view.length, v.length - off));
      return n ? vh.read(view.subarray(0, n), { at: v.offset + off }) : 0;
    },
    writeFrom: (id, off, view) => { readOnly(id); return h(id).write(view, { at: off }); },
    // The barrier the journal's whole claim rests on: a property of the host.
    flush: (id) => { if (!views.has(id)) h(id).flush(); },
    size: (id) => views.get(id)?.length ?? h(id).getSize(),
    truncate: (id, len) => { readOnly(id); h(id).truncate(len); },
    async add(id, name) {
      if (handles.has(id)) return;
      const fh = await root.getFileHandle(prefix + name, { create: true });
      handles.set(id, await fh.createSyncAccessHandle());
      byName.set(name, id);
    },
    async remove(id, name) {
      const open = id ?? byName.get(name) ?? null;
      if (open !== null) {
        handles.get(open)?.close();
        handles.delete(open);
      }
      byName.delete(name);
      try { await root.removeEntry(prefix + name); } catch { /* already gone, or open in another worker */ }
    },
    async stat(name) {
      const id = byName.get(name);
      if (id !== undefined && handles.has(id)) return handles.get(id)!.getSize();
      try {
        return (await (await root.getFileHandle(prefix + name)).getFile()).size;
      } catch (err) {
        if ((err as DOMException)?.name === "NotFoundError") return null;
        // Held by another worker's handle: present, its length unknown here.
        return -1;
      }
    },
    async list() {
      const out: string[] = [];
      for await (const name of (root as FileSystemDirectoryHandle & { keys(): AsyncIterableIterator<string> }).keys()) {
        if (name.startsWith(prefix + "supplied-")) out.push(name.slice(prefix.length));
      }
      return out;
    },
    async openView(id, file, offset, length) {
      keysDir ??= await root.getDirectoryHandle(prefix + "keys");
      if (!viewHandles.has(file)) viewHandles.set(file, await (await keysDir.getFileHandle(file)).createSyncAccessHandle());
      views.set(id, { file, offset, length });
    },
    closeViews() {
      for (const vh of viewHandles.values()) vh.close();
      viewHandles.clear();
    },
    close() {
      for (const handle of handles.values()) handle.close();
      handles.clear();
      for (const vh of viewHandles.values()) vh.close();
      viewHandles.clear();
    },
  };
}

// ---------------------------------------------------------------------------
// The ledger: one IndexedDB object store per origin, `records`, keyed by
// string. `artefact:<pool prefix><path>` holds what `fetchArtefacts` wrote
// after verifying a blob (`{bytes, sha256, storedAt}`) — trusted on the next
// create only beside a blob of exactly `bytes` in the pool (the loader's
// rule), so a truncated or replaced blob is hashed again; and
// `index:<pool prefix><location>:<sha256 of the .prover>` holds the index
// digest the module computed on the first open (`{digest, storedAt}`) — the
// hint a later `installDeployedKey` passes so the `.prover` is not hashed
// again. Every failure is fail-soft: no IndexedDB (Node, a
// private window that refuses it) means no ledger and the old behaviour,
// reported in `caps.ledgerReason`.
// ---------------------------------------------------------------------------
interface RawLedger {
  get(key: string): Promise<any>;
  set(key: string, value: unknown): Promise<void>;
  close(): void;
}

async function idbLedger(name: string): Promise<RawLedger> {
  const idb = (globalThis as { indexedDB?: IDBFactory }).indexedDB;
  if (!idb) throw new Error("no indexedDB in this context");
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const r = idb.open(name, 1);
    r.onupgradeneeded = () => { if (!r.result.objectStoreNames.contains("records")) r.result.createObjectStore("records"); };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error ?? new Error("indexedDB.open failed"));
    r.onblocked = () => reject(new Error("indexedDB.open blocked"));
  });
  const run = <T>(mode: IDBTransactionMode, op: (s: IDBObjectStore) => IDBRequest<T>) => new Promise<T>((resolve, reject) => {
    const t = db.transaction("records", mode);
    const req = op(t.objectStore("records"));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("indexedDB request failed"));
  });
  return {
    get: (key) => run("readonly", (s) => s.get(key)).catch(() => null),
    set: (key, value) => run("readwrite", (s) => s.put(value, key)).then(() => undefined, () => undefined),
    close: () => db.close(),
  };
}

async function openLedger(spec: LedgerSpec | undefined): Promise<{ ledger: RawLedger | null; reason: string | null }> {
  if (spec === false) return { ledger: null, reason: "switched off ({ledger: false})" };
  try {
    return { ledger: await idbLedger(spec?.name ?? "pnp-ledger"), reason: null };
  } catch (err) {
    return { ledger: null, reason: `no ledger: ${String((err as Error)?.message ?? err)}` };
  }
}

/** The `fetchArtefacts` view of the ledger, namespaced by the pool. */
function artefactLedger(raw: RawLedger, ns: string): ArtefactLedger {
  return {
    get: (path) => raw.get(`artefact:${ns}${path}`),
    set: (path, v) => raw.set(`artefact:${ns}${path}`, v),
  };
}

function poolNamespace(spec: StoreSpec): string {
  return spec.kind === "opfs" ? (spec.prefix ?? "pnp-tx-") : `module:${spec.url}:`;
}

/**
 * The pool with the blob ids read through it since `reads.clear()`: which
 * material a failed call read, by identity (every blob read is the entering
 * instance's; a thread's instance has no store).
 */
function readsKept(p: Pool): Pool & { reads: Set<number> } {
  const reads = new Set<number>();
  const readInto = p.readInto?.bind(p);
  if (readInto) p.readInto = (id: number, off: number, view: Uint8Array) => { reads.add(id); return readInto(id, off, view); };
  // A module store without `readInto` (untyped JavaScript) is read through `read`, the loader's other path.
  const loose = p as unknown as { read?: (id: number, off: number, len: number) => Uint8Array };
  const read = loose.read?.bind(p);
  if (read) loose.read = (id, off, len) => { reads.add(id); return read(id, off, len); };
  return Object.assign(p, { reads });
}

async function openPool(spec: StoreSpec, names: PoolNames): Promise<Pool> {
  if (spec.kind === "module") {
    const m = await dynamicImport(spec.url);
    if (typeof m.openStore !== "function") throw new Error(`pnp: ${spec.url} exports no openStore(names, args)`);
    return m.openStore(names, spec.args);
  }
  return opfsPool(names, spec.prefix ?? "pnp-tx-");
}

/**
 * The pool's names: the journal, the scratch, one blob per deployed artefact
 * (`path` with `/` as `_`), and one index slot per proving
 * location (`<location>.index.bin`): the deployed key's index is installed
 * into it once and reopened on every later load (ms, not the ~2 s install),
 * and lives there instead of in linear memory (~160 MiB for the three
 * deployed keys at 1 GiB `maxPages`).
 */
function poolNames(ids: Record<string, number>, indexes: Record<string, number>): PoolNames {
  const names: PoolNames = [[POOL.journal, "journal.bin"], [POOL.scratch, "scratch.bin"]];
  for (const [path, id] of Object.entries(ids)) names.push([id, `${path.replace(/\//g, "_")}.bin`]);
  for (const [location, id] of Object.entries(indexes)) names.push([id, `${location.replace(/\//g, "_")}.index.bin`]);
  return names;
}

// ---------------------------------------------------------------------------
// State: one module instance, one pool, the attached keys.
// ---------------------------------------------------------------------------
interface State {
  keyManager?: KeyManager;
  storeSpec: StoreSpec;
  pnp: Pnp;
  store: Pool;
  network: string;
  source: string | null;
  blobs: ReturnType<typeof txBlobIds>;
  paths: string[];
  caps: WorkerCaps;
  verbose: boolean;
  /** A cancelled proof (no unwinding on wasm32) or a trap: nothing may be called again. */
  condemned: string | null;
  cancelRequested: boolean;
  /** The transaction's memory budget the page asked for (`{pnpInit}.totalBytes`), or null for the module's own. */
  totalBytes: number | null;
  /** The default scratch ceiling the page asked for (`{pnpInit}.scratchLimitBytes`), or null for none. */
  scratchLimitBytes: number | null;
  /** The durable ledger (see `idbLedger`), or null. */
  ledger: RawLedger | null;
  /** The ledger's key namespace: the pool's prefix. */
  ns: string;
  /** The ring's rows (`profile.maxN`) when the worker has one, else null. */
  ringMaxN: number | null;
  /** Supplied keys of at least this many prover-key bytes go to the pool as blobs (`unstable.suppliedKeyBlobMinBytes`). */
  blobMinBytes: number;
  /** The supplied keys in the pool (`supplied-pool.ts`). */
  pool: SuppliedPool;
  /** The blob ids the module read in the current (or last) transaction call. */
  reads: Set<number>;
}

let state: State | null = null;
let queue: Promise<void> = Promise.resolve();

async function manager(s: State): Promise<KeyManager> {
  if (s.keyManager) return s.keyManager;
  const storage = await openKeyStorage(s.storeSpec);
  const manifest = manifestFor(s.network);
  const deployed = async () => manifest.keys.flatMap(key => {
    if (!s.blobs.keys[key.location]) return [];
    const files = [key.files.prover, key.files.verifier, key.files.bzkir];
    const present = files.every(f => { try { const id = s.blobs.ids[f.path]; return id !== undefined && s.store.size(id) === f.bytes; } catch { return false; } });
    if (!present) return [];
    const record: ProvingKeyInfo = {
      id: "builtin:" + key.location, location: key.location, version: s.network,
      kind: "builtin", bytes: files.reduce((n, f) => n + f.bytes, 0), pinned: true,
      sha256: { proverKey: key.files.prover.sha256, verifierKey: key.files.verifier.sha256, irSource: key.files.bzkir.sha256 },
      createdAt: 0, lastUsedAt: 0,
    };
    return [record];
  });
  // The supplied keys the pool holds are the manager's too (`supplied:<location>`), so prune, clear and a quota reach their files and index slots.
  storage.builtins = async () => [
    ...(await deployed()),
    ...(await s.pool.entries()).map(({ location, record }): ProvingKeyInfo => ({
      id: "supplied:" + location, location, version: "supplied", kind: "supplied",
      bytes: record.bytes[0] + record.bytes[1] + record.bytes[2], pinned: false,
      sha256: { proverKey: record.sha[0], verifierKey: record.sha[1], irSource: record.sha[2] },
      createdAt: record.usedAt, lastUsedAt: record.usedAt,
    })),
  ];
  storage.removeBuiltin = async id => {
    if (id.startsWith("supplied:")) {
      await s.pool.release(id.slice("supplied:".length));
      reattach(s);
      return;
    }
    const key = manifest.keys.find(k => "builtin:" + k.location === id);
    if (!key) throw new Error("pnp keys: unknown built-in key");
    for (const f of [key.files.prover, key.files.verifier, key.files.bzkir]) {
      const blob = s.blobs.ids[f.path];
      if (blob !== undefined) { s.store.truncate(blob, 0); s.store.flush(blob); }
      // A zero-sized blob cannot reuse an old verified ledger entry.
    }
    const index = s.blobs.indexes[key.location];
    if (index !== undefined) { s.store.truncate(index, 0); s.store.flush(index); }
    // What stays is attached again — the other deployed keys, the SRS and the supplied keys the pool holds attached — so a removal does not leave them detached.
    reattach(s);
  };
  return s.keyManager = new PoolKeyManager(storage, s);
}

/**
 * What a key's index slot still needs, for the room made when the storage
 * refuses it: the index's own size as the module reads it from the key's
 * head (`txIndexBytes`: what the install writes, each column on 64 KiB
 * boundaries, and the working column a transforming install leaves
 * reserved) and the slot's header, less what the refused install had
 * written of it (room again once the slot is emptied). A module that cannot
 * say (an older build, a retained-line key) is answered by the old rule:
 * twice the prover key, at least 16 MiB — short of a class-forms index at
 * k ≤ 15 (about three times a two-form one), where the room made may not be
 * enough and the install fails as it did before. At least 1 MiB either way.
 */
function indexNeed(s: State, location: string, proverKeyBytes: number, written = 0): number {
  let exact: number | null = null;
  try { exact = s.pnp.txIndexBytes?.(location) ?? null; } catch { exact = null; }
  const whole = exact !== null ? exact + INDEX_HEADER_BYTES : Math.max(2 * proverKeyBytes, 16 * 1048576);
  return Math.max(whole - written, 1048576);
}
/** A key-index slot's header before its store (`KEY_INDEX_HEADER_BYTES` of pnp-wasm: one 64 KiB column boundary). */
const INDEX_HEADER_BYTES = 65536;

/** What the origin may still write, as `navigator.storage.estimate()` says (quota less usage); null where it says nothing. */
async function storageRoom(): Promise<number | null> {
  try {
    const e = await (globalThis as { navigator?: { storage?: { estimate?(): Promise<{ quota?: number; usage?: number }> } } }).navigator?.storage?.estimate?.();
    return e && typeof e.quota === "number" && typeof e.usage === "number" ? Math.max(0, e.quota - e.usage) : null;
  } catch {
    return null;
  }
}

/**
 * The key manager of a worker with a pool: a removal, a prune, a clear or
 * a quota frees storage, so keys the storage refused are tried in the pool
 * again, and files no record names go with it (`sweep`).
 */
class PoolKeyManager extends KeyManager {
  constructor(storage: ConstructorParameters<typeof KeyManager>[0], private readonly s: State) {
    super(storage);
  }

  private async freed<T>(work: Promise<T>): Promise<T> {
    const out = await work;
    this.s.pool.storageFreed();
    await sweep(this.s);
    return out;
  }

  override remove(id: string, options?: { force?: boolean }) { return this.freed(super.remove(id, options)); }
  override clear(options?: { includePinned?: boolean }) { return this.freed(super.clear(options)); }
  override prune(options?: { maxBytes?: number }) { return this.freed(super.prune(options)); }
  override setQuota(bytes: number | null) { return this.freed(super.setQuota(bytes)); }
}

/**
 * The pool's `supplied-*` files no record names, removed: not a location's,
 * not a registered key's index slot (the key manager's records say which),
 * not a file a proof holds. Where the registered keys cannot be read,
 * nothing is swept.
 */
async function sweep(s: State): Promise<string[]> {
  if (!stageable(s)) return [];
  const keep = new Set<string>();
  const files = new Set<string>();
  try {
    const m = await manager(s);
    for (const r of await m.list()) if (r.kind === "custom") keep.add(indexSlotName(r.sha256.proverKey));
    for (const f of await m.storedFiles()) files.add(f);
  } catch {
    return [];
  }
  // A registered key removed since this worker read it in place: forgotten here, its location detached.
  if (await s.pool.forgetViews(files)) reattach(s);
  return s.pool.sweep(keep);
}

/** Every deployed key whose three files are in the pool at their pinned lengths. */
function deployedPresent(s: State) {
  return manifestFor(s.network).keys.filter((key) => {
    if (!s.blobs.keys[key.location]) return false;
    return [key.files.prover, key.files.verifier, key.files.bzkir].every((f) => { try { const id = s.blobs.ids[f.path]; return id !== undefined && s.store.size(id) === f.bytes; } catch { return false; } });
  });
}

/**
 * Detach everything and attach again what stays: the deployed keys present,
 * every SRS of its pinned length, and the supplied keys this worker holds
 * attached from the pool; a registered key read in place is attached again
 * by the next call that names it. After a removal (the key manager's, a
 * released supplied key), so nothing left attached names a blob that is
 * gone, and before a call that does not name a key read in place.
 */
function reattach(s: State): void {
  const manifest = manifestFor(s.network);
  s.pnp.detachTxKeys();
  const present = deployedPresent(s);
  const keys = Object.fromEntries(present.map((k) => [k.location, s.blobs.keys[k.location]!]));
  const indexes = Object.fromEntries(present.map((k) => [k.location, s.blobs.indexes[k.location]!]));
  const srs = Object.fromEntries(manifest.srs.flatMap((entry) => {
    const id = s.blobs.srs[entry.k];
    return id !== undefined && s.store.size(id) === entry.bytes ? [[entry.k, id]] : [];
  }));
  s.caps.attached = { ...s.caps.attached, ...s.pnp.attachTxKeys({ keys, indexes, srs, threads: s.caps.threads, totalBytes: s.totalBytes ?? undefined, scratchLimitBytes: s.scratchLimitBytes }) };
  for (const [location, x] of s.pool.staged) {
    s.pnp.attachTxKeys({ keys: { [location]: { prover: x.ids.prover, verifier: x.ids.verifier, ir: x.ids.ir } }, indexes: { [location]: x.ids.index }, threads: s.caps.threads, totalBytes: s.totalBytes ?? undefined, scratchLimitBytes: s.scratchLimitBytes });
  }
  // Registered keys read in place: their files are open only during a call, so the next call that names one attaches it again.
  s.pool.detached();
}

const log = (s: string) => {
  if (state?.verbose) post({ pnpLog: `[+${Date.now() - T0}ms] ${s}` });
};

function summarise(records: ArtefactRecord[], ms: number): ArtefactSummary {
  const count = (state_: ArtefactRecord["state"]) => records.filter((r) => r.state === state_).length;
  return {
    count: records.length,
    present: count("present"),
    fetched: count("fetched"),
    resumed: count("resumed"),
    bytes: records.reduce((n, r) => n + r.bytes, 0),
    transferred: records.reduce((n, r) => n + r.transferred, 0),
    ms,
  };
}

/** `fetchArtefacts` into the pool (resumed, verified by the manifest's pins; nothing fetched twice), then `attachTxKeys`. */
async function fetchAndAttach(s: State, paths: string[], source: string | null) {
  const t0 = Date.now();
  const records: ArtefactRecord[] = await s.pnp.fetchArtefacts({
    network: s.network,
    source: source ?? undefined,
    ids: s.blobs.ids,
    paths,
    // The ledger: a present full-length blob with a record is trusted
    // instead of being hashed again on every create.
    ledger: s.ledger ? artefactLedger(s.ledger, s.ns) : null,
    onProgress: ({ path, id, done, total }) => post({ pnpArtefact: { path, id, done, total } }),
  });
  const summary = summarise(records, Date.now() - t0);
  log(`${summary.count} artefacts in the pool in ${summary.ms} ms (${summary.present} present, ${summary.fetched} fetched, ${summary.resumed} resumed)`);
  // Attach what the records cover: a subset of the set attaches a subset of the locations.
  const have = new Set(records.map((r) => r.path));
  const keys: Record<string, { prover: number; verifier: number; ir: number }> = {};
  const manifest = manifestFor(s.network);
  for (const key of manifest.keys) {
    const k = s.blobs.keys[key.location];
    if (!k) continue;
    if (have.has(key.files.prover.path) && have.has(key.files.verifier.path) && have.has(key.files.bzkir.path)) keys[key.location] = k;
  }
  const srs: Record<number, number> = {};
  for (const e of manifest.srs) {
    const id = s.blobs.srs[e.k];
    if (have.has(e.path) && id != null) srs[e.k] = id;
  }
  // A module without the transaction prover (built without `tx`) keeps the
  // artefacts in the pool and attaches nothing: `caps.tx` says so, and a
  // transaction call fails by name.
  const indexes: Record<string, number> = {};
  for (const location of Object.keys(keys)) if (s.blobs.indexes[location] != null) indexes[location] = s.blobs.indexes[location];
  const attached = s.caps.tx
    ? s.pnp.attachTxKeys({ keys, srs, indexes, threads: s.caps.threads, totalBytes: s.totalBytes ?? undefined, scratchLimitBytes: s.scratchLimitBytes })
    : { locations: 0, srs: 0, indexes: 0, totalBytes: null };
  log(s.caps.tx ? `attached ${attached.locations} locations, ${attached.srs} SRS files, ${attached.indexes} index slots; memory budget ${attached.totalBytes == null ? "the module's" : `${(attached.totalBytes / 1048576).toFixed(0)} MiB`}` : "the module has no transaction prover (pnpw_prove_tx): nothing attached");
  // The deployed keys' indexes into their slots now, so the first
  // transaction pays no install and a later load reopens them: an install
  // is ~2 s in wasm for the three keys, a reopen is milliseconds.
  // The reopen hashes the `.prover` to find the index (1.4 s at
  // k=20, ~19 MB of blake2b per launch at k≤15). The ledger remembers the
  // digest the first open computed, against the artefact's SHA-256 that
  // `fetchArtefacts` verified, and a module exporting `pnpw_key_open_hinted`
  // takes it as the hint; older modules ignore it (`hinted: false`).
  const installed: Record<string, { reopened: boolean; hinted: boolean; ms: number; k: number; mib: number }> = { ...s.caps.attached?.installed };
  if (s.caps.tx && typeof s.pnp.installDeployedKey === "function" && attached.indexes > 0) {
    for (const location of Object.keys(indexes)) {
      const sha = manifestKey(manifest, location)?.files.prover.sha256 ?? null;
      const hintKey = sha ? `index:${s.ns}${location}:${sha}` : null;
      const hint: { digest?: string } | null = s.ledger && hintKey ? await s.ledger.get(hintKey) : null;
      const t0 = Date.now();
      const r = s.pnp.installDeployedKey({ location, digestHint: hint?.digest ?? null });
      const ms = Date.now() - t0;
      installed[location] = { reopened: r.reopened, hinted: !!r.hinted, ms, k: r.k, mib: r.indexBytes / 1048576 };
      log(`${location}: key index ${r.reopened ? (r.hinted ? "reopened on the ledger's digest" : "reopened") : "installed"} in slot ${r.slot} (k=${r.k}, ${(r.indexBytes / 1048576).toFixed(1)} MiB) in ${ms} ms`);
      const digest = typeof s.pnp.indexDigest === "function" ? s.pnp.indexDigest(r.handle) : r.digest;
      if (s.ledger && hintKey && digest && hint?.digest !== digest) await s.ledger.set(hintKey, { digest, storedAt: Date.now() });
      s.pnp.keyRelease(r.handle);
    }
  }
  s.caps.attached = s.caps.tx ? { ...attached, installed } : null;
  s.caps.artefacts = summary;
  return { summary, records, attached: s.caps.attached ?? attached };
}

// ---------------------------------------------------------------------------
// Supplied keys from the pool. A dApp's key travels to this worker as bytes;
// framed into the module call it would sit in linear memory whole — with
// the frame's copy and the decoder's beside it, and its key index too (the
// in-memory index of a location without a slot): a k=20 contract's 0.9 GB
// key and 1.53 GiB index do not fit a 4 GiB wasm32 memory. A key of at
// least `blobMinBytes` goes to the pool instead, as the deployed keys do:
// its three parts as blobs named by their SHA-256 (written once, trusted
// after on the ledger's record of a full write), an index slot named by the
// prover key's, attached by location (`attachTxKeys`), so the module reads
// the key where it lies and keeps its index in the slot across loads.
// Smaller keys stay in the call: a few hashes and handles would cost more
// than their bytes.
// ---------------------------------------------------------------------------

/** Whether this worker can attach supplied keys from the pool: a module with the transaction prover and index slots, a pool that opens blobs between jobs. */
function stageable(s: State): boolean {
  return s.caps.tx && typeof s.pnp.e.pnpw_tx_attach_index === "function" && s.pool.usable;
}

/**
 * The buffers of the supplied keys a call put in the pool, handed back to
 * the page: they arrived as a copy and the module reads the pool from here
 * on, and a worker blocked in a proof collects nothing. A buffer another key
 * of the call still frames (one buffer under several views) stays.
 */
function giveBack(keys: SuppliedKeys, pooled: string[], frame: SuppliedKeys, also: Array<Uint8Array | undefined> = []): void {
  // What the call still reads stays: the framed keys, the transaction, anything else of the request (a dApp may carve them all from one buffer).
  const kept = new Set<ArrayBufferLike>();
  for (const m of Object.values(frame)) for (const p of [m?.proverKey, m?.verifierKey, m?.irSource]) if (p) kept.add(p.buffer);
  for (const p of also) if (p) kept.add(p.buffer);
  const out: ArrayBuffer[] = [];
  for (const location of pooled) {
    const m = keys[location];
    for (const p of [m?.proverKey, m?.verifierKey, m?.irSource]) {
      const b = p?.buffer;
      if (b instanceof ArrayBuffer && !kept.has(b) && !out.includes(b) && b.byteLength > 0) out.push(b);
    }
  }
  if (!out.length) return;
  try { post({ pnpRelease: true }, out); } catch { /* not transferable here: left to the collector */ }
}

async function init(req: InitRequest) {
  if (state) throw new Error("pnp: the worker is already initialised");
  const manifest = manifestFor(req.network);
  const blobs = txBlobIds(manifest);
  const paths = req.paths ?? deployedSet(manifest);
  const wanted = new Set(paths);
  // dApp circuits may need a different k from the built-ins. Reserve empty
  // slots for every pinned SRS so paths/fetchArtefacts can fetch it on demand.
  // Keep deployed IDs and index IDs stable across existing pools.
  for (const srs of manifest.srs) {
    const id = blobs.ids[srs.path] ?? blobs.next++;
    blobs.ids[srs.path] = id;
    blobs.srs[srs.k] = id;
  }
  const store = readsKept(await openPool(req.store, poolNames(blobs.ids, blobs.indexes)));
  const { ledger, reason: ledgerReason } = await openLedger(req.ledger);
  let pnp: Pnp;
  try {
    // The module: the page's precompiled `WebAssembly.Module` when it sent
    // one (compiled once, streamed, reused by the worker after a cancel),
    // else the bytes of `wasm`, compiled here.
    const precompiled = req.module instanceof WebAssembly.Module ? req.module : null;
    const bytes = precompiled ? null : await readBytes(req.wasm);
    const moduleBytes = precompiled ? (req.moduleBytes ?? 0) : bytes!.byteLength;
    // The channel: this worker posts progress and events itself, from the
    // hooks `proveTransaction` installs (so every `{pnpProgress}` carries
    // `proofs`); the loader's own worker post is switched off.
    pnp = await load(precompiled ?? bytes!, store, req.ring, {
      maxPages: req.maxPages, importedMin: precompiled ? req.importedMin ?? null : undefined, profile: req.profile ?? undefined, postProgress: false, scratchSealing: req.scratchSealing,
    });
    const tx = typeof pnp.e.pnpw_prove_tx === "function";
    // The epoch follows the network; a module without the transaction prover
    // has none to select (it keeps the artefacts and attaches nothing).
    if (tx) pnp.setLedgerVersion(manifest.ledger === "9" ? 9 : 8);
    const caps: WorkerCaps = {
      abi: pnp.abi, tx, moduleBytes, compiled: precompiled ? "page" : "worker", ledger: ledger ? { kind: "idb" } : null, ledgerReason, maxPages: req.maxPages,
      threads: 1, threadsReason: null, gpu: false, ntt: false, cancelCell: !!pnp.cancel, storeKind: req.store.kind, attached: null, artefacts: null,
    };
    const ringMaxN = req.ring && req.profile && Number.isInteger((req.profile as { maxN?: number }).maxN) ? (req.profile as { maxN: number }).maxN : null;
    state = {
      pnp, store, storeSpec: req.store, network: req.network, source: req.source, blobs, paths, caps, verbose: !!req.verbose, condemned: null, cancelRequested: false,
      totalBytes: req.totalBytes ?? null, scratchLimitBytes: req.scratchLimitBytes ?? null, ledger, ns: poolNamespace(req.store),
      ringMaxN, blobMinBytes: req.suppliedKeyBlobMinBytes ?? SUPPLIED_BLOB_MIN_BYTES,
      pool: null as unknown as SuppliedPool, reads: store.reads,
    };
    const st = state;
    st.pool = new SuppliedPool({
      store,
      nextId: () => blobs.next++,
      attach: (location, ids) => {
        st.pnp.attachTxKeys({ keys: { [location]: { prover: ids.prover, verifier: ids.verifier, ir: ids.ir } }, indexes: { [location]: ids.index }, threads: st.caps.threads, totalBytes: st.totalBytes ?? undefined, scratchLimitBytes: st.scratchLimitBytes });
      },
      // The module's maximum memory beside the memory budget (a fifth of it where the module's own memory budget applies).
      inCallBytes: () => { const maxMemory = req.maxPages * 65536; return Math.max(0, maxMemory - (st.totalBytes ?? maxMemory * 0.8)); },
      log,
      // Supplied keys the key manager holds pinned (`prover.keys.pin("supplied:<location>")`) are never let go for room.
      // Read without the key manager's lock: a proof holds it (withKeys) while the pool makes room.
      pinned: async () => new Set([...(await (await manager(st)).pinnedIds())].filter((id) => id.startsWith("supplied:")).map((id) => id.slice("supplied:".length))),
      // The origin's room as the browser estimates it (OPFS); a module store says nothing.
      room: req.store.kind === "opfs" ? storageRoom : undefined,
    });
    log(`module ${precompiled ? "instantiated from the page's Module" : "loaded"}, ${(moduleBytes / 1048576).toFixed(2)} MiB, ABI ${pnp.abi}, tx ${tx ? "pnp-tx" : "none"}, maximum memory ${req.maxPages} pages; ledger ${ledger ? "idb" : `none (${ledgerReason})`}`);
    // Threads: the page spawns them (`ThreadWorkerSupervisor`) — a nested
    // worker would start through this worker's event loop, which is blocked
    // inside the proof. `startThreadPool` announces the cell with the pool.
    if (req.threads > 1 && !pnp.builtWithAtomics()) {
      // A host build under a threads request (the module named is not the threads build): one thread, said so, never a failure.
      caps.threadsReason = "the module is not a threads build (no shared memory): one thread";
      log(caps.threadsReason);
      announceCancelCell(pnp);
    } else if (req.threads > 1) {
      caps.threads = await startThreadPool(pnp, req.threads);
      log(`pool of ${caps.threads} thread(s) ready`);
    } else {
      announceCancelCell(pnp);
    }
    if (req.ring) {
      caps.gpu = pnp.gpuInstall(req.gpuMinPoints ?? 8192, 0, req.profile ?? null);
      // `gpu: "auto"`: the device stays only if it answers a product-size MSM
      // faster than this pool does, and with the pool's answer. Asked once,
      // here, of this device — not assumed from another machine's.
      if (caps.gpu && req.gpuProbeLogN) {
        const p = gpuProbe(pnp, req.gpuProbeLogN);
        caps.gpuProbe = p;
        const wins = p.answered && p.agrees && p.gpuMs < p.cpuMs;
        log(`gpu probe, 2^${req.gpuProbeLogN} points: device ${p.gpuMs.toFixed(1)} ms, pool of ${caps.threads} ${p.cpuMs.toFixed(1)} ms, answered ${p.answered}, agrees ${p.agrees} -> ${wins ? "the device" : "the pool"}`);
        if (!wins) {
          pnp.gpuDisable();
          caps.gpu = false;
        }
      }
      // `gpuSplit`: where the device was kept, every MSM is the agent's and
      // the pool's at once (`pnpw_gpu_split`). Off unless asked.
      if (caps.gpu && req.gpuSplit) {
        caps.split = gpuSplit(pnp, 0);
        log(`gpu split (the agent and the pool on every MSM at once) = ${caps.split}`);
      }
      // The transforms too (`gpuInstallNtt`, the stand's `?ntt=16`): the
      // paged prover's blocked transforms from `2^gpuNttMinLogN` elements go to
      // the agent over the same ring — the index install's class transforms
      // as well as the proof's, so this comes before `fetchAndAttach`.
      // `"auto"`: the floor is the device's answer (`gpuNttFloor`), asked at
      // the k of every circuit this worker proves — the deployed keys among
      // `paths`, `ks` — before the hook is installed, as the probe needs.
      const ks = manifest.keys.filter((k) => Number.isInteger(k.k) && wanted.has(k.files.prover.path)).map((k) => k.k as number);
      if (req.gpuNttMinLogN === "auto" && caps.gpu) {
        const f = gpuNttFloor(pnp, ks, req.gpuNttProbe ?? {});
        caps.nttFloor = f;
        // Each round: the means, the kept runs' range and each block's first run.
        const runs = (kept?: number[], first?: number[]) =>
          kept?.length ? ` [${Math.min(...kept).toFixed(2)}-${Math.max(...kept).toFixed(2)}, first ${(first ?? []).map((ms) => ms.toFixed(2)).join("/")}]` : "";
        const probes = f.probes.map((p) =>
          `2^${p.logN}${(p.round ?? 1) > 1 ? ` round ${p.round}` : ""}: device ${p.gpuMs.toFixed(2)} ms${runs(p.gpuRuns, p.gpuFirstMs)}, pool ${p.cpuMs.toFixed(2)} ms${runs(p.cpuRuns, p.cpuFirstMs)}` +
          `${!p.answered ? " (not taken)" : p.agrees ? "" : " (NOT the pool's)"}${p.tie ? ` (undecided, a tie: the ${p.tie})` : p.undecided ? " (undecided)" : ""}`);
        const asked = f.asked ? `, kept ${f.asked.kept || "the module's"}, a tie to the ${f.asked.tie}` : "";
        log(`gpu transform probe, pool of ${caps.threads}${asked}: ${probes.join("; ") || "nothing probed"} -> ${f.floor ? `from 2^${f.floor}` : "none"} on the device (${f.reason})`);
        // An agent absent or timed out on a probe is given up on by the
        // bridge: everything goes to the CPU from here, so the device is not
        // reported as kept, as after a lost MSM probe.
        if (f.probes.some((p) => !p.answered) && pnp.gpuStats().gave_up) {
          caps.gpu = false;
          log("gpu transform probe: the agent did not answer, the bridge gave it up");
        }
      }
      const nttMin = caps.nttFloor ? caps.nttFloor.floor : typeof req.gpuNttMinLogN === "number" ? req.gpuNttMinLogN : 16;
      // A class's LIST of transforms may be worth the device where one
      // transform is not: under `nttMin` a request's fixed cost is what the
      // single transform loses to, and a request that carries several
      // shares it (`gpuNttMany`). `gpuNttListMinLogN: "auto"` asks the
      // device about a list's batch at the circuits' sizes under the floor
      // (`gpuNttListFloor`) — with the module's switch on, before the hook
      // is installed, as the probe needs; a number is taken as given.
      const wantMany = req.gpuNttFlight !== false && req.gpuNttMany !== false;
      let listMin: number | null = typeof req.gpuNttListMinLogN === "number" ? req.gpuNttListMinLogN : null;
      let batchesWrong = false;
      if (req.gpuNttListMinLogN === "auto" && caps.gpu && wantMany && nttMin > 0 && ks.some((k) => k < nttMin) && gpuNttMany(pnp, true)) {
        const g = gpuNttListFloor(pnp, ks, nttMin, req.gpuNttProbe ?? {});
        caps.nttListFloor = g;
        batchesWrong = g.floor === null;
        listMin = g.floor !== null && g.floor < nttMin ? g.floor : null;
        const runs = (kept?: number[], first?: number[]) =>
          kept?.length ? ` [${Math.min(...kept).toFixed(2)}-${Math.max(...kept).toFixed(2)}, first ${(first ?? []).map((ms) => ms.toFixed(2)).join("/")}]` : "";
        const probes = g.probes.map((p) =>
          `2^${p.logN}${(p.round ?? 1) > 1 ? ` round ${p.round}` : ""}: ${p.batch ?? "?"} a request, device ${p.gpuMs.toFixed(2)} ms a transform${runs(p.gpuRuns, p.gpuFirstMs)}, pool ${p.cpuMs.toFixed(2)} ms${runs(p.cpuRuns, p.cpuFirstMs)}` +
          `${!p.answered ? " (no batch)" : p.agrees ? "" : " (NOT the pool's)"}${p.tie ? ` (undecided, a tie: the ${p.tie})` : p.undecided ? " (undecided)" : ""}`);
        log(`gpu transform probe, lists in batches below 2^${nttMin}: ${probes.join("; ") || "nothing probed"} -> ${listMin !== null ? `lists from 2^${listMin}` : batchesWrong ? "no batches on this device" : "none below the floor"} (${g.reason})`);
        // An agent lost on this probe is given up on, as on the transforms'.
        if (g.probes.some((p) => !p.answered) && pnp.gpuStats().gave_up) {
          caps.gpu = false;
          log("gpu transform probe (batches): the agent did not answer, the bridge gave it up");
        }
      }
      caps.ntt = caps.gpu && nttMin > 0 ? pnp.gpuInstallNtt(nttMin) : false;
      // A class's list and a four-step's blocks then go one in flight while
      // their neighbours are read and written (`gpuInstallNttFlight`), unless
      // the page said `gpuNttFlight: false`: the same bytes, no new memory,
      // only where the transforms are the agent's.
      const nttFlight = caps.ntt && req.gpuNttFlight !== false ? pnp.gpuInstallNttFlight() : false;
      caps.nttFlight = nttFlight;
      // And a class's list goes several transforms to a request where the
      // agent's ring carries them (`gpuNttMany`, the module's switch), unless
      // the page said `gpuNttMany: false`: the same bytes and the same
      // memory, a request's fixed cost shared by the batch. Only where the
      // lists fly (the batches are the flight's), and set both ways, so the
      // module's own default does not decide. `nttMany` is true only where
      // the module has the switch and the bridge took it.
      // A device whose batch was not the pool's (the lists' probe) gets none.
      const many = nttFlight && wantMany && !batchesWrong;
      const nttMany = caps.gpu ? gpuNttMany(pnp, many) && many : false;
      caps.nttMany = nttMany;
      // The lists' floor, where the batches are on and it is under the
      // transforms' (`gpuNttListFrom`); taken back otherwise, so a floor
      // set before does not outlive its batches.
      const listFrom = nttMany && listMin !== null && listMin < nttMin ? listMin : null;
      caps.nttListMin = caps.gpu && gpuNttListFrom(pnp, listFrom) ? listFrom : null;
      // And the paged prover's numerator windows, when asked (`gpuWindows`).
      const windows = caps.gpu && req.gpuWindows ? pnp.gpuInstallWindows() : false;
      log(`gpu backend installed = ${caps.gpu}, transforms from 2^${nttMin} on the device = ${caps.ntt}, in flight = ${nttFlight}, several to a request = ${nttMany}${caps.nttListMin !== null ? ` (lists from 2^${caps.nttListMin})` : ""}, windows on the device = ${windows}`);
    }
    // The prover a transaction's proofs run (`txProverKind`): the module's rule
    // unless the page pinned one.
    if (req.txProverKind && req.txProverKind !== "auto") {
      txProverKind(pnp, req.txProverKind);
      log(`transaction prover kind pinned: ${req.txProverKind}`);
    }
    pnp.journalAttach(POOL.journal);
    // The index forms (`keyIndexForms`): the module's rule by k unless the
    // page chose; set before the artefacts attach, which is where the
    // deployed keys' indexes are installed.
    if (req.keyIndexForms && req.keyIndexForms !== "auto") keyIndexForms(pnp, req.keyIndexForms);
    if (req.fetch) await fetchAndAttach(state, paths, req.source);
    // The pool opens: files no record names (a key changed in another worker, a write cut short) go.
    try { await sweep(state); } catch { /* a sweep is housekeeping, never a failed start */ }
    caps.memBytes = Math.round(pnp.memMiB() * 1048576);
    post({ pnpReady: caps });
  } catch (err) {
    state = null;
    try { store.close(); } catch { /* the failure above is the one to report */ }
    try { ledger?.close(); } catch { /* same */ }
    throw err;
  }
}

function fail(id: number, op: TxRequest["op"] | "fetch" | "keys" | "prepare" | "upload", err: unknown) {
  // Keys let go for room during the call are its own to report, failed or not.
  const taken = state?.pool?.takeEvicted() ?? [];
  const evicted = taken.length ? { evicted: taken } : {};
  if (err instanceof PnpCancelledError) {
    const s = state;
    if (s) s.condemned = err.reason ?? "cancelled";
    post(withKeyKs({ pnpDone: true, id, ok: false, op, reason: err.reason, cancelLatencyMs: err.elapsedMs ?? null, error: err.message, ...evicted }));
    return;
  }
  if (err instanceof PnpScratchLimitError) {
    // An ordinary failure: the proof's scratch is released, the instance lives on.
    post(withKeyKs({ pnpDone: true, id, ok: false, op, scratchLimit: true, error: err.message, detail: err.detail, ...evicted }));
    return;
  }
  if (err instanceof StorageFullError) {
    post(withKeyKs({ pnpDone: true, id, ok: false, op, storageFull: true, error: err.message, ...evicted }));
    return;
  }
  const trapped = typeof WebAssembly !== "undefined" && err instanceof WebAssembly.RuntimeError;
  if (trapped && state) state.condemned = "trap";
  const e = err as { txCode?: unknown; gpuGaveUp?: unknown } | null;
  post(withKeyKs({
    pnpDone: true, id, ok: false, op, error: String((err as Error)?.stack ?? err), condemned: trapped,
    ...evicted,
    ...(trapped && state ? { memoryTrap: memoryTrap(state) } : {}),
    ...(typeof e?.txCode === "number" ? { txCode: e.txCode } : {}),
    ...(e?.gpuGaveUp === true ? { gpuGaveUp: true } : {}),
  }));
}

/**
 * Whether a trap was the renderer's memory: an allocation the module could
 * not grow its memory for aborts as any trap does, so the memory is asked to
 * grow 64 MiB more now. A refusal is the page's memory under pressure; a
 * memory near the module's maximum is the memory budget's doing, not a ring's,
 * and is not counted. (The condemned instance is let go; the 64 MiB with it.)
 */
function memoryTrap(s: State): boolean {
  try {
    const mem = (s.pnp as unknown as { mem?: WebAssembly.Memory }).mem;
    if (!mem) return false;
    if (mem.buffer.byteLength / 65536 + 1024 > s.caps.maxPages) return false;
    mem.grow(1024);
    return false;
  } catch {
    return true;
  }
}

/** The module's own codes of a failure the material can be the cause of: it did not decode (FORMAT), its proof did not verify (VERIFY), a blob did not read (IO). */
const MATERIAL_CODES = new Set([-21, -24, -25]);

/**
 * Whether a failed call can come from its material, by the module's own
 * code of it (`txCode`, also behind a journalled step's -3): never a cancel,
 * a witness its circuit rejects, a location or SRS missing, a scratch ceiling
 * or a memory budget — and never by a message's text.
 */
function fromMaterial(err: unknown): boolean {
  if (err instanceof PnpCancelledError || err instanceof PnpScratchLimitError || err instanceof StorageFullError) return false;
  const code = (err as { txCode?: unknown } | null)?.txCode;
  return typeof code === "number" && MATERIAL_CODES.has(code);
}

/**
 * One transaction call with the material resolved: `keys` the call's own
 * merged with the registered ones read as bytes, `files` the registered
 * ones read in place (`withKeys`' `byFile`). A proof whose largest
 * supplied circuit needs a ring larger than the worker's is not started
 * (`ringWanted`). Then the keys the page named by digest come from the
 * pool (or are asked for: `keysWanted`), the large keys it sent go there,
 * the registered ones are attached in place, the rest framed.
 *
 * A failure is classified by what failed in this call, never by a
 * message's text. A write the storage refused is classified by the blob of
 * the call's first refusal (`storeErrorList()`, scoped to the call): the
 * index slot of any location the pool holds attached releases that key
 * (and what was written of its slot) and sends it into the call next —
 * asked for again where the page holds its bytes in this call, a
 * registered key's next call reading it into the call, one attached by an
 * earlier call `PnpStorageFullError`; any other blob (the scratch, a
 * deployed key's index) is `PnpStorageFullError` with the pool untouched. A
 * refused journal write is not counted (`causeRefusal`): the module goes on
 * without its record. A failure the module says can come from the material
 * (`fromMaterial`: it did not decode, verify or read) checks the used
 * material the call read against its records; what does not verify is
 * dropped (and the module's cache of it with it), what verifies is left
 * alone. Other failures check nothing.
 */
async function runTx(req: TxRequest, keys: SuppliedKeys, files: Record<string, StoredKeyFile> = {}, registered: Record<string, string> = {}) {
  const s = state;
  callKeyKs = null;
  if (s && Object.keys(registered).length) {
    const ks: Record<string, number> = {};
    for (const [location, id] of Object.entries(registered)) {
      const file = files[location];
      const m = keys[location];
      const k = file ? await s.pool.viewK(file) : m?.proverKey instanceof Uint8Array ? await proverKeyK(m.proverKey) : null;
      if (k !== null) ks[id] = k;
    }
    if (Object.keys(ks).length) callKeyKs = ks;
  }
  if (!s || s.condemned || s.cancelRequested) {
    const outcome = runTxWithMaterial({ ...req, keys });
    if (outcome) fail(req.id, req.op, outcome.failed);
    return;
  }
  // What an earlier call let go was its own to report: dropped here, unless this is the same call asked again with
  // the keys its attempt wanted (that attempt's evictions are this call's).
  if (!req.again) s.pool.takeEvicted();
  try {
    // A key read in place is the material of the calls that name it (its file is open during those alone): hidden from a call that
    // does not, which then finds no key material there — its attachment and warm context kept, nothing else detached. A module
    // without `pnpw_tx_hide` detaches everything instead.
    const unnamed = [...s.pool.viewed.keys()].filter((location) => !files[location]);
    if (unnamed.length && !unnamed.every((location) => s.pnp.txHide(location, true))) reattach(s);
    if (req.op === "prove" && !req.ringFixed && s.ringMaxN !== null && s.caps.gpu) {
      let { kMax } = await suppliedSizes(keys);
      // A registered key read in place says its size in its stored file's first bytes.
      for (const file of Object.values(files)) {
        const k = await s.pool.viewK(file);
        if (k !== null && (kMax === null || k > kMax)) kMax = k;
      }
      if (kMax !== null && !ringHolds(s.ringMaxN, kMax, s.totalBytes ?? 0)) {
        log(`a supplied circuit of k=${kMax} needs a ring above ${s.ringMaxN} rows: asking the page for one`);
        return post(withKeyKs({ pnpDone: true, id: req.id, ok: false, op: req.op, ringWanted: { k: kMax }, error: `pnp: the GPU ring (${s.ringMaxN} rows) does not hold the paged block of a k=${kMax} circuit` }));
      }
    }
    const refs = stageable(s) ? await s.pool.resolve(req.keyRefs ?? {}) : { staged: {}, wanted: Object.keys(req.keyRefs ?? {}) };
    if (refs.wanted.length) return post(withKeyKs({ pnpDone: true, id: req.id, ok: false, op: req.op, keysWanted: refs.wanted, error: `pnp: the pool lacks the supplied keys of ${refs.wanted.join(", ")}` }));
    const { frame, staged } = await s.pool.stage(keys, stageable(s) ? s.blobMinBytes : -1, req.keyShas ?? {}, [...Object.keys(req.keyRefs ?? {}), ...Object.keys(files)]);
    const views: Record<string, StagedKey> = {};
    for (const [location, file] of Object.entries(files)) {
      views[location] = await s.pool.attachView(location, file);
      s.pnp.txHide(location, false);
    }
    const pooledNow = Object.keys(staged).filter((location) => staged[location]!.state !== "framed");
    giveBack(keys, pooledNow, frame, [req.bytes]);
    // The pooled keys' bytes are not held through the proof: the module reads them from the pool.
    for (const location of pooledNow) {
      delete (keys as Record<string, unknown>)[location];
      if (req.keys) delete (req.keys as Record<string, unknown>)[location];
    }
    const all = { ...refs.staged, ...staged, ...views };
    const used = Object.keys(all).filter((location) => all[location]!.state !== "framed");
    let outcome = runTxWithMaterial({ ...req, keys: frame }, all);
    if (!outcome) return;
    // A pooled key's index slot the storage refused: room first — the least recently used pooled keys let go (never
    // this call's, never pinned, never registered), what the refused install wrote of its slot emptied — and the call
    // tried once more.
    {
      const r = outcome.refusal;
      const pooled = r && !s.condemned && !(outcome.failed instanceof PnpCancelledError)
        ? s.pool.heldLocations().filter((location) => s.pool.indexId(location) === r.blob && s.pool.held(location)?.kind === "pooled")
        : [];
      if (pooled.length) {
        // What the refused install wrote of its slot is room again once the slot is emptied: the rest of the index is the need.
        const need = pooled.reduce((n, location) => n + indexNeed(s, location, s.pool.staged.get(location)?.lengths?.[0] ?? 0, s.pool.indexWritten(location)), 0);
        for (const location of pooled) s.pool.emptyIndex(location);
        // Every location this worker holds attached is kept (the transaction may walk keys it does not name), and with it this call's own.
        const keep = new Set([...used, ...pooled, ...s.pool.heldLocations()]);
        if ((await s.pool.canMakeRoom(need, keep)) && (await s.pool.evict(need, keep)) > 0) {
          log(`room made for the key index of ${pooled.join(", ")}: the call tried once more`);
          const again = runTxWithMaterial({ ...req, keys: frame }, all);
          if (!again) return;
          outcome = again;
        }
      }
    }
    const err = outcome.failed;
    if (!(err instanceof PnpCancelledError) && outcome.refusal) {
      // The call's first refused write, by the blob it was about, against every location the pool holds attached (named by this call or not).
      const { blob, error } = outcome.refusal;
      const refused = s.pool.heldLocations().filter((location) => s.pool.indexId(location) === blob);
      if (!refused.length) {
        // Not a key's: the proof's scratch or a deployed key's index (the journal's refusals are not counted). The pool is left as it is.
        throw new StorageFullError(`pnp: the origin's storage refused a write of the proof (blob ${blob ?? "?"}: ${String((error as Error)?.message ?? error)}); free the origin's storage (prover.keys.prune, clear or remove) and prove again`);
      }
      for (const location of refused) {
        if (s.pool.held(location)?.kind === "view") await s.pool.releaseView(location);
        else await s.pool.release(location);
        s.pool.frameOnly.add(location);
      }
      reattach(s);
      log(`no room in the origin's storage for the key index of ${refused.join(", ")}: their keys go into the call`);
      const registered = refused.filter((location) => files[location]);
      const earlier = refused.filter((location) => !used.includes(location));
      if (registered.length || earlier.length) {
        throw new StorageFullError(`pnp: the origin's storage had no room for the key index of ${[...registered, ...earlier].join(", ")} (${registered.length ? "registered: the next call reads them into the call" : ""}${registered.length && earlier.length ? "; " : ""}${earlier.length ? "attached by an earlier call: released, pass their keys to prove them in the call" : ""}) where the module's memory holds them; or free the origin's storage (prover.keys.prune, clear or remove)`);
      }
      return post(withKeyKs({ pnpDone: true, id: req.id, ok: false, op: req.op, keysWanted: refused, error: `pnp: the origin's storage had no room for the key index of ${refused.join(", ")}` }));
    }
    // Only material the call read: a failure before any key was read (a transaction that does not decode) checks nothing.
    const read = fromMaterial(err) ? used.filter((location) => s.pool.idsOf(location).some((id) => s.reads.has(id))) : [];
    if (read.length) {
      log(`a failure the material can cause (${(err as { txCode?: number }).txCode}): checking what the call read of ${read.join(", ")} against its records`);
      const { bad, corruptRegistered } = await s.pool.verify(read);
      if (bad.length || corruptRegistered.length) reattach(s);
      if (corruptRegistered.length) {
        throw new Error(`pnp keys: the stored file of the registered key(s) of ${corruptRegistered.join(", ")} is not the digests they were registered with: remove and register them again (${String((err as Error)?.message ?? err)})`);
      }
    }
    fail(req.id, req.op, err);
  } finally {
    s.pool.closeViews();
  }
}

/** Post the call's answer; nothing left for the caller to post. */
function answered(m: WorkerMessage, transfer?: Transferable[]): null {
  post(withKeyKs(m), transfer);
  return null;
}

/**
 * The sizes of the registered keys the transaction call in this worker's
 * turn took, by the id the page knows each by (`k` from its prover key's
 * first bytes): on every answer to that call, so the page plans the ring
 * for a call naming them (`keyIds`) before the worker sees it. Null outside
 * such a call.
 */
let callKeyKs: Record<string, number> | null = null;
function withKeyKs(m: WorkerMessage): WorkerMessage {
  if (!callKeyKs || !("pnpDone" in m)) return m;
  const ks = callKeyKs;
  callKeyKs = null;
  return { ...m, keyKs: ks } as WorkerMessage;
}

/**
 * The call's first refused write that can have failed it. The journal's
 * appends are not: the module ignores their errors (a proof goes on and
 * succeeds without its record), so a journal the storage refuses never
 * stands in for the call's own failure and its material check.
 */
function causeRefusal(s: State): { error: unknown; blob: number | null } | null {
  return s.pnp.storeErrorList().find((x) => isQuota(x.error) && x.blob !== POOL.journal) ?? null;
}

function runTxWithMaterial(req: TxRequest, staged: Record<string, StagedKey> = {}): { failed: unknown; refusal: { error: unknown; blob: number | null } | null } | null {
  const s = state;
  if (!s) return answered({ pnpDone: true, id: req.id, ok: false, op: req.op, error: "pnp: the worker is not initialised (post {pnpInit} first)" });
  if (s.condemned) return answered({ pnpDone: true, id: req.id, ok: false, op: req.op, error: `pnp: the instance was condemned by a ${s.condemned} proof; start a fresh worker`, condemned: true });
  if (s.cancelRequested) {
    s.cancelRequested = false;
    return answered({ pnpDone: true, id: req.id, ok: false, op: req.op, reason: "cancelled", error: "pnp: cancelled before it started" });
  }
  const { pnp } = s;
  s.reads.clear();
  // Whether the bridge gave the agent up during this call (and not before): a failure the page may try again on the create's ring.
  const gaveUp = () => (s.caps.gpu ? measured(() => pnp.gpuStats())?.gave_up === true : false);
  const gaveUpBefore = gaveUp();
  try {
    if (req.op === "check") {
      const result = pnp.checkTransaction({ tx: req.bytes, keys: req.keys ?? {} });
      const evicted = s.pool.takeEvicted();
      return answered({ pnpDone: true, id: req.id, ok: true, op: "check", result: evicted.length ? { ...result, evicted } : result });
    }
    if (req.op === "estimate") {
      const result = pnp.estimateTransaction({
        tx: req.bytes, keys: req.keys ?? {}, totalBytes: req.totalBytes, threads: s.caps.threads, gpu: s.caps.gpu, maxPages: s.caps.maxPages,
        scratchLimitBytes: req.scratchLimitBytes ?? null,
      });
      const evicted = s.pool.takeEvicted();
      return answered({ pnpDone: true, id: req.id, ok: true, op: "estimate", result: evicted.length ? { ...result, evicted } : result });
    }
    const before = pnp.memMiB();
    // The bridge's counters on either side of the call: `gpu` is this
    // transaction's, `gpuAfter` the cumulative reading the verbose log prints.
    const proving = {
      tx: req.bytes,
      keys: req.keys ?? {},
      deadlineMs: req.deadlineMs ?? null,
      scratchLimitBytes: req.scratchLimitBytes ?? null,
      onProgress: (p: TxProgress) => post({ pnpProgress: p }),
      onEvent: (e: ProofEvent) => post({ pnpEvent: e }),
    };
    // A seed is the stand's: its entry point is reached through the unstable subpath, and a shipped module refuses it by name.
    const { value: r, after: gpuAfter, delta: gpu } = counted(s.caps.gpu ? () => pnp.gpuStats() : null, () =>
      req.seed == null ? pnp.proveTransaction(proving) : proveTransactionSeeded(pnp, proving, req.seed),
    );
    const peak = pnp.metrics().peakLiveBytes;
    log(`proved ${r.len} bytes in ${r.ms} ms, mem ${before.toFixed(2)} -> ${pnp.memMiB().toFixed(2)} MiB, proofs ${JSON.stringify(r.proofs)}`);
    // Each proof's own time, prover and I/O (`Pnp.txProofStats`), and what
    // the device answered in this transaction, and how (`Pnp.gpuStats`):
    // in the result (`proofStats`, `gpu`), and for a measurement's log the
    // proofs and the counters so far, cumulative over the worker's life.
    const proofStats = measured(() => pnp.txProofStats());
    if (s.verbose) {
      if (proofStats) log(`proofs ${JSON.stringify(proofStats.map((q) => ({ k: q.k, proverKind: q.proverKind, ms: q.proveMs, diskRead: q.diskRead, diskWritten: q.diskWritten, ramTier: q.ramTierUsed })))}`);
      if (gpuAfter) log(`gpu ${JSON.stringify(gpuAfter)}`);
    }
    // A pooled location's k as its proof ran.
    for (const p of proofStats ?? []) if (staged[p.location] && staged[p.location]!.k == null) staged[p.location]!.k = p.k;
    const gpuGaveUp = s.caps.gpu ? (measured(() => pnp.gpuStats())?.gave_up === true) : false;
    const evicted = s.pool.takeEvicted();
    const result = { ...r, memMiB: pnp.memMiB(), peakMiB: peak == null ? null : peak / 1048576, proofStats, gpu, suppliedKeys: staged, gpuGaveUp, ...(evicted.length ? { evicted } : {}) };
    return answered({ pnpDone: true, id: req.id, ok: true, op: "prove", result }, [result.bytes.buffer]);
  } catch (err) {
    // The call's first write the storage refused, with its blob (the loader scopes the list to the call): what classifies the failure.
    if (!gaveUpBefore && gaveUp() && err && typeof err === "object") (err as { gpuGaveUp?: boolean }).gpuGaveUp = true;
    return { failed: err, refusal: causeRefusal(s) };
  }
}

/**
 * `prepareKeys`: every supplied key the pool can hold goes there whatever
 * its size, and its index is installed into its slot now — or reopened,
 * when the slot already holds it (`installDeployedKey`, on the digest the
 * pool recorded for it) — so the first proof that uses it reopens the index
 * instead of installing it. A location that cannot be prepared says why
 * (`error`) beside the others; one whose index the origin's storage has no
 * room for is released and proved in the call from here on.
 */
async function runPrepare(req: PrepareRequest) {
  const s = state;
  if (!s) return post({ pnpDone: true, id: req.id, ok: false, op: "prepare", error: "pnp: the worker is not initialised" });
  if (s.condemned) return post({ pnpDone: true, id: req.id, ok: false, op: "prepare", error: `pnp: the instance was condemned by a ${s.condemned} proof; start a fresh worker`, condemned: true });
  if (!req.again) s.pool.takeEvicted();
  try {
    const keys: SuppliedKeys = req.keys ?? {};
    const { ks } = await suppliedSizes(keys);
    const refs = stageable(s) ? await s.pool.resolve(req.keyRefs ?? {}) : { staged: {}, wanted: Object.keys(req.keyRefs ?? {}) };
    if (refs.wanted.length) return post({ pnpDone: true, id: req.id, ok: false, op: "prepare", keysWanted: refs.wanted, error: `pnp: the pool lacks the supplied keys of ${refs.wanted.join(", ")}` });
    const locations: Record<string, PreparedLocation> = {};
    const stagedNow: { frame: SuppliedKeys; staged: Record<string, StagedKey> } = { frame: Object.create(null), staged: {} };
    // The call's own locations, taken before anything is given back (a location staged earlier in the call is still its own).
    const own = [...Object.keys(keys), ...Object.keys(req.keyRefs ?? {})];
    for (const [location, m] of Object.entries(keys)) {
      // One location at a time: a key the storage has no room for is that location's answer, not the call's.
      try {
        const one = await s.pool.stage({ [location]: m }, stageable(s) ? 0 : -1, req.keyShas ?? {}, own);
        Object.assign(stagedNow.frame, one.frame);
        Object.assign(stagedNow.staged, one.staged);
      } catch (err) {
        locations[location] = { staged: false, k: ks[location] ?? null, error: String((err as Error)?.message ?? err) };
      }
    }
    giveBack(keys, Object.keys(stagedNow.staged).filter((l) => stagedNow.staged[l]!.state !== "framed"), stagedNow.frame);
    const staged = { ...refs.staged, ...stagedNow.staged };
    for (const location of [...Object.keys(keys), ...Object.keys(refs.staged)]) {
      if (locations[location]) continue;
      const st = staged[location];
      if (!st || st.state === "framed") {
        locations[location] = {
          staged: false, state: st?.state, k: ks[location] ?? st?.k ?? null,
          error: st?.state === "framed" ? "the origin's storage has no room for it: it is proved in the call"
            : location.startsWith("midnight/") ? "a built-in location: the deployed key is the pool's"
            : !stageable(s) ? "this pool cannot hold supplied keys (a module store without add, or a module without index slots)" : "incomplete material",
        };
        continue;
      }
      const entry = s.pool.staged.get(location)!;
      const hint = s.pool.digest(location);
      const t0 = Date.now();
      // The install, with room made once (the least recently used pooled keys let go) when the storage refuses its slot.
      const install = async () => {
        try {
          return s.pnp.installDeployedKey({ location, digestHint: hint });
        } catch (err) {
          const refusal = causeRefusal(s);
          if (!refusal || refusal.blob !== entry.ids.index) throw err;
          const need = indexNeed(s, location, entry.lengths?.[0] ?? 0, s.pool.indexWritten(location));
          s.pool.emptyIndex(location);
          const keep = new Set([...own, ...s.pool.heldLocations()]);
          if (!(await s.pool.canMakeRoom(need, keep)) || (await s.pool.evict(need, keep)) <= 0) throw err;
          log(`${location}: room made for its key index: the install tried once more`);
          return s.pnp.installDeployedKey({ location, digestHint: hint });
        }
      };
      try {
        const r = await install();
        const installMs = Date.now() - t0;
        const digest = typeof s.pnp.indexDigest === "function" ? s.pnp.indexDigest(r.handle) : r.digest;
        if (digest && digest !== hint) await s.pool.setDigest(location, digest, r.k);
        s.pnp.keyRelease(r.handle);
        entry.k = r.k;
        locations[location] = { staged: true, state: st.state, k: r.k, reopened: r.reopened, hinted: !!r.hinted, installMs, indexMiB: r.indexBytes / 1048576, hashMs: st.hashMs, ms: st.ms + installMs };
        log(`${location}: key index ${r.reopened ? (r.hinted ? "reopened on the recorded digest" : "reopened") : "installed"} in slot ${r.slot} (k=${r.k}, ${(r.indexBytes / 1048576).toFixed(1)} MiB) in ${installMs} ms`);
      } catch (err) {
        // Classified by this install's first refused write (scoped to the call) and the blob it was about, never by the message.
        const refusal = causeRefusal(s);
        const quota = !!refusal;
        if (refusal && refusal.blob === entry.ids.index) {
          await s.pool.release(location);
          s.pool.frameOnly.add(location);
          reattach(s);
          locations[location] = { staged: false, state: "framed", k: ks[location] ?? entry.k, error: `the origin's storage has no room for its key index: it is proved in the call (${String((err as Error)?.message ?? err)})` };
        } else {
          if (!quota && fromMaterial(err)) {
            const { bad } = await s.pool.verify([location]);
            if (bad.length) reattach(s);
          }
          locations[location] = { staged: true, state: st.state, k: ks[location] ?? entry.k, error: String((err as Error)?.message ?? err) };
        }
      }
      delete (keys as Record<string, unknown>)[location];
    }
    const evicted = s.pool.takeEvicted();
    post({ pnpDone: true, id: req.id, ok: true, op: "prepare", result: { locations, ...(evicted.length ? { evicted } : {}) } });
  } catch (err) {
    fail(req.id, "prepare", err);
  }
}

/**
 * One step of a key written into the pool in pieces (`Prover.uploadKey`):
 * begun with its parts' digests and lengths (`present` where the pool holds
 * it whole), a piece of one part at its offset, the end that checks every
 * part's digest and records the key, or an abort. Each step is one message
 * between jobs, so a piece is all this worker holds of the key at once. An
 * upload this worker does not hold (it was restarted since the upload
 * began) answers `uploadLost`.
 */
async function runUpload(req: UploadRequest) {
  const s = state;
  if (!s) return post({ pnpDone: true, id: req.id, ok: false, op: "upload", error: "pnp: the worker is not initialised" });
  if (s.condemned) return post({ pnpDone: true, id: req.id, ok: false, op: "upload", error: `pnp: the instance was condemned by a ${s.condemned} proof; start a fresh worker`, condemned: true, ...(req.op === "begin" ? {} : { uploadLost: true }) });
  try {
    if (!stageable(s)) throw new Error("pnp: this worker cannot hold supplied keys in its pool (a module without the transaction prover or its index slots, or a store without add and remove): pass the key's bytes in the call");
    let result: UploadAnswer;
    if (req.op === "begin") {
      const r = await s.pool.beginUpload(req.location, req.ref.sha256, req.ref.bytes, req.ref.k ?? null, req.owner ?? null);
      result = { upload: r.upload, present: !!r.present, want: r.want, k: r.k, ...(r.present ? { staged: r.present } : {}) };
    } else if (req.op === "chunk") {
      result = { upload: req.upload, present: false, k: null, written: (await s.pool.chunkUpload(req.upload, req.part, req.offset, req.bytes)).written };
    } else if (req.op === "end") {
      const r = await s.pool.endUpload(req.upload);
      result = { upload: req.upload, present: false, k: r.k, staged: r.staged };
    } else {
      result = { upload: req.upload, present: false, k: null, aborted: await s.pool.abortUpload(req.upload) };
    }
    // Keys let go for room while this step wrote are its own to report.
    const evicted = s.pool.takeEvicted();
    post({ pnpDone: true, id: req.id, ok: true, op: "upload", result: evicted.length ? { ...result, evicted } : result });
  } catch (err) {
    if (err instanceof StorageFullError) return fail(req.id, "upload", err);
    const taken = s.pool.takeEvicted();
    // The step's own message (a digest that does not match, a piece out of order, a lost upload), not a stack.
    post({ pnpDone: true, id: req.id, ok: false, op: "upload", error: String((err as Error)?.message ?? err), ...(err instanceof UploadLostError ? { uploadLost: true } : {}), ...(err instanceof UploadBusyError ? { uploadBusy: true } : {}), ...(taken.length ? { evicted: taken } : {}) });
  }
}

async function runFetch(req: FetchRequest) {
  const s = state;
  if (!s) return post({ pnpDone: true, id: req.id, ok: false, op: "fetch", error: "pnp: the worker is not initialised" });
  try {
    const { summary, records, attached } = await fetchAndAttach(s, req.paths ?? s.paths, req.source === undefined ? s.source : req.source);
    post({ pnpDone: true, id: req.id, ok: true, op: "fetch", result: { ...summary, records, attached } });
  } catch (err) {
    fail(req.id, "fetch", err);
  }
}

function close() {
  const s = state;
  state = null;
  if (!s) return;
  try { s.pnp.detachTxKeys(); } catch { /* a module without the tx feature */ }
  try { s.store.close(); } catch { /* handles already gone */ }
  try { s.ledger?.close(); } catch { /* already closed */ }
}

async function handle(m: WorkerRequest) {
  if ("pnpThreadReady" in m) return; // `startThreadPool`'s own listener consumes it
  if ("pnpInit" in m) {
    try {
      await init(m.pnpInit);
    } catch (err) {
      post({ pnpInitError: String((err as Error)?.stack ?? err) });
    }
    return;
  }
  if ("pnpKeys" in m) {
    const req = m.pnpKeys;
    try {
      if (!state || state.condemned) throw new Error("pnp keys: worker is unavailable");
      const result = await keyManagerCall(await manager(state), req.method, req.args);
      post({ pnpDone: true, id: req.id, ok: true, op: "keys", result });
    } catch (e) { fail(req.id, "keys", e); }
    return;
  }
  if ("pnpTx" in m) {
    const req = m.pnpTx;
    try {
      if (state && (req.keyIds?.length || state.keyManager)) {
        const s = state;
        const inPlace = (r: ProvingKeyInfo) => stageable(s) && s.pool.viewable && r.bytes >= s.blobMinBytes && !s.pool.frameOnly.has(r.location);
        await (await manager(s)).withKeys(req.keyIds, req.keys, async (keys, files, registered) => { await runTx(req, keys, files, registered); }, { byFile: inPlace });
      } else await runTx(req, req.keys ?? Object.create(null));
    } catch (e) { fail(req.id, req.op, e); }
    return;
  }
  if ("pnpPrepare" in m) return runPrepare(m.pnpPrepare);
  if ("pnpUpload" in m) return runUpload(m.pnpUpload);
  if ("pnpFetch" in m) return runFetch(m.pnpFetch);
  if ("pnpCancel" in m) {
    // Lands only when this loop turns — between jobs. A running proof is
    // stopped through the cell (the page's `ProverCancel`), never here.
    if (state) {
      state.cancelRequested = true;
      state.pnp.requestCancel();
    }
    return;
  }
  if ("pnpClose" in m) {
    close();
    // The handles are closed: a worker the page starts next may open them.
    post({ pnpClosed: true });
    scope.close?.();
    return;
  }
}

scope.onmessage = (e: MessageEvent) => {
  const m = e.data as WorkerRequest;
  if (!m || typeof m !== "object") return;
  queue = queue
    .then(async () => {
      const t0 = Date.now();
      try {
        await handle(m);
      } finally {
        // Uploads whose next step waited behind this job are not idle for that time.
        if (!("pnpUpload" in m)) state?.pool?.uploadsWaited(Date.now() - t0);
      }
    })
    .catch((err) => post({ pnpLog: `worker: ${String((err as Error)?.stack ?? err)}` }));
};
