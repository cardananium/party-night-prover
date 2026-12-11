// The worker's half of a dApp's large keys: their parts as blobs in the
// pool (OPFS in a browser), named by their SHA-256, and a key-index slot
// each, attached by location so the module reads a key where it lies. A
// registered key (`prover.keys.register`) is read in place from the key
// manager's own file instead (three read-only views of it), with its index
// slot in the pool: nothing is stored twice.
//
// What the pool holds is recorded in the pool itself, in two alternating
// slots (`supplied-pool.a.json`, `.b.json`: a sequence number, a checksum,
// the record), so a write cut short leaves the slot before it whole: each
// file the worker wrote and verified (its length and SHA-256, recorded after
// the file is flushed, so a record means a whole file) and each location's
// current key and index digest. A worker started later — after a cancel, a
// grown ring, a page reload, with or without the IndexedDB ledger — trusts a
// recorded file and releases a location's old material when its key
// changes. Files no record names (a key changed elsewhere, a write cut short
// before its record) are swept when the pool opens and on the key manager's
// prune, clear and remove, and written again when their key next comes; only
// where the record itself does not read (both slots torn) are the files kept,
// nothing swept, and each checked by its digest before it is used. The
// records are what the key manager lists (`supplied:<location>`).
//
// A key also comes in pieces (`beginUpload`, `chunkUpload`, `endUpload`):
// a host that cannot hand the worker the key whole — an extension, whose
// messages are capped at 64 MiB — streams each part into its file, hashed
// as it is written, and the key is recorded only once every part is whole
// and of the digest it was named by; a key the pool already holds is not
// written again.
import { Sha256, sha256Hex } from "@cardananium/prover-core/sha256";
import type { BlobStore } from "@cardananium/prover-core/paged";
import type { ProvingKeyMaterial, SuppliedKeys } from "@cardananium/prover-core/tx";
import type { StoredKeyFile } from "@cardananium/prover-core/keys";
import type { KeyRef, StagedKey } from "./messages.js";
import { partsSha256, poolable, proverKeyK } from "./supplied.js";

/**
 * The pool as this module needs it: a blob store that opens a named blob
 * between jobs (`add`), deletes one (`remove`), says whether a name exists
 * without creating it (`stat`), lists its names (`list`), and opens a
 * read-only window of a file in the key manager's storage as a blob
 * (`openView`, all closed again by `closeViews`). A store without `add` and
 * `remove` keeps every supplied key in the call; without `openView`,
 * registered keys are read into the call as before.
 */
export type PoolStore = BlobStore & {
  add?(id: number, name: string): Promise<void>;
  remove?(id: number | null, name: string): Promise<void>;
  stat?(name: string): Promise<number | null>;
  list?(): Promise<string[]>;
  openView?(id: number, file: string, offset: number, length: number): Promise<void>;
  closeViews?(): void;
};

export type Sha3 = [string, string, string];
export type Len3 = [number, number, number];

interface FileRecord { bytes: number; sha256: string }
interface LocationRecord { sha: Sha3; bytes: Len3; k: number | null; usedAt: number; digest?: string }
interface PoolMap { v: 1; files: Record<string, FileRecord>; locations: Record<string, LocationRecord> }
type Ids = { prover: number; verifier: number; ir: number; index: number };

/** The origin's storage refused a write: by the error's own name or code, never its text. */
export function isQuota(err: unknown): boolean {
  const e = err as { name?: string; code?: unknown } | null;
  return !!e && (e.name === "QuotaExceededError" || e.code === "ENOSPC" || e.code === 22);
}

/** No room for a supplied key in the origin's storage, and the call's keys do not fit the module's memory either. */
export class StorageFullError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PnpStorageFullError";
  }
}

/** A registered key whose stored file is not the digests it was registered with. */
export class CorruptKeyError extends Error {}

/** A step of an upload this worker does not hold (it restarted, or the upload ended or was aborted): begin it again. */
export class UploadLostError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PnpUploadLostError";
  }
}

/**
 * A begin refused for now: a part of its key is being written by another
 * key's upload (two keys sharing a part), which no two uploads write at
 * once. Nothing was written; begin again once that upload has ended.
 */
export class UploadBusyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PnpUploadBusyError";
  }
}

class QuotaError extends Error {}

/**
 * A key being written into the pool in pieces (`beginUpload`): its parts'
 * names, which it wants, and each wanted part's hash and offset so far. One
 * per key (its digests and lengths), shared by every requester that begins
 * the same key while it is written (`handles`): each sends its pieces in
 * order, a piece already written is passed over, and the first end that
 * finds every part whole records the key for all of them.
 */
interface Upload {
  id: string;
  /** The key: its digests and lengths. */
  key: string;
  /** The location of the requester that began it (its log lines name it). */
  location: string;
  sha: Sha3;
  lengths: Len3;
  k: number | null;
  names: [string, string, string];
  want: [boolean, boolean, boolean];
  at: [number, number, number];
  hash: [Sha256 | null, Sha256 | null, Sha256 | null];
  ids: [number | null, number | null, number | null];
  /** The wanted parts' names the pool did not have before this upload. */
  created: string[];
  /** Room was made once for this upload (the least recently used pooled keys let go). */
  madeRoom: boolean;
  t0: number;
  /** The requesters' handles on it (`UploadHandle.id`). */
  handles: Set<string>;
  /** Recorded: what its end answered (later ends attach their own location). */
  ended: { staged: StagedKey; k: number | null } | null;
  /** The end that checks and records it, while it runs: a second requester's end waits for it. */
  ending: Promise<unknown> | null;
  /** A second requester joined it: a digest mismatch then fails it for every requester as lost (each begins again), not as one requester's mismatch. */
  shared: boolean;
}

/** One requester's hold on an upload: what `beginUpload` answers, and what its later steps name. */
interface UploadHandle {
  id: string;
  upload: Upload;
  location: string;
  /** The requester's token (`beginUpload`'s `owner`): a begin with the same one supersedes this handle. */
  owner: string | null;
  /** When it last took a step: a handle idle for `uploadIdleMs` is let go. */
  lastAt: number;
}

/** How long an upload's handle may go without a step before it is let go (its requester gone): 2 minutes. */
export const UPLOAD_IDLE_MS = 120_000;

/** How long a key whose shared upload failed its digest check is uploaded by one requester at a time: 10 minutes. */
const CONTESTED_MS = 10 * 60_000;

const PART_NAMES = ["prover key", "verifier key", "IR"] as const;
const HEX64 = /^[0-9a-f]{64}$/;
let uploadSeq = 0;
const size3of = (l: Len3) => l[0] + l[1] + l[2];
const lostUpload = (upload: string) => new UploadLostError(`pnp: key upload ${upload} is not in this worker (the worker was restarted, or the upload ended or was aborted): the upload is lost, begin it again`);

const SLOTS = ["supplied-pool.a.json", "supplied-pool.b.json"] as const;
const CHUNK = 8 << 20;
const same = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x, i) => x === b[i]);
const NAME = /^supplied-[0-9a-f]{64}\.(prover|verifier|bzkir|index\.bin)$/;
const size3 = (m: ProvingKeyMaterial) => m.proverKey.length + m.verifierKey.length + m.irSource.length;

/** The pool's names for a key's parts and its index slot (the slot is named by the prover key's digest: the index is the prover key's). */
export function suppliedNames(sha: Sha3): [string, string, string, string] {
  return [`supplied-${sha[0]}.prover`, `supplied-${sha[1]}.verifier`, `supplied-${sha[2]}.bzkir`, `supplied-${sha[0]}.index.bin`];
}

/** The index slot of a prover key, by its SHA-256. */
export function indexSlotName(proverSha: string): string {
  return `supplied-${proverSha}.index.bin`;
}

export interface PoolHost {
  store: PoolStore;
  /** A fresh blob id. */
  nextId(): number;
  /** `attachTxKeys` of one location with its index slot. */
  attach(location: string, ids: Ids): void;
  /** What the module's memory holds for keys framed into the call, beside the memory budget. */
  inCallBytes(): number;
  log(line: string): void;
  /** The locations whose supplied keys the key manager holds pinned: never evicted for room. */
  pinned?(): Promise<Set<string>>;
  /** What the origin's storage may still take (an estimate), or null where the store cannot say. */
  room?(): Promise<number | null>;
  /** How long an upload's handle may go without a step before it is let go (`UPLOAD_IDLE_MS` by default). */
  uploadIdleMs?: number;
}

/** A pooled key let go for room: its location and the bytes its files freed. */
export interface Evicted {
  location: string;
  bytes: number;
}

export class SuppliedPool {
  /**
   * The locations this worker has attached from the pool, and those it has
   * attached in place (views of the key manager's files) since the module's
   * last detach. A location is in one or the other, never both: whatever
   * attaches it clears the other (`held` says which the module holds).
   */
  readonly staged = new Map<string, { sha: Sha3; ids: Ids; names: string[]; k: number | null; lengths: Len3 }>();
  readonly viewed = new Map<string, { file: StoredKeyFile; ids: Ids; lengths: Len3 }>();
  /** Keys let go for room since the last `takeEvicted()`: what the call in flight reports. */
  private evictedNow: Evicted[] = [];
  /** Locations whose key or index the origin's storage refused: framed into the call until storage is freed (`storageFreed`). */
  readonly frameOnly = new Set<string>();
  private readonly ids = new Map<string, number>();
  /** Keys being written in pieces (`beginUpload`), by upload id: their names are in use until they end or are aborted. */
  private readonly uploads = new Map<string, Upload>();
  /** The requesters' holds on them, by the id `beginUpload` answered. */
  private readonly handles = new Map<string, UploadHandle>();
  /** Begins one at a time: a second begin of a key finds the first's upload to join. */
  private begins: Promise<unknown> = Promise.resolve();
  /**
   * Keys whose shared upload failed its digest check (one requester sent
   * other bytes), until when: their uploads go one at a time, a second
   * begin answered busy rather than joined, so an honest requester's retry
   * writes its own bytes alone.
   */
  private readonly contested = new Map<string, number>();
  private readonly viewIds = new Map<string, [number, number, number, number]>();
  private readonly viewLengths = new Map<string, Len3>();
  /** A stored key file's `k`, from its prover key's first bytes (by file name: a file's content never changes). */
  private readonly viewKs = new Map<string, number | null>();
  private map: PoolMap | null = null;
  private seq = 0;
  private slot = 0;
  /** Both record slots unreadable: the record is rebuilt as calls come, and nothing is swept until it is. */
  private lost = false;

  constructor(private readonly host: PoolHost) {}

  get usable(): boolean {
    return typeof this.host.store.add === "function" && typeof this.host.store.remove === "function";
  }

  get viewable(): boolean {
    return this.usable && typeof this.host.store.openView === "function";
  }

  private async open(name: string): Promise<number> {
    let id = this.ids.get(name);
    if (id === undefined) {
      id = this.host.nextId();
      await this.host.store.add!(id, name);
      this.ids.set(name, id);
    }
    return id;
  }

  /** Whether the pool has `name`, and its length, without creating it; null where it has not. */
  private async has(name: string): Promise<number | null> {
    const id = this.ids.get(name);
    if (id !== undefined) return this.host.store.size(id);
    if (this.host.store.stat) return this.host.store.stat(name);
    return this.host.store.size(await this.open(name));
  }

  /** The bytes of blob `id`, whole (a record slot: a few kilobytes). */
  private readAll(id: number): Uint8Array {
    const n = this.host.store.size(id);
    const raw = new Uint8Array(n);
    for (let at = 0; at < n;) {
      const got = this.host.store.readInto(id, at, raw.subarray(at));
      if (!(got > 0)) break;
      at += got;
    }
    return raw;
  }

  /**
   * The record: the newer of the two slots whose checksum holds. A slot
   * that does not read is an error for the call (never an empty record
   * that a save would then write over the real one); slots that read and
   * hold nothing valid leave the record to be rebuilt as calls come.
   */
  private async records(): Promise<PoolMap> {
    if (this.map) return this.map;
    let best: { seq: number; map: PoolMap; slot: number } | null = null;
    let present = false;
    for (const [i, name] of SLOTS.entries()) {
      const size = await this.has(name);
      if (!size) continue;
      const raw = this.readAll(await this.open(name));
      present = true;
      try {
        const slot = JSON.parse(new TextDecoder().decode(raw)) as { seq: number; sum: string; body: string };
        if (typeof slot.body !== "string" || sha256Hex(new TextEncoder().encode(slot.body)) !== slot.sum) continue;
        const m = JSON.parse(slot.body) as PoolMap;
        if (m?.v !== 1 || !m.files || !m.locations) continue;
        if (!best || slot.seq > best.seq) best = { seq: slot.seq, map: m, slot: i };
      } catch {
        // a slot cut short: the other one stands
      }
    }
    if (best) {
      this.map = best.map;
      this.seq = best.seq;
      this.slot = best.slot;
    } else {
      this.map = { v: 1, files: {}, locations: {} };
      this.lost = present;
      if (present) this.host.log("the pool's record does not read: rebuilt as calls come, every file checked by its digest before use, nothing swept");
    }
    return this.map;
  }

  /** Write the record into the slot the newest is not in: a write cut short leaves the newest whole. */
  private async save(): Promise<void> {
    const body = JSON.stringify(this.map);
    const slot = { seq: this.seq + 1, sum: sha256Hex(new TextEncoder().encode(body)), body };
    const into = this.slot === 0 ? 1 : 0;
    const id = await this.open(SLOTS[into]);
    const bytes = new TextEncoder().encode(JSON.stringify(slot));
    const s = this.host.store;
    try {
      s.truncate(id, 0);
      for (let at = 0; at < bytes.length;) at += s.writeFrom(id, at, bytes.subarray(at));
      s.flush(id);
    } catch (err) {
      if (isQuota(err)) throw new QuotaError(`the pool's record: ${String((err as Error)?.message ?? err)}`);
      throw err;
    }
    this.seq = slot.seq;
    this.slot = into;
  }

  /** SHA-256 of `bytes` bytes of blob `id`, read in pieces (nothing of its size is held); null where it reads short. */
  private hashBlob(id: number, bytes: number): string | null {
    const h = new Sha256();
    const buf = new Uint8Array(Math.min(CHUNK, Math.max(1, bytes)));
    for (let at = 0; at < bytes;) {
      const view = buf.subarray(0, Math.min(buf.length, bytes - at));
      const n = this.host.store.readInto(id, at, view);
      if (!(n > 0)) return null;
      h.update(view.subarray(0, n));
      at += n;
    }
    return h.hex();
  }

  private write(id: number, name: string, bytes: Uint8Array): void {
    const s = this.host.store;
    try {
      s.truncate(id, 0);
      for (let at = 0; at < bytes.length;) {
        const n = s.writeFrom(id, at, bytes.subarray(at, Math.min(bytes.length, at + (64 << 20))));
        if (!(n > 0)) throw new Error(`pnp: supplied key blob ${name}: short write at ${at} of ${bytes.length}`);
        at += n;
      }
      s.flush(id);
    } catch (err) {
      if (isQuota(err)) throw new QuotaError(`${name}: ${String((err as Error)?.message ?? err)}`);
      throw err;
    }
  }

  /** Delete `names` unless a location the pool records, or this worker holds, still uses them. */
  private async drop(names: Iterable<string>, keep: Set<string>): Promise<void> {
    const map = await this.records();
    for (const name of names) {
      if (keep.has(name)) continue;
      const id = this.ids.get(name) ?? null;
      this.ids.delete(name);
      delete map.files[name];
      try { await this.host.store.remove!(id, name); } catch { /* open in another worker, or gone */ }
    }
  }

  private async inUse(): Promise<Set<string>> {
    const map = await this.records();
    const names = new Set<string>();
    for (const r of Object.values(map.locations)) for (const n of suppliedNames(r.sha)) names.add(n);
    for (const x of this.staged.values()) for (const n of x.names) names.add(n);
    for (const x of this.viewed.values()) names.add(indexSlotName(x.file.sha256.proverKey));
    // An upload in progress: the parts it writes, and the parts it found whole and counts on at its end
    // (a requester gone quiet first let go, so what only it held can be swept).
    await this.expireUploads();
    for (const u of this.uploads.values()) for (const n of u.names) names.add(n);
    return names;
  }

  private async touch(location: string): Promise<void> {
    const rec = this.map?.locations[location];
    if (!rec || Date.now() - rec.usedAt < 60_000) return;
    rec.usedAt = Date.now();
    try { await this.save(); } catch { /* a use not recorded is not a failure */ }
  }

  /**
   * One location's key from the pool: its parts present (recorded, of their
   * length), checked (unrecorded and of their length: hashed from the pool),
   * or written from `parts`, which the caller has verified against `sha`;
   * null when the pool lacks them and `parts` is null (the page then sends
   * the bytes; nothing is created for a name the pool does not have).
   * Attached with its index slot; the location's old material is released.
   * A write the storage refuses (`QuotaError`: a part, or the record) takes
   * back every file this attempt created, and the record stays as it was.
   */
  async attach(location: string, sha: Sha3, lengths: Len3, parts: [Uint8Array, Uint8Array, Uint8Array] | null, k: number | null, uploaded = 0): Promise<StagedKey | null> {
    const t0 = Date.now();
    const map = await this.records();
    const prev = this.staged.get(location);
    if (prev && same(prev.sha, sha)) {
      await this.touch(location);
      return { bytes: lengths[0], state: "attached", k: prev.k ?? k, hashMs: 0, ms: Date.now() - t0 };
    }
    const names = suppliedNames(sha);
    const created: string[] = [];
    const wrote: string[] = [];
    const ids: number[] = [];
    let written = 0, checked = 0, hashMs = 0, saved = false;
    const openNew = async (name: string) => {
      if ((await this.has(name)) === null) created.push(name);
      return this.open(name);
    };
    const before = map.locations[location];
    try {
      for (let i = 0; i < 3; i++) {
        const name = names[i]!;
        const want = { bytes: lengths[i]!, sha256: sha[i]! };
        const rec = map.files[name];
        // Without the bytes: a name the pool does not have, or not at this length, is wanted (nothing created).
        if (!parts && (await this.has(name)) !== want.bytes) return null;
        const id = await openNew(name);
        ids.push(id);
        const size = this.host.store.size(id);
        if (rec && rec.sha256 === want.sha256 && rec.bytes === want.bytes && size === want.bytes) continue;
        delete map.files[name];
        if (!parts) {
          // Unrecorded (a record lost, a worker that died mid-write) but of its length: the file itself is checked by its digest, once.
          const t = Date.now();
          const got = this.hashBlob(id, size);
          hashMs += Date.now() - t;
          if (got !== want.sha256) return null;
          map.files[name] = want;
          checked += want.bytes;
          continue;
        }
        wrote.push(name);
        this.write(id, name, parts[i]!);
        map.files[name] = want;
        written += want.bytes;
      }
      ids.push(await openNew(names[3]));
      const [prover, verifier, ir, index] = ids as [number, number, number, number];
      // The location's material before this: in this worker, and as the pool recorded it.
      const old = new Set<string>([...(prev?.names ?? []), ...(before ? suppliedNames(before.sha) : [])]);
      map.locations[location] = { sha, bytes: lengths, k: k ?? before?.k ?? null, usedAt: Date.now(), ...(before && same(before.sha, sha) && before.digest ? { digest: before.digest } : {}) };
      await this.save();
      saved = true;
      this.host.attach(location, { prover, verifier, ir, index });
      this.staged.set(location, { sha, ids: { prover, verifier, ir, index }, names, k, lengths });
      this.viewed.delete(location);
      const gone = [...old].filter((n) => !names.includes(n));
      if (gone.length) {
        await this.drop(gone, await this.inUse());
        await this.save().catch(() => {});
      }
      // An upload in pieces (`endUpload`) wrote the files before this attach: written, as the bytes in the call are.
      const state: StagedKey["state"] = written || uploaded ? "written" : checked ? "checked" : "present";
      this.host.log(`${location}: supplied key from the pool, ${(lengths[0] / 1048576).toFixed(1)} MiB ${state === "written" ? `written (${((written || uploaded) / 1048576).toFixed(1)} MiB${uploaded ? ", uploaded in pieces" : ""})` : state === "checked" ? `checked by its digest (${hashMs} ms)` : parts ? "already there" : "already there (named by the page, no bytes sent)"}, attached with an index slot; ${Date.now() - t0} ms`);
      return { bytes: lengths[0], state, k, hashMs, ms: Date.now() - t0 };
    } catch (err) {
      // The record as it was, and what this attempt wrote taken back: no part is left that no record names.
      if (before) map.locations[location] = before;
      else delete map.locations[location];
      for (const name of wrote) delete map.files[name];
      await this.drop(created, await this.inUse()).catch(() => {});
      throw err;
    } finally {
      // Files checked by their digest stay recorded even where the key as a whole is still wanted.
      if (checked && !saved) await this.save().catch(() => {});
    }
  }

  /**
   * The call's keys: each poolable one (`minBytes`) from the pool — its
   * parts hashed here, and refused when they are not the digests the page
   * named (`shas`) — the rest framed. A key the storage has no room for (a
   * part or the record refused) is framed where all the call's framed keys
   * fit the module's memory (about four times their size beside the memory
   * budget: the key, its copy and its index), else `StorageFullError`.
   */
  async stage(keys: SuppliedKeys, minBytes: number, shas: Record<string, Sha3> = {}, own: Iterable<string> = []): Promise<{ frame: SuppliedKeys; staged: Record<string, StagedKey> }> {
    // Never let go to make room: the call's own locations (passed, referenced or read in place), and every location this
    // worker holds attached — a transaction may walk a pooled key it does not name, and the module reads it where it is.
    const keep = new Set([...Object.keys(keys), ...own, ...this.heldLocations()]);
    const frame: SuppliedKeys = Object.create(null);
    const staged: Record<string, StagedKey> = {};
    const willFrame = (l: string) => !this.usable || !poolable(l, keys[l], minBytes);
    for (const [location, m] of Object.entries(keys)) {
      if (willFrame(location)) {
        frame[location] = m;
        continue;
      }
      // A location the storage refused before is framed until storage is freed — or until the pool holds keys it may let go
      // for it (an earlier refusal may have kept them as that call's own): then room is made once and it is written again.
      let madeRoom = false;
      if (this.frameOnly.has(location)) {
        const need = size3(m);
        // Tried only where what the pool may let go, with the room the storage says is left, holds the key.
        if (!(this.usable && (await this.canMakeRoom(need, keep)) && (await this.evict(need, keep)) > 0)) {
          this.frameIn(location, m, await proverKeyK(m.proverKey), frame, staged, "the origin's storage had no room for it", keys, willFrame);
          continue;
        }
        this.frameOnly.delete(location);
        madeRoom = true;
      }
      const k = await proverKeyK(m.proverKey);
      const t0 = Date.now();
      const sha = await partsSha256(m);
      const hashMs = Date.now() - t0;
      const named = shas[location];
      if (named && !same(named, sha)) {
        throw new Error(`pnp: ${location}: the supplied key's bytes are not the digests the page named them by (${named.map((x) => x.slice(0, 12)).join(", ")} != ${sha.map((x) => x.slice(0, 12)).join(", ")}): nothing written`);
      }
      const parts: [Uint8Array, Uint8Array, Uint8Array] = [m.proverKey, m.verifierKey, m.irSource];
      const lengths: Len3 = [parts[0].length, parts[1].length, parts[2].length];
      let refused: QuotaError | null = null;
      try {
        const got = (await this.attach(location, sha, lengths, parts, k))!;
        staged[location] = { ...got, hashMs: got.hashMs + hashMs, ms: got.ms + hashMs };
        continue;
      } catch (err) {
        if (!(err instanceof QuotaError)) throw err;
        refused = err;
      }
      // Room first: the least recently used pooled keys let go (never the call's own), and the write tried once more.
      if (!madeRoom && (await this.canMakeRoom(size3(m), keep)) && (await this.evict(size3(m), keep)) > 0) {
        try {
          const got = (await this.attach(location, sha, lengths, parts, k))!;
          staged[location] = { ...got, hashMs: got.hashMs + hashMs, ms: got.ms + hashMs };
          continue;
        } catch (err) {
          if (!(err instanceof QuotaError)) throw err;
          refused = err;
        }
      }
      this.frameOnly.add(location);
      this.frameIn(location, m, k, frame, staged, `the origin's storage refused it (${refused.message})`, keys, willFrame);
    }
    return { frame, staged };
  }

  /** The keys let go for room since the last call took them (the call's result names them). */
  takeEvicted(): Evicted[] {
    const out = this.evictedNow;
    this.evictedNow = [];
    return out;
  }

  /** What the pool holds of `names` now, in bytes (a file held elsewhere and unreadable counts 0). */
  private async bytesOf(names: string[]): Promise<number> {
    let n = 0;
    for (const name of names) {
      const size = this.ids.has(name) || this.host.store.stat ? await this.has(name) : null;
      if (size && size > 0) n += size;
    }
    return n;
  }

  /** What the pool could let go for room beside `keep` and the pinned keys, by its records. */
  async evictable(keep: Set<string>): Promise<number> {
    if (!this.usable) return 0;
    const map = await this.records();
    const pinned = await this.pins();
    // Pins that cannot be read: nothing is let go (a pinned key is never risked).
    if (!pinned) return 0;
    return Object.entries(map.locations)
      .filter(([location]) => !keep.has(location) && !pinned.has(location))
      .reduce((n, [, r]) => n + r.bytes[0] + r.bytes[1] + r.bytes[2], 0);
  }

  private async room(): Promise<number | null> {
    try { return (await this.host.room?.()) ?? null; } catch { return null; }
  }

  /** The key manager's pins, or null where they cannot be read (then nothing is let go). */
  private async pins(): Promise<Set<string> | null> {
    if (!this.host.pinned) return new Set();
    try { return await this.host.pinned(); } catch { return null; }
  }

  /**
   * Whether letting keys go can make room for `need` bytes: what the pool may
   * let go (`evictable`), with the room the storage estimate says is left
   * where it says, reaches it. Where it cannot, nothing is let go.
   */
  async canMakeRoom(need: number, keep: Set<string>): Promise<boolean> {
    if (!this.usable || need <= 0) return false;
    const room = (await this.room()) ?? 0;
    return room + (await this.evictable(keep)) >= need;
  }

  /**
   * Room for `need` bytes: the pool's copies of keys passed as bytes let go,
   * the least recently used first (the record's `usedAt`), until what their
   * files freed reaches `need` (less the room the browser's storage estimate
   * says is left, where it gives one) — never a location in `keep` (the call's
   * own), one the key manager holds pinned, or a registered key (the record
   * holds none: those go only through the key manager's quota and prune). A
   * file another worker of the origin holds open is not deleted (OPFS keeps
   * it) and is not counted. Returns the bytes freed. The caller names every
   * location this worker holds attached in `keep` (`heldLocations`), so the
   * module's attachments are never touched.
   */
  async evict(need: number, keep: Set<string>): Promise<number> {
    if (!this.usable || need <= 0) return 0;
    // Roughly what the write needs: less the room the storage says is left, where it says (and says less than needed).
    const room = await this.room();
    if (room !== null && room < need) need -= room;
    const map = await this.records();
    const pinned = await this.pins();
    if (!pinned) return 0;
    const order = Object.entries(map.locations)
      .filter(([location]) => !keep.has(location) && !pinned.has(location))
      .sort(([, a], [, b]) => a.usedAt - b.usedAt);
    let freed = 0;
    for (const [location, rec] of order) {
      if (freed >= need) break;
      const names = suppliedNames(rec.sha);
      // Measured where the store says a file's size by name; else the record's parts are taken as freed.
      const measure = !!this.host.store.stat;
      const before = measure ? await this.bytesOf(names) : rec.bytes[0] + rec.bytes[1] + rec.bytes[2];
      await this.release(location);
      const bytes = measure ? Math.max(0, before - (await this.bytesOf(names))) : before;
      this.evictedNow.push({ location, bytes });
      freed += bytes;
      this.host.log(`${location}: its pooled key let go for room (${(bytes / 1048576).toFixed(1)} MiB freed; last used ${new Date(rec.usedAt).toISOString()})`);
    }
    // Nothing this worker holds attached is let go (`keep` names them all): the module's attachments stand as they are.
    return freed;
  }

  /** What a location's index slot holds now (what a refused install had written of it), in bytes. */
  indexWritten(location: string): number {
    const id = this.indexId(location);
    if (id === null) return 0;
    try { return this.host.store.size(id); } catch { return 0; }
  }

  /** A location's index slot emptied (what a refused install wrote of it is room again); its record's digest kept. */
  emptyIndex(location: string): void {
    const id = this.indexId(location);
    if (id === null) return;
    try {
      this.host.store.truncate(id, 0);
      this.host.store.flush(id);
    } catch {
      // Left as it is: the next install writes over it.
    }
  }

  /** `location`'s key into the call, where every key the call frames fits the room; else `StorageFullError`. */
  private frameIn(location: string, m: ProvingKeyMaterial, k: number | null, frame: SuppliedKeys, staged: Record<string, StagedKey>, why: string, all: SuppliedKeys, willFrame: (l: string) => boolean): void {
    let total = size3(m);
    for (const [l, x] of Object.entries(all)) {
      if (l === location || !x) continue;
      if (frame[l] || (!staged[l] && (willFrame(l) || this.frameOnly.has(l)))) total += size3(x);
    }
    const room = this.host.inCallBytes();
    if (4 * total > room) {
      throw new StorageFullError(`pnp: ${location}: no room for its ${(size3(m) / 1048576).toFixed(0)} MiB key: ${why}, and in the call its keys (${(total / 1048576).toFixed(0)} MiB in all), their copies and their indexes (about four times their size) do not fit the module's ${(room / 1048576).toFixed(0)} MiB beside the memory budget; free the origin's storage (prover.keys.prune, clear or remove) and prove again`);
    }
    frame[location] = m;
    staged[location] = { bytes: m.proverKey.length, state: "framed", k, hashMs: 0, ms: 0 };
    this.host.log(`${location}: ${why}; its key goes into the call (${(size3(m) / 1048576).toFixed(1)} MiB)`);
  }

  /** The page's `keyRefs`: each from the pool without its bytes, or wanted (the pool lacks it, or has no room for it). */
  async resolve(refs: Record<string, KeyRef>): Promise<{ staged: Record<string, StagedKey>; wanted: string[] }> {
    const staged: Record<string, StagedKey> = {};
    const wanted: string[] = [];
    for (const [location, ref] of Object.entries(refs)) {
      const got = this.usable && !this.frameOnly.has(location) ? await this.attach(location, ref.sha256, ref.bytes, null, ref.k ?? null) : null;
      if (got) staged[location] = got;
      else wanted.push(location);
    }
    return { staged, wanted };
  }

  /**
   * A key's three parts written into the pool in pieces as they come, never
   * held whole here: for a host whose messages cannot carry the key at once
   * (an extension's offscreen document, `chrome.runtime` messages capped at
   * 64 MiB). Begun with the parts' SHA-256 and lengths: where the pool holds
   * the three files whole (by its record, or of their length and checked by
   * their digest) the answer is `present` — the location recorded and
   * attached as `attach` does it, nothing to write: the dedupe by digest.
   * Otherwise a handle on the key's upload, which the next steps name,
   * wanting the parts the pool does not hold whole (a part it holds is not
   * written again).
   *
   * Requesters that begin the same key while it is written (two tabs, a
   * `prepareKeys` beside a call, two locations of one key) share its
   * upload: each sends its pieces in order, a piece already written is
   * passed over, and the first end that finds every part whole records the
   * key; a later end records its own location over the same files. Only a
   * requester's own earlier hold (the same `owner`, the same location) is
   * superseded. A part's SHA-256 the pool holds at another length is a
   * mismatch, refused before anything is written: a file another record
   * names is never truncated.
   *
   * The upload's files are in use (`inUse`: never swept, evicted or
   * dropped) while a handle holds it; a handle with no step for
   * `uploadIdleMs` (its requester gone) is let go, and with the last one the
   * files of an upload that did not end. A worker that restarts loses
   * them (`UploadLostError` on the next step) and the next worker's sweep
   * removes what was written.
   */
  beginUpload(location: string, sha: Sha3, lengths: Len3, k: number | null, owner: string | null = null): Promise<{ present: StagedKey | null; upload: string | null; want: [boolean, boolean, boolean]; k: number | null }> {
    const run = this.begins.then(() => this.beginOne(location, sha, lengths, k, owner));
    this.begins = run.catch(() => {});
    return run;
  }

  /**
   * The time a worker spent on other jobs does not count as an upload's
   * idle time: its requesters' steps waited behind them (a proof of minutes).
   * The worker calls this after each job with the job's duration.
   */
  uploadsWaited(ms: number): void {
    if (!(ms > 0)) return;
    const now = Date.now();
    for (const h of this.handles.values()) h.lastAt = Math.min(now, h.lastAt + ms);
  }

  private async beginOne(location: string, sha: Sha3, lengths: Len3, k: number | null, owner: string | null): Promise<{ present: StagedKey | null; upload: string | null; want: [boolean, boolean, boolean]; k: number | null }> {
    if (!this.usable) throw new Error("pnp: this pool cannot hold supplied keys (a store without add and remove): pass the key's bytes in the call");
    if (typeof location !== "string" || !location) throw new TypeError("pnp: a key upload's location must be a non-empty string");
    if (location.startsWith("midnight/")) throw new Error(`pnp: ${location}: a built-in location: the deployed key is the pool's`);
    if (!Array.isArray(sha) || sha.length !== 3 || !sha.every((x) => typeof x === "string" && HEX64.test(x))) throw new TypeError(`pnp: ${location}: sha256 must be the three parts' SHA-256 in lowercase hex (prover key, verifier key, IR)`);
    if (!Array.isArray(lengths) || lengths.length !== 3 || !lengths.every((n) => Number.isSafeInteger(n) && n >= 0)) throw new TypeError(`pnp: ${location}: bytes must be the three parts' lengths (prover key, verifier key, IR)`);
    await this.expireUploads();
    // The requester's own earlier hold on this location is superseded (it stopped and began again); nobody else's.
    if (owner !== null) {
      for (const h of [...this.handles.values()]) if (h.owner === owner && h.location === location) await this.releaseHold(h, "superseded by its requester's new begin");
    }
    const names = suppliedNames(sha).slice(0, 3) as [string, string, string];
    const key = `${sha.join(",")}|${lengths.join(",")}`;
    // A key being written: this requester joins its upload (its pieces are passed over where written already).
    const live = this.uploads.get(key);
    if (live && !live.ended) {
      if ((this.contested.get(key) ?? 0) > Date.now()) {
        throw new UploadBusyError(`pnp: ${location}: an upload of this key shared with another requester failed its digest check, so its uploads go one at a time for now: begin again when the one in progress ends`);
      }
      const h = this.hold(live, location, owner);
      const want = [0, 1, 2].map((i) => live.want[i]! && live.at[i]! < lengths[i]!) as [boolean, boolean, boolean];
      this.host.log(`${location}: key upload ${live.id} joined (${live.handles.size} requesters): its pieces already written are passed over`);
      return { present: null, upload: h.id, want, k: live.k ?? k };
    }
    // A location the storage refused before is written again (the upload is the bytes it wanted); otherwise the pool may hold it already.
    if (!this.frameOnly.has(location)) {
      const got = await this.attach(location, sha, lengths, null, k);
      if (got) {
        const known = await this.knownK(location, got.k ?? k);
        return { present: { ...got, k: known }, upload: null, want: [false, false, false], k: known };
      }
    }
    const map = await this.records();
    const used = await this.inUse();
    const u: Upload = {
      id: `u${Date.now().toString(36)}-${++uploadSeq}`, key, location, sha: [...sha] as Sha3, lengths: [...lengths] as Len3, k, names,
      want: [false, false, false], at: [0, 0, 0], hash: [null, null, null], ids: [null, null, null], created: [], madeRoom: false, t0: Date.now(),
      handles: new Set(), ended: null, ending: null, shared: false,
    };
    try {
      for (let i = 0; i < 3; i++) {
        const name = names[i]!;
        const rec = map.files[name];
        const size = await this.has(name);
        // A part the pool holds whole (recorded, of its length) is not written again.
        if (rec && rec.sha256 === sha[i] && rec.bytes === lengths[i] && size === lengths[i]) continue;
        // A part another key's upload is still writing (two keys sharing one part): never written by two uploads at
        // once. Once that upload has written all of it, it is checked by its digest below like any file in use.
        const writer = [...this.uploads.values()].find((o) => !o.ended && o.names[i] === name && o.want[i]);
        if (writer && writer.at[i]! < writer.lengths[i]!) {
          throw new UploadBusyError(`pnp: ${location}: its ${PART_NAMES[i]} is being written by another key's upload: begin again when that one ends`);
        }
        // The same SHA-256 at another length cannot be the same bytes: refused, and a file in use is never truncated.
        const mismatch = () => new Error(`pnp: ${location}: digest mismatch: the pool holds a ${PART_NAMES[i]} of SHA-256 ${sha[i]!.slice(0, 16)}… at ${rec?.bytes ?? size} bytes, not the ${lengths[i]} this upload names: nothing written`);
        if (rec && rec.sha256 === sha[i] && rec.bytes !== lengths[i]) throw mismatch();
        if (size !== null && used.has(name) && !(rec && rec.sha256 === sha[i])) {
          // Another location's file, unrecorded: of this length it may be these bytes (checked by its digest, once), else refused.
          if (size === lengths[i] && this.hashBlob(await this.open(name), size) === sha[i]) {
            map.files[name] = { bytes: lengths[i]!, sha256: sha[i]! };
            continue;
          }
          // Written whole by an upload that has not checked it yet (other bytes, or another length): that upload fails at its end.
          if (writer) throw new UploadBusyError(`pnp: ${location}: its ${PART_NAMES[i]} was written by another key's upload that has not ended: begin again when that one ends`);
          throw mismatch();
        }
        if (size === null) u.created.push(name);
        const id = await this.open(name);
        u.want[i] = true;
        u.ids[i] = id;
        u.hash[i] = new Sha256();
        delete map.files[name];
        this.host.store.truncate(id, 0);
      }
    } catch (err) {
      await this.drop(u.created, await this.inUse()).catch(() => {});
      throw err;
    }
    this.uploads.set(key, u);
    const h = this.hold(u, location, owner);
    const wanted = [0, 1, 2].filter((i) => u.want[i]);
    this.host.log(`${location}: key upload ${u.id} begun: its ${wanted.map((i) => `${PART_NAMES[i]} (${(lengths[i]! / 1048576).toFixed(1)} MiB)`).join(", ")} to be written in pieces${wanted.length < 3 ? `; the rest already in the pool` : ""}`);
    return { present: null, upload: h.id, want: [...u.want], k };
  }

  /** A requester's new hold on `u`. */
  private hold(u: Upload, location: string, owner: string | null): UploadHandle {
    const h: UploadHandle = { id: `${u.id}.${++uploadSeq}`, upload: u, location, owner, lastAt: Date.now() };
    this.handles.set(h.id, h);
    if (u.handles.size) u.shared = true;
    u.handles.add(h.id);
    return h;
  }

  /** A step's handle, refreshed; `UploadLostError` where this worker holds none (restarted, ended, aborted or let go idle). */
  private async handle(upload: string): Promise<UploadHandle> {
    await this.expireUploads();
    const h = this.handles.get(upload);
    if (!h) throw lostUpload(upload);
    h.lastAt = Date.now();
    return h;
  }

  /**
   * A hold let go. With the last one the upload goes: what it wrote deleted
   * (unless a location the pool records, or this worker holds, uses it)
   * when it did not end; an upload that ended is recorded and keeps its files.
   */
  private async releaseHold(h: UploadHandle, why: string): Promise<void> {
    this.handles.delete(h.id);
    const u = h.upload;
    u.handles.delete(h.id);
    if (u.handles.size) return;
    if (this.uploads.get(u.key) === u) this.uploads.delete(u.key);
    if (u.ended) return;
    await this.drop(u.names.filter((_, i) => u.want[i]), await this.inUse());
    this.host.log(`${u.location}: key upload ${u.id} ${why}; what it wrote is deleted`);
  }

  /** Holds idle for `uploadIdleMs` let go (their requesters gone), and with the last one what an unfinished upload wrote deleted. */
  private async expireUploads(): Promise<void> {
    const idle = this.host.uploadIdleMs ?? UPLOAD_IDLE_MS;
    const now = Date.now();
    const gone: Upload[] = [];
    for (const h of [...this.handles.values()]) {
      if (now - h.lastAt < idle) continue;
      // The hold and, with the last one, the upload leave the maps before anything is awaited.
      this.handles.delete(h.id);
      const u = h.upload;
      u.handles.delete(h.id);
      if (u.handles.size || u.ending) continue;
      if (this.uploads.get(u.key) === u) this.uploads.delete(u.key);
      if (!u.ended) gone.push(u);
    }
    for (const u of gone) {
      this.host.log(`${u.location}: key upload ${u.id} let go: no piece for ${Math.round(idle / 1000)} s; what it wrote is deleted`);
      await this.drop(u.names.filter((_, i) => u.want[i]), await this.inUse()).catch(() => {});
    }
  }

  /** The upload failed for every requester (a digest mismatch, no room): its holds let go and what it wrote deleted. */
  private async fail(u: Upload): Promise<void> {
    for (const id of u.handles) this.handles.delete(id);
    u.handles.clear();
    if (this.uploads.get(u.key) === u) this.uploads.delete(u.key);
    await this.drop(u.names.filter((_, i) => u.want[i]), await this.inUse());
  }

  /**
   * The next bytes of an upload's part, at its offset (in order for this
   * requester): written, then hashed into the part's digest. A piece another
   * requester of the same upload wrote already is passed over (its part of
   * it that is new written); one past what is written yet is refused.
   */
  async chunkUpload(upload: string, part: number, offset: number, bytes: Uint8Array): Promise<{ written: number }> {
    const h = await this.handle(upload);
    const u = h.upload;
    const refuse = async (why: string) => {
      await this.releaseHold(h, "aborted");
      return new Error(`pnp: ${h.location}: ${why}: the upload is aborted, nothing of it kept`);
    };
    if (part !== 0 && part !== 1 && part !== 2) throw await refuse(`part ${String(part)} is not 0, 1 or 2 (prover key, verifier key, IR)`);
    if (!(bytes instanceof Uint8Array)) throw await refuse("a piece must be a Uint8Array");
    if (!Number.isSafeInteger(offset) || offset < 0 || offset + bytes.length > u.lengths[part]) throw await refuse(`its ${PART_NAMES[part]} runs past the ${u.lengths[part]} bytes the upload was begun with`);
    // Recorded already (another requester ended it), or a part the pool held whole: nothing to write.
    if (u.ended || !u.want[part]) return { written: u.lengths[part] };
    if (offset > u.at[part]) throw await refuse(`its ${PART_NAMES[part]}'s next bytes were expected at offset ${u.at[part]}, not ${String(offset)} (pieces go in order)`);
    // Written already by another requester of the same key: passed over, the new tail written.
    if (offset + bytes.length <= u.at[part]) return { written: u.at[part] };
    const tail = bytes.subarray(u.at[part] - offset);
    const at = u.at[part];
    const name = u.names[part];
    for (;;) {
      try {
        this.writeAt(u.ids[part]!, name, at, tail);
        break;
      } catch (err) {
        if (!(err instanceof QuotaError)) {
          await this.fail(u);
          throw err;
        }
        // Room once an upload: the least recently used pooled keys let go (never one this worker holds attached), and the piece written again.
        const need = [0, 1, 2].reduce((n, i) => n + (u.want[i] ? u.lengths[i]! - u.at[i]! : 0), 0);
        const keep = new Set([...this.heldLocations(), ...[...u.handles].map((id) => this.handles.get(id)?.location ?? u.location)]);
        if (!u.madeRoom && (await this.canMakeRoom(need, keep)) && (await this.evict(need, keep)) > 0) {
          u.madeRoom = true;
          continue;
        }
        await this.fail(u);
        throw new StorageFullError(`pnp: ${h.location}: no room in the origin's storage for its ${(size3of(u.lengths) / 1048576).toFixed(0)} MiB key (${err.message}): the upload is aborted, nothing of it kept; free the origin's storage (prover.keys.prune, clear or remove) and upload it again`);
      }
    }
    u.hash[part]!.update(tail);
    u.at[part] = at + tail.length;
    return { written: u.at[part] };
  }

  /**
   * An upload's end for one requester. The first end that finds every
   * wanted part whole checks each part's digest and length, flushes and
   * records the files, and records and attaches its location (`attach`:
   * the two-slot record saved, the location's old material released, `k`
   * recorded); a later requester's end records its own location over the
   * same files. A part of another digest fails the upload for every
   * requester: what it wrote deleted, the record as it was ("digest
   * mismatch"). An end before this requester's parts are whole lets its
   * hold go and fails.
   */
  async endUpload(upload: string): Promise<{ staged: StagedKey; k: number | null }> {
    const h = await this.handle(upload);
    const u = h.upload;
    // Another requester's end is checking and recording it: this one's follows it.
    if (u.ending) {
      await u.ending.catch(() => {});
      if (!this.handles.has(h.id)) throw lostUpload(upload);
    }
    if (u.ended) {
      const staged = await this.attach(h.location, u.sha, u.lengths, null, u.k);
      await this.releaseHold(h, "ended");
      if (!staged) throw new Error(`pnp: ${h.location}: the pool did not find the files its upload wrote`);
      const k = await this.knownK(h.location, staged.k ?? u.ended.k);
      this.host.log(`${h.location}: key upload ${u.id} ended for it too: the key another requester finished, recorded and attached`);
      return { staged: { ...staged, k }, k };
    }
    const short = [0, 1, 2].filter((i) => u.want[i] && u.at[i] !== u.lengths[i]);
    if (short.length) {
      await this.releaseHold(h, "aborted");
      throw new Error(`pnp: ${h.location}: the upload ended before its ${short.map((i) => `${PART_NAMES[i]} was whole (${u.at[i]} of ${u.lengths[i]} bytes)`).join(" and ")}: nothing of it kept, the pool's record unchanged`);
    }
    const finish = this.finishUpload(h, u);
    u.ending = finish;
    try {
      return await finish;
    } finally {
      u.ending = null;
    }
  }

  /** The first whole end: each part's digest checked, the files flushed and recorded, its location attached. */
  private async finishUpload(h: UploadHandle, u: Upload): Promise<{ staged: StagedKey; k: number | null }> {
    const got = [0, 1, 2].map((i) => (u.want[i] ? u.hash[i]!.hex() : u.sha[i]!));
    const bad = [0, 1, 2].filter((i) => got[i] !== u.sha[i]);
    if (bad.length) {
      await this.fail(u);
      const what = bad.map((i) => `${PART_NAMES[i]} hashes to ${got[i]!.slice(0, 16)}…, not the ${u.sha[i]!.slice(0, 16)}… it was begun with`).join("; ");
      if (u.shared) {
        // Which requester sent other bytes is not known: every one begins again, and the key's uploads go one at a time for a while.
        this.contested.set(u.key, Date.now() + CONTESTED_MS);
        throw new UploadLostError(`pnp: ${h.location}: digest mismatch in an upload shared with another requester: the uploaded ${what}: nothing of it kept; begin it again (this key's uploads now go one at a time)`);
      }
      throw new Error(`pnp: ${h.location}: digest mismatch: the uploaded ${what}: nothing of the upload kept, the pool's record unchanged`);
    }
    const map = await this.records();
    let written = 0;
    let staged: StagedKey | null = null;
    try {
      // A record means a whole file: flushed first.
      for (let i = 0; i < 3; i++) {
        if (!u.want[i]) continue;
        this.host.store.flush(u.ids[i]!);
        map.files[u.names[i]!] = { bytes: u.lengths[i]!, sha256: u.sha[i]! };
        written += u.lengths[i]!;
      }
      staged = await this.attach(h.location, u.sha, u.lengths, null, u.k, Math.max(1, written));
      if (!staged) throw new Error(`pnp: ${h.location}: the pool did not find the files its upload wrote`);
    } catch (err) {
      for (let i = 0; i < 3; i++) if (u.want[i]) delete map.files[u.names[i]!];
      await this.fail(u);
      if (err instanceof QuotaError) throw new StorageFullError(`pnp: ${h.location}: no room in the origin's storage for the pool's record of its key (${err.message}): nothing of the upload kept; free the origin's storage (prover.keys.prune, clear or remove) and upload it again`);
      throw err;
    }
    this.frameOnly.delete(h.location);
    this.contested.delete(u.key);
    const k = await this.knownK(h.location, staged.k ?? u.k);
    // Recorded: the record names its files from here on; requesters still holding it end on the same files.
    u.ended = { staged, k };
    await this.releaseHold(h, "ended");
    this.host.log(`${h.location}: key upload ${u.id} ended: ${(written / 1048576).toFixed(1)} MiB written in pieces and checked by their digests, recorded and attached${k === null ? "" : `, k=${k}`}; ${Date.now() - u.t0} ms`);
    return { staged: { ...staged, state: "written", k, ms: Date.now() - u.t0 }, k };
  }

  /** A requester's hold let go: with the last one, what an unfinished upload wrote is deleted. False where this worker holds no such hold. */
  async abortUpload(upload: string): Promise<boolean> {
    const h = this.handles.get(upload);
    if (!h) return false;
    await this.releaseHold(h, "aborted");
    return true;
  }

  private writeAt(id: number, name: string, offset: number, bytes: Uint8Array): void {
    const s = this.host.store;
    try {
      for (let at = 0; at < bytes.length;) {
        const n = s.writeFrom(id, offset + at, bytes.subarray(at));
        if (!(n > 0)) throw new Error(`pnp: supplied key blob ${name}: short write at ${offset + at}`);
        at += n;
      }
    } catch (err) {
      if (isQuota(err)) throw new QuotaError(`${name}: ${String((err as Error)?.message ?? err)}`);
      throw err;
    }
  }

  /** A location's `k`: the one given, else its record's, else read from the head of its prover key in the pool (and recorded with it). */
  private async knownK(location: string, k: number | null): Promise<number | null> {
    const map = await this.records();
    const rec = map.locations[location];
    const x = this.staged.get(location);
    let out = k ?? rec?.k ?? x?.k ?? null;
    if (out === null && x) {
      const head = new Uint8Array(Math.min(64 << 10, x.lengths[0]));
      for (let at = 0; at < head.length;) {
        const n = this.host.store.readInto(x.ids.prover, at, head.subarray(at));
        if (!(n > 0)) break;
        at += n;
      }
      out = await proverKeyK(head);
    }
    if (out !== null) {
      if (x && x.k == null) x.k = out;
      if (rec && rec.k == null) {
        rec.k = out;
        await this.save().catch(() => {});
      }
    }
    return out;
  }

  /**
   * A registered key read in place: three read-only views of the key
   * manager's file, whose lengths are the file's own prefixes, and an
   * index slot in the pool named by its prover key's digest. Attached once
   * a worker; the views are reopened each call and closed after it
   * (`closeViews`), so the key manager can remove the file between calls.
   */
  async attachView(location: string, file: StoredKeyFile): Promise<StagedKey> {
    const t0 = Date.now();
    const k = await this.viewK(file);
    const ids = await this.openViews(file);
    const lengths = this.viewLengths.get(file.file)!;
    const prev = this.viewed.get(location);
    if (prev && prev.file.file === file.file) return { bytes: lengths[0], state: "attached", k, hashMs: 0, ms: Date.now() - t0 };
    const index = await this.open(indexSlotName(file.sha256.proverKey));
    const all = { prover: ids[0], verifier: ids[1], ir: ids[2], index };
    this.host.attach(location, all);
    this.viewed.set(location, { file, ids: all, lengths });
    this.staged.delete(location);
    this.host.log(`${location}: registered key ${file.id} read in place from its stored file (${(lengths[0] / 1048576).toFixed(1)} MiB${k === null ? "" : `, k=${k}`}), attached with an index slot`);
    return { bytes: lengths[0], state: "registered", k, hashMs: 0, ms: Date.now() - t0 };
  }

  /**
   * A registered key's `k` from its stored file, read in place: the
   * prover key's first bytes (64 KiB at most, what `proverKeyK` reads of a
   * key of any size), so the ring a proof needs is known before it runs.
   */
  async viewK(file: StoredKeyFile): Promise<number | null> {
    if (this.viewKs.has(file.file)) return this.viewKs.get(file.file)!;
    const [prover] = await this.openViews(file);
    const head = new Uint8Array(Math.min(64 << 10, this.viewLengths.get(file.file)![0]));
    for (let at = 0; at < head.length;) {
      const n = this.host.store.readInto(prover, at, head.subarray(at));
      if (!(n > 0)) break;
      at += n;
    }
    const k = await proverKeyK(head);
    this.viewKs.set(file.file, k);
    return k;
  }

  /** What the module holds at a location: a pooled key, a registered key in place, or nothing this pool attached. */
  held(location: string): { kind: "pooled"; ids: Ids } | { kind: "view"; ids: Ids } | null {
    const v = this.viewed.get(location);
    if (v) return { kind: "view", ids: v.ids };
    const x = this.staged.get(location);
    return x ? { kind: "pooled", ids: x.ids } : null;
  }

  /** Every location this pool has attached (pooled or in place). */
  heldLocations(): string[] {
    return [...this.staged.keys(), ...this.viewed.keys()];
  }

  /** A location's blob ids as the module reads them (`held`), or none. */
  idsOf(location: string): number[] {
    const x = this.held(location);
    return x ? [x.ids.prover, x.ids.verifier, x.ids.ir, x.ids.index] : [];
  }

  /** A location's index slot id (`held`), or null. */
  indexId(location: string): number | null {
    return this.held(location)?.ids.index ?? null;
  }

  /**
   * The module's attachments are gone (a detach): what was attached in
   * place is attached again by the next call that names it (pooled keys
   * the caller re-attaches itself, from `staged`).
   */
  detached(): void {
    this.viewed.clear();
  }

  /** A registered key's in-place attachment let go with its index slot (the storage refused the slot: what was written of it is room). */
  async releaseView(location: string): Promise<void> {
    const v = this.viewed.get(location);
    if (!v) return;
    this.viewed.delete(location);
    await this.drop([indexSlotName(v.file.sha256.proverKey)], await this.inUse());
  }

  /** The three windows of a stored key file, by the u32 length before each part (read through a fourth window over the whole file). */
  private async openViews(file: StoredKeyFile): Promise<[number, number, number]> {
    let ids = this.viewIds.get(file.file);
    if (!ids) {
      ids = [this.host.nextId(), this.host.nextId(), this.host.nextId(), this.host.nextId()];
      this.viewIds.set(file.file, ids);
    }
    const s = this.host.store;
    const whole = file.bytes + 12;
    await s.openView!(ids[3], file.file, 0, whole);
    const word = new Uint8Array(4);
    const at: number[] = [];
    const lengths: number[] = [];
    let off = 0;
    for (let i = 0; i < 3; i++) {
      if (s.readInto(ids[3], off, word) !== 4) throw new CorruptKeyError(`pnp keys: ${file.id}: its stored file is cut short`);
      const n = new DataView(word.buffer).getUint32(0, true);
      at.push(off + 4);
      lengths.push(n);
      off += 4 + n;
    }
    if (off !== whole) throw new CorruptKeyError(`pnp keys: ${file.id}: its stored file is not the length it was registered with`);
    for (let i = 0; i < 3; i++) await s.openView!(ids[i]!, file.file, at[i]!, lengths[i]!);
    this.viewLengths.set(file.file, lengths as Len3);
    return [ids[0], ids[1], ids[2]];
  }

  /** After a call: the key manager's files are let go (it may remove them between calls). */
  closeViews(): void {
    this.host.store.closeViews?.();
  }

  /**
   * After a failed call that used pooled or registered material: each of
   * its files checked against its record (the pool's, or the key manager's
   * digests). A pooled file that does not verify loses its record (the
   * next call checks it again, or asks for the bytes) and its location is
   * forgotten here; files that verify are left alone. A registered key
   * whose stored file does not verify is reported (it is the key manager's
   * copy: removed and registered again by the dApp).
   */
  async verify(locations: string[]): Promise<{ bad: string[]; corruptRegistered: string[] }> {
    const map = await this.records();
    const bad: string[] = [];
    const corruptRegistered: string[] = [];
    for (const location of locations) {
      const held = this.held(location);
      const v = held?.kind === "view" ? this.viewed.get(location) : undefined;
      if (v) {
        const shas = [v.file.sha256.proverKey, v.file.sha256.verifierKey, v.file.sha256.irSource];
        if (![v.ids.prover, v.ids.verifier, v.ids.ir].every((id, i) => this.hashBlob(id, v.lengths[i]!) === shas[i])) {
          corruptRegistered.push(location);
          this.viewed.delete(location);
        }
        continue;
      }
      const x = this.staged.get(location);
      if (!x) continue;
      let good = true;
      for (let i = 0; i < 3; i++) {
        const name = x.names[i]!;
        const id = this.ids.get(name);
        const rec = map.files[name];
        if (id === undefined || !rec || this.host.store.size(id) !== rec.bytes || this.hashBlob(id, rec.bytes) !== x.sha[i]) {
          delete map.files[name];
          good = false;
        }
      }
      if (!good) {
        bad.push(location);
        this.staged.delete(location);
        this.host.log(`${location}: a pooled blob does not verify against its record: dropped; the next call checks it again or asks for the bytes`);
      }
    }
    if (bad.length) await this.save().catch(() => {});
    return { bad, corruptRegistered };
  }

  /** Release a location: its record, and its files and index slot unless another location uses them. The caller re-attaches what stays. */
  async release(location: string): Promise<void> {
    const map = await this.records();
    const names = new Set<string>([...(this.staged.get(location)?.names ?? []), ...(map.locations[location] ? suppliedNames(map.locations[location]!.sha) : [])]);
    this.staged.delete(location);
    delete map.locations[location];
    await this.drop(names, await this.inUse());
    await this.save().catch(() => {});
  }

  /** Registered keys this worker reads in place whose files are no longer the key manager's (`files`: the file names it still has): forgotten, their index slots released. True where any was (the caller re-attaches what stays). */
  async forgetViews(files: Set<string>): Promise<boolean> {
    const gone = [...this.viewed.entries()].filter(([, v]) => !files.has(v.file.file));
    for (const [location] of gone) this.viewed.delete(location);
    if (!gone.length) return false;
    await this.drop(gone.map(([, v]) => indexSlotName(v.file.sha256.proverKey)), await this.inUse());
    return true;
  }

  /** Storage was freed (the key manager's prune, clear, remove or quota): keys the storage refused are tried in the pool again. */
  storageFreed(): void {
    this.frameOnly.clear();
  }

  /**
   * Delete every `supplied-*` file no record names and nothing here holds:
   * not a location's (the pool's record), not a registered key's index slot
   * (`keep`), not a name this worker has open. A file another worker has
   * open is not removed (OPFS refuses to remove a file a sync access handle
   * holds, in any worker of the origin). Nothing is swept while the record
   * is being rebuilt. Returns the names removed.
   */
  async sweep(keep: Set<string> = new Set()): Promise<string[]> {
    if (!this.usable || !this.host.store.list) return [];
    await this.records();
    if (this.lost) return [];
    const named = await this.inUse();
    const out: string[] = [];
    for (const name of await this.host.store.list()) {
      if (!NAME.test(name) || named.has(name) || keep.has(name) || this.ids.has(name)) continue;
      try {
        await this.host.store.remove!(null, name);
        delete this.map!.files[name];
        out.push(name);
      } catch {
        // in use elsewhere
      }
    }
    if (out.length) {
      this.host.log(`swept ${out.length} supplied-key file(s) no record names`);
      await this.save().catch(() => {});
    }
    return out;
  }

  /** The index digest the module computed for a location's key (`indexDigest`), the hint its next reopen takes; null where none is recorded for its current material. */
  digest(location: string): string | null {
    return this.map?.locations[location]?.digest ?? null;
  }

  async setDigest(location: string, digest: string, k: number): Promise<void> {
    const map = await this.records();
    const rec = map.locations[location];
    if (!rec) return;
    rec.digest = digest;
    rec.k = k;
    await this.save().catch(() => {});
  }

  /** The locations the pool records, for the key manager: `supplied:<location>`, the parts' bytes and digests. */
  async entries(): Promise<Array<{ location: string; record: LocationRecord }>> {
    const map = await this.records();
    return Object.entries(map.locations).map(([location, record]) => ({ location, record }));
  }
}
