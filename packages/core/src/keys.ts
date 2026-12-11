/** The key manager: a persistent store of public key material. Witnesses do not enter this store. */
import { sha256Hex } from "@cardananium/prover-core/sha256";
import type { ProvingKeyMaterial, SuppliedKeys } from "./tx.js";

export interface ProvingKeyInfo {
  id: string;
  location: string;
  version: string;
  /**
   * Where the key comes from.
   *
   * - `custom`: registered with this key manager.
   * - `builtin`: the key of a built-in circuit, in the pool.
   * - `supplied`: a dApp's key that a host keeps in its pool from the key material of a proof. It
   *   can be removed, but it cannot be used by id.
   */
  kind: "custom" | "builtin" | "supplied";
  /**
   * The bytes of the proving key, the verifier key and the IR together. Shared SRS files and
   * generated key indexes are outside this quota.
   */
  bytes: number;
  sha256: { proverKey: string; verifierKey: string; irSource: string };
  createdAt: number;
  lastUsedAt: number;
  pinned: boolean;
}
/**
 * The three parts of a key as files that the host reads itself. Each part is a path on the device.
 * React Native also takes `file://` URIs.
 *
 * `register` accepts files only where the storage of the host can import them
 * (`KeyStorage.importFiles`). The host then streams the parts into the store natively, without
 * holding them in the memory of this process.
 */
export interface ProvingKeyFiles {
  proverKey: string;
  verifierKey: string;
  irSource: string;
}
export interface RegisterKeyOptions {
  /** Immutable application identity, for example 'counter:v2'. */
  id: string;
  location: string;
  version?: string;
  /** The parts as bytes, or as files where the host imports files (`ProvingKeyFiles`). */
  material: ProvingKeyMaterial | ProvingKeyFiles;
  pinned?: boolean;
  /** Optional digests from trusted application configuration. */
  sha256?: Partial<ProvingKeyInfo["sha256"]>;
}
export interface KeyCacheStats {
  keys: number;
  bytes: number;
  pinnedBytes: number;
  quotaBytes: number | null;
}
export interface KeyManagerApi {
  register(options: RegisterKeyOptions): Promise<ProvingKeyInfo>;
  list(): Promise<ProvingKeyInfo[]>;
  get(id: string): Promise<ProvingKeyInfo | null>;
  remove(id: string, options?: { force?: boolean }): Promise<boolean>;
  clear(options?: { includePinned?: boolean }): Promise<string[]>;
  pin(id: string, pinned?: boolean): Promise<ProvingKeyInfo>;
  setQuota(bytes: number | null): Promise<KeyCacheStats>;
  prune(options?: { maxBytes?: number }): Promise<string[]>;
  stats(): Promise<KeyCacheStats>;
}

/**
 * The storage under a `KeyManager`. The host must provide atomic writes, and a lock that spans
 * every user of this namespace.
 */
export interface KeyStorage {
  scope: string;
  read(name: string): Promise<Uint8Array | null>;
  write(name: string, bytes: Uint8Array): Promise<void>;
  remove(name: string): Promise<void>;
  list(): Promise<string[]>;
  withLock?<T>(run: () => Promise<T>): Promise<T>;
  builtins?(): Promise<ProvingKeyInfo[]>;
  removeBuiltin?(id: string): Promise<void>;
  /**
   * Stores a key given as files (`register` with `ProvingKeyFiles`).
   *
   * - The host streams the parts into the stored file `<prefix>-<digest>.bin`, in whatever form it
   *   keeps a stored file, without holding them in memory.
   * - It returns the name of the stored file, the digest, the SHA-256 of each part and the lengths
   *   of the parts.
   * - The digest is the SHA-256 of the parts as `register` frames them: each part after its length
   *   as a little-endian u32, in the order proving key, verifier key, IR. A key stored from files
   *   and the same key stored from bytes therefore make one record.
   * - It is called under the namespace lock.
   * - A stored file of that name that already exists is kept: it holds the same bytes.
   */
  importFiles?(prefix: string, files: ProvingKeyFiles): Promise<ImportedKey>;
}
/** What `KeyStorage.importFiles` returns. */
export interface ImportedKey {
  file: string;
  digest: string;
  /** The lengths of the parts: proving key, verifier key, IR. */
  bytes: [number, number, number];
  sha256: ProvingKeyInfo["sha256"];
}
type StoredKey = ProvingKeyInfo & { file: string; digest: string };
type Catalogue = { schema: 1; quotaBytes: number | null; records: StoredKey[]; builtins: Record<string, { pinned: boolean; lastUsedAt: number }> };
const CATALOGUE = "catalogue.json";
const parts = ["proverKey", "verifierKey", "irSource"] as const;
const queues = new Map<string, Promise<unknown>>();
const empty = (): Catalogue => ({ schema: 1, quotaBytes: null, records: [], builtins: Object.create(null) });
const validBytes = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0;
const hex = (s: unknown): s is string => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
// ASCII JSON also works on RN engines without TextEncoder/TextDecoder.
function jsonBytes(value: unknown): Uint8Array {
  const s = JSON.stringify(value).replace(/[\u007f-\uffff]/g, c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
  return Uint8Array.from(s, c => c.charCodeAt(0));
}
function parse(bytes: Uint8Array): unknown {
  let s = "";
  for (let at = 0; at < bytes.length; at += 8192) s += String.fromCharCode(...bytes.subarray(at, at + 8192));
  return JSON.parse(s);
}
function identifier(s: unknown, field: string): asserts s is string {
  if (typeof s !== "string" || !s.trim() || s.length > 512 || /[\u0000-\u001f]/.test(s)) throw new TypeError("pnp keys: invalid " + field);
}
function info(r: ProvingKeyInfo): ProvingKeyInfo {
  return { id: r.id, location: r.location, version: r.version, kind: r.kind, bytes: r.bytes, sha256: { ...r.sha256 }, createdAt: r.createdAt, lastUsedAt: r.lastUsedAt, pinned: r.pinned };
}
/** Whether key material is given as files (every part a string) and not as bytes. */
export function isKeyFiles(m: unknown): m is ProvingKeyFiles {
  const x = m as Record<string, unknown> | null;
  return !!x && typeof x === "object" && parts.every(p => typeof x[p] === "string");
}
function pack(m: ProvingKeyMaterial): Uint8Array {
  const bytes = new Uint8Array(12 + parts.reduce((sum, p) => sum + m[p].length, 0));
  const view = new DataView(bytes.buffer);
  let at = 0;
  for (const p of parts) { view.setUint32(at, m[p].length, true); bytes.set(m[p], at + 4); at += 4 + m[p].length; }
  return bytes;
}
function unpack(bytes: Uint8Array): ProvingKeyMaterial {
  const m = {} as ProvingKeyMaterial;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let at = 0;
  for (const p of parts) {
    if (at + 4 > bytes.length) throw new Error("pnp keys: truncated material");
    const n = view.getUint32(at, true); at += 4;
    if (!n || at + n > bytes.length) throw new Error("pnp keys: truncated material");
    m[p] = bytes.slice(at, at + n); at += n;
  }
  if (at !== bytes.length) throw new Error("pnp keys: trailing material");
  return m;
}

export class KeyManager implements KeyManagerApi {
  constructor(readonly storage: KeyStorage) {}

  /**
   * Runs `run` alone in this namespace, after the calls queued before it. Hosts also use it to keep
   * a change to the key cache from racing a proof or a fetch.
   */
  exclusive<T>(run: () => Promise<T>): Promise<T> {
    const before = queues.get(this.storage.scope) ?? Promise.resolve();
    const next = before.catch(() => {}).then(() => this.storage.withLock ? this.storage.withLock(run) : run());
    const settled = next.catch(() => {});
    queues.set(this.storage.scope, settled);
    void settled.then(() => { if (queues.get(this.storage.scope) === settled) queues.delete(this.storage.scope); });
    return next;
  }
  private async catalogue(): Promise<Catalogue> {
    const raw = await this.storage.read(CATALOGUE);
    if (raw === null) return empty();
    const c = parse(raw) as Catalogue;
    if (!c || c.schema !== 1 || !Array.isArray(c.records) || !(c.quotaBytes === null || validBytes(c.quotaBytes)) || !c.builtins || typeof c.builtins !== "object") throw new Error("pnp keys: invalid catalogue");
    const ids = new Set<string>();
    for (const r of c.records) {
      identifier(r.id, "stored id"); identifier(r.location, "stored location");
      if (ids.has(r.id) || r.kind !== "custom" || typeof r.version !== "string" || !validBytes(r.bytes) || !validBytes(r.createdAt) || !validBytes(r.lastUsedAt) || typeof r.pinned !== "boolean" || !hex(r.digest) || !r.sha256 || !parts.every(p => hex(r.sha256[p])) || r.file !== "key-" + sha256Hex(jsonBytes(r.id)) + "-" + r.digest + ".bin") throw new Error("pnp keys: invalid catalogue entry");
      ids.add(r.id);
    }
    return c;
  }
  private save(c: Catalogue): Promise<void> { return this.storage.write(CATALOGUE, jsonBytes(c)); }
  private async all(c: Catalogue): Promise<ProvingKeyInfo[]> {
    const builtin = await this.storage.builtins?.() ?? [];
    // The catalogue keeps a built-in's pin and use; a supplied key's use is its host's record, so only its pin comes from here.
    const overlay = (r: ProvingKeyInfo) => {
      if (!Object.prototype.hasOwnProperty.call(c.builtins, r.id)) return {};
      const o = c.builtins[r.id]!;
      return r.kind === "supplied" ? { pinned: o.pinned } : o;
    };
    return [...c.records, ...builtin.map(r => ({ ...r, ...overlay(r) }))].map(info).sort((a, b) => a.id.localeCompare(b.id));
  }
  private summary(c: Catalogue, all: ProvingKeyInfo[]): KeyCacheStats {
    return { keys: all.length, bytes: all.reduce((n, r) => n + r.bytes, 0), pinnedBytes: all.reduce((n, r) => n + (r.pinned ? r.bytes : 0), 0), quotaBytes: c.quotaBytes };
  }
  private victims(all: ProvingKeyInfo[], limit: number | null, keep = new Set<string>()): string[] {
    if (limit === null) return [];
    let used = all.reduce((n, r) => n + r.bytes, 0);
    const out: string[] = [];
    for (const r of all.filter(r => !r.pinned && !keep.has(r.id)).sort((a, b) => a.lastUsedAt - b.lastUsedAt || a.id.localeCompare(b.id))) {
      if (used <= limit) break;
      out.push(r.id); used -= r.bytes;
    }
    if (used > limit) throw new Error("pnp keys: quota cannot hold pinned or selected keys");
    return out;
  }
  private async collect(c: Catalogue): Promise<void> {
    const kept = new Set(c.records.map(r => r.file));
    for (const file of await this.storage.list()) if (/^key-[a-f0-9]{64}-[a-f0-9]{64}\.bin$/.test(file) && !kept.has(file)) await this.storage.remove(file);
  }
  private async evict(c: Catalogue, ids: string[]): Promise<void> {
    for (const id of ids) if (!c.records.some(r => r.id === id)) {
      if (!this.storage.removeBuiltin) throw new Error("pnp keys: this host cannot remove built-in keys");
      await this.storage.removeBuiltin(id);
      delete c.builtins[id];
    }
    c.records = c.records.filter(r => !ids.includes(r.id));
    await this.save(c);
    await this.collect(c);
  }
  register(options: RegisterKeyOptions): Promise<ProvingKeyInfo> {
    identifier(options.id, "id"); identifier(options.location, "location");
    if (options.id.startsWith("builtin:") || options.location.startsWith("midnight/")) throw new Error("pnp keys: built-in identities cannot be replaced");
    const { id, location } = options;
    const pinned = options.pinned ?? false;
    if (typeof pinned !== "boolean") throw new TypeError("pnp keys: pinned must be boolean");
    const version = options.version ?? "1"; identifier(version, "version");
    if (isKeyFiles(options.material)) return this.registerFiles(options, options.material, { id, location, version, pinned });
    const material = {} as ProvingKeyMaterial;
    const hashes = {} as ProvingKeyInfo["sha256"];
    for (const p of parts) {
      const value = options.material?.[p];
      if (!(value instanceof Uint8Array) || !value.length || value.length > 0xffffffff) throw new TypeError("pnp keys: " + p + " must be non-empty bytes");
      material[p] = value.slice(); hashes[p] = sha256Hex(material[p]);
      if (options.sha256?.[p] !== undefined && options.sha256[p]?.toLowerCase() !== hashes[p]) throw new Error("pnp keys: SHA-256 mismatch for " + p);
    }
    const bytes = pack(material), digest = sha256Hex(bytes);
    return this.exclusive(async () => {
      const c = await this.catalogue();
      const old = c.records.find(r => r.id === id);
      if (old) {
        if (old.digest !== digest || old.location !== location || old.version !== version) throw new Error("pnp keys: id already names another key; use a new id/version or remove it first");
        const stored = await this.storage.read(old.file);
        if (!stored || sha256Hex(stored) !== digest) throw new Error("pnp keys: stored material is missing or corrupt");
        return info(old);
      }
      const now = Date.now();
      const record: StoredKey = { id, location, version, kind: "custom", bytes: bytes.length - 12, sha256: hashes, createdAt: now, lastUsedAt: now, pinned, digest, file: "key-" + sha256Hex(jsonBytes(id)) + "-" + digest + ".bin" };
      const victims = this.victims([...(await this.all(c)), record], c.quotaBytes, new Set([record.id]));
      await this.storage.write(record.file, bytes);
      c.records.push(record);
      await this.evict(c, victims);
      return info(record);
    });
  }
  /**
   * `register` for a key given as files: the storage imports them
   * (`KeyStorage.importFiles`, under the namespace lock, so no sweep sees
   * the stored file before its record), and the record is the one bytes
   * would have made — the same digest, the same name.
   */
  private registerFiles(options: RegisterKeyOptions, files: ProvingKeyFiles, r: { id: string; location: string; version: string; pinned: boolean }): Promise<ProvingKeyInfo> {
    const importFiles = this.storage.importFiles?.bind(this.storage);
    if (!importFiles) return Promise.reject(new TypeError("pnp keys: this host stores keys from bytes only; pass each part as a Uint8Array"));
    for (const p of parts) if (!files[p]) return Promise.reject(new TypeError("pnp keys: " + p + " must be a non-empty path"));
    const { id, location, version, pinned } = r;
    const prefix = "key-" + sha256Hex(jsonBytes(id));
    return this.exclusive(async () => {
      const c = await this.catalogue();
      const old = c.records.find(x => x.id === id);
      const got = await importFiles(prefix, { proverKey: files.proverKey, verifierKey: files.verifierKey, irSource: files.irSource });
      const discard = async () => { if (got.file !== old?.file) await this.storage.remove(got.file); };
      if (got.file !== prefix + "-" + got.digest + ".bin" || !hex(got.digest) || !parts.every(p => hex(got.sha256?.[p])) || !Array.isArray(got.bytes) || got.bytes.length !== 3 || !got.bytes.every(n => validBytes(n) && n > 0)) {
        await discard();
        throw new Error("pnp keys: the host's import answered an invalid record");
      }
      for (const p of parts) {
        if (options.sha256?.[p] !== undefined && options.sha256[p]?.toLowerCase() !== got.sha256[p]) {
          await discard();
          throw new Error("pnp keys: SHA-256 mismatch for " + p);
        }
      }
      if (old) {
        if (old.digest !== got.digest || old.location !== location || old.version !== version) {
          await discard();
          throw new Error("pnp keys: id already names another key; use a new id/version or remove it first");
        }
        return info(old);
      }
      const now = Date.now();
      const record: StoredKey = { id, location, version, kind: "custom", bytes: got.bytes[0] + got.bytes[1] + got.bytes[2], sha256: { proverKey: got.sha256.proverKey, verifierKey: got.sha256.verifierKey, irSource: got.sha256.irSource }, createdAt: now, lastUsedAt: now, pinned, digest: got.digest, file: got.file };
      let victims: string[];
      try { victims = this.victims([...(await this.all(c)), record], c.quotaBytes, new Set([record.id])); }
      catch (e) { await discard(); throw e; }
      c.records.push(record);
      await this.evict(c, victims);
      return info(record);
    });
  }
  list(): Promise<ProvingKeyInfo[]> { return this.exclusive(async () => this.all(await this.catalogue())); }
  /**
   * The ids of the pinned keys in the catalogue, read without the namespace lock. It is for a host
   * that is inside a proof and must not evict a pinned key: the proof holds that lock (see
   * `withKeys`).
   */
  async pinnedIds(): Promise<Set<string>> {
    const c = await this.catalogue();
    return new Set([...c.records.filter(r => r.pinned).map(r => r.id), ...Object.entries(c.builtins).filter(([, v]) => v.pinned).map(([id]) => id)]);
  }
  /**
   * The names of the stored files of the registered keys. These are the files that a host reading
   * keys in place may still hold.
   */
  storedFiles(): Promise<string[]> { return this.exclusive(async () => (await this.catalogue()).records.map(r => r.file)); }
  get(id: string): Promise<ProvingKeyInfo | null> { return this.exclusive(async () => (await this.all(await this.catalogue())).find(r => r.id === id) ?? null); }
  stats(): Promise<KeyCacheStats> { return this.exclusive(async () => { const c = await this.catalogue(); return this.summary(c, await this.all(c)); }); }
  remove(id: string, options: { force?: boolean } = {}): Promise<boolean> {
    return this.exclusive(async () => {
      const c = await this.catalogue(), record = (await this.all(c)).find(r => r.id === id);
      if (!record) return false;
      if (record.pinned && !options.force) throw new Error("pnp keys: key is pinned");
      await this.evict(c, [id]); return true;
    });
  }
  clear(options: { includePinned?: boolean } = {}): Promise<string[]> {
    return this.exclusive(async () => { const c = await this.catalogue(), ids = (await this.all(c)).filter(r => options.includePinned || !r.pinned).map(r => r.id); await this.evict(c, ids); return ids; });
  }
  pin(id: string, pinned = true): Promise<ProvingKeyInfo> {
    return this.exclusive(async () => {
      const c = await this.catalogue(), record = (await this.all(c)).find(r => r.id === id);
      if (!record) throw new Error("pnp keys: unknown key " + id);
      if (record.kind !== "custom") Object.defineProperty(c.builtins, id, { value: { pinned, lastUsedAt: record.lastUsedAt }, enumerable: true, configurable: true, writable: true });
      else c.records.find(r => r.id === id)!.pinned = pinned;
      await this.save(c); return { ...record, pinned };
    });
  }
  setQuota(bytes: number | null): Promise<KeyCacheStats> {
    if (bytes !== null && !validBytes(bytes)) throw new RangeError("pnp keys: quota must be a non-negative safe integer or null");
    return this.exclusive(async () => { const c = await this.catalogue(), all = await this.all(c), ids = this.victims(all, bytes); c.quotaBytes = bytes; await this.evict(c, ids); return this.summary(c, await this.all(c)); });
  }
  prune(options: { maxBytes?: number } = {}): Promise<string[]> {
    if (options.maxBytes !== undefined && !validBytes(options.maxBytes)) throw new RangeError("pnp keys: maxBytes must be a non-negative safe integer");
    return this.exclusive(async () => { const c = await this.catalogue(), ids = this.victims(await this.all(c), options.maxBytes ?? c.quotaBytes); await this.evict(c, ids); return ids; });
  }
  /**
   * Runs `run` with the keys of a call, under the namespace lock. A host holds the lock through the
   * whole proof, so `remove` and `prune` cannot race the key reads of the proof.
   *
   * - `byFile` selects the registered keys that the host reads from their stored file itself, such
   *   as a large key that the host attaches in place. Those keys are not read or hashed here. They
   *   reach `run` as `files` (`StoredKeyFile`: the name of the file, the digest of the whole file
   *   and the digest of each part).
   * - `registered` gives, by location, the id of every registered key the call took, whether it was
   *   read here or by file. With it a host can report what it learns about a key, such as its size,
   *   under the id the application knows.
   */
  withKeys<T>(ids: readonly string[] | undefined, supplied: SuppliedKeys | undefined, run: (keys: SuppliedKeys, files: Record<string, StoredKeyFile>, registered: Record<string, string>) => Promise<T>, options: { byFile?: (record: ProvingKeyInfo) => boolean } = {}): Promise<T> {
    if (ids !== undefined && (!Array.isArray(ids) || !ids.every(id => typeof id === "string" && id.length > 0))) return Promise.reject(new TypeError("pnp keys: keyIds must be an array of ids"));
    return this.exclusive(async () => {
      const keys: SuppliedKeys = Object.assign(Object.create(null), supplied);
      const files: Record<string, StoredKeyFile> = Object.create(null);
      const registered: Record<string, string> = Object.create(null);
      if (!ids?.length) return run(keys, files, registered);
      const c = await this.catalogue(), all = await this.all(c);
      for (const id of new Set(ids)) {
        const record = all.find(r => r.id === id);
        if (!record) throw new Error("pnp keys: unknown key " + id);
        if (record.kind === "supplied") throw new Error("pnp keys: " + id + " is a dApp key the pool keeps from a proof's material; pass that material as keys to prove with it");
        if (record.kind === "builtin") {
          Object.defineProperty(c.builtins, id, { value: { pinned: record.pinned, lastUsedAt: Date.now() }, enumerable: true, configurable: true, writable: true });
          continue;
        }
        if (Object.prototype.hasOwnProperty.call(keys, record.location) || Object.prototype.hasOwnProperty.call(files, record.location)) throw new Error("pnp keys: multiple keys for location " + record.location);
        const stored = c.records.find(r => r.id === id)!;
        registered[record.location] = id;
        if (options.byFile?.(info(stored))) {
          files[record.location] = { id, file: stored.file, digest: stored.digest, bytes: stored.bytes, sha256: { ...stored.sha256 } };
          stored.lastUsedAt = Date.now();
          continue;
        }
        const bytes = await this.storage.read(stored.file);
        if (!bytes || sha256Hex(bytes) !== stored.digest) throw new Error("pnp keys: missing or corrupt material for " + id);
        keys[record.location] = unpack(bytes);
        stored.lastUsedAt = Date.now();
      }
      await this.save(c);
      return run(keys, files, registered);
    });
  }
}

/**
 * A registered key that a host reads from its stored file (the `byFile` option of `withKeys`). It
 * gives the file in the key storage, the SHA-256 of the whole file (`digest`) and the SHA-256 of
 * each part. The file holds the parts in the order proving key, verifier key, IR, each after its
 * length as a little-endian u32.
 */
export interface StoredKeyFile {
  id: string;
  file: string;
  digest: string;
  bytes: number;
  sha256: ProvingKeyInfo["sha256"];
}

/**
 * A `KeyManagerApi` that sends each call through `call(method, args)`, so it works over any
 * transport. The page and the Chrome messaging client share it.
 */
export function keyManagerClient(call: (method: string, args: unknown[]) => Promise<unknown>): KeyManagerApi {
  return Object.fromEntries(["register", "list", "get", "remove", "clear", "pin", "setQuota", "prune", "stats"].map(method => [method, (...args: unknown[]) => call(method, args)])) as unknown as KeyManagerApi;
}

export async function keyManagerCall(manager: KeyManagerApi, method: string, args: unknown[] = []): Promise<unknown> {
  if (!["register", "list", "get", "remove", "clear", "pin", "setQuota", "prune", "stats"].includes(method)) throw new Error("pnp keys: unknown operation");
  const fn = manager[method as keyof KeyManagerApi] as (...args: unknown[]) => Promise<unknown>;
  return fn.apply(manager, args);
}
