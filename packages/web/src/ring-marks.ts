// What the page remembers of the GPU ring's memory limits across sessions.
//
// A larger ring brings the prover a few hundred MiB more (the ring, the
// agent's copy, its GPU budget). Where that is past what the device gives a
// page, the browser does not answer with an error the prover can catch: the
// renderer is killed (Android's low-memory killer, "Aw, Snap"). Nothing
// in-process survives that, so the prover leaves a marker in the origin's
// storage before it grows the ring and before each proof on a grown ring,
// and clears it when the call ends, on close() and on pagehide. A marker
// still there when a prover is created means the last session at that size
// ended without clearing it — probably killed for memory — and the ring is
// not grown to that size or above for this origin for a while (7 days), or
// until the browser's major version or the device's memory changes.
//
// Where it lives: localStorage where the context has a window and its
// storage takes a write (a page, the extension's offscreen document):
// synchronous, so pagehide can clear it, and handed to the browser process
// at once, so a killed renderer leaves it behind. IndexedDB otherwise (one
// connection a store, kept). A Web Lock held while a marker is live tells a
// marker a live context owns (another tab mid-proof) from one a dead one
// left: a killed context's locks are released with it. A marker records
// whether its context could clear it synchronously (`sync`): one that could
// not (a worker's, a page whose localStorage refuses writes) may be left by
// an ordinary close or navigation, and counts only on its repeat.
//
// Limits a session finds for itself are kept here too; which of them persist
// is the caller's (`Prover`'s) rule.

/** A marker: what was being done at which ring size when the context ended. */
export interface RingMark {
  id: string;
  phase: "canary" | "grow" | "prove";
  k: number;
  maxN: number;
  footprintBytes: number | null;
  deviceMemory: number | null;
  browser: string;
  /** Whether the context that wrote it clears it synchronously (localStorage, on pagehide). */
  sync: boolean;
  at: number;
}

/** A remembered limit: no ring of `maxN` rows or more until `until`, for this browser and device memory. */
export interface RingLimit {
  maxN: number;
  k: number;
  reason: string;
  at: number;
  until: number;
  browser: string;
  deviceMemory: number | null;
  /** The prover's whole footprint at the plan found short (the module's maximum memory, the ring, the copy, the GPU memory budget), where known. A plan whose footprint is smaller is not refused by this limit, at any number of rows. */
  footprintBytes?: number | null;
}

/**
 * What a circuit's ring plan was found to need on this device, remembered
 * for the origin. It holds the memory budget that the circuit's ladder
 * settled on below the full plan: the largest whose canary passed, where
 * the plan above it was refused for the origin. It also holds the least
 * memory budget that the memory floor of a transaction of that circuit
 * allows. The next session starts there instead of searching again.
 */
export interface RingPlanMemo {
  k: number;
  /** The largest memory budget whose canary passed, below the full plan; null where the full plan passed. */
  totalBytes: number | null;
  /** The least memory budget that a transaction's memory floor allowed for this circuit; null where none refused. */
  floorBytes: number | null;
  at: number;
  until: number;
  browser: string;
  deviceMemory: number | null;
}

/** A refusal at growth that alone is not the origin's (a canary refused, a ring the page could not allocate): a limit for the origin on its repeat. */
export interface RingRefusal {
  maxN: number;
  footprintBytes: number | null;
  at: number;
}

/** A leftover marker of a context that could not clear it synchronously: a limit only on its repeat. */
export interface RingLeftover {
  maxN: number;
  at: number;
}

interface Stored {
  limit?: RingLimit | null;
  leftovers?: RingLeftover[];
  refusals?: RingRefusal[];
  /** By the circuit's k. */
  plans?: Record<string, RingPlanMemo>;
}

export const RING_LIMIT_DAYS = 7;
const DAY = 86_400_000;

/** The browser's name and major version, from what the browser says of itself. */
export function browserVersion(nav: { userAgent?: string; userAgentData?: { brands?: Array<{ brand: string; version: string }> } } | undefined = globalThis.navigator): string {
  const brands = nav?.userAgentData?.brands?.filter((b) => !/not.a.brand/i.test(b.brand));
  const main = brands?.find((b) => /chrom|edge|opera|brave/i.test(b.brand)) ?? brands?.[0];
  if (main) return `${main.brand}/${main.version.split(".")[0]}`;
  const ua = nav?.userAgent ?? "";
  const m = /(Chrome|Firefox|Edg|Version)\/(\d+)/.exec(ua);
  return m ? `${m[1] === "Version" ? "Safari" : m[1]}/${m[2]}` : ua.slice(0, 64) || "unknown";
}

type Sync = { getItem(k: string): string | null; setItem(k: string, v: string): void; removeItem(k: string): void };

/** The window's localStorage where it takes a write; null in a worker, without one, or where it throws. */
function localStore(): Sync | null {
  // A window's (a page's, the extension's offscreen document's); a worker has none, and Node's warns when asked.
  if (typeof (globalThis as { window?: unknown }).window === "undefined") return null;
  try {
    const s = (globalThis as { localStorage?: Sync }).localStorage;
    if (!s) return null;
    s.setItem("pnp-ring-probe", "1");
    s.removeItem("pnp-ring-probe");
    return s;
  } catch {
    return null;
  }
}

type Db = { get(k: string): Promise<unknown>; put(k: string, v: unknown): Promise<void>; del(k: string): Promise<void>; close(): void };

/** IndexedDB, one store of one database, by key, over one connection; null where there is none. `onClosed`: the connection closed under it (a version change elsewhere). */
async function openIdb(factory: IDBFactory | undefined, onClosed: () => void): Promise<Db | null> {
  if (!factory) return null;
  const db = await new Promise<IDBDatabase | null>((resolve) => {
    try {
      const r = factory.open("pnp-ring-marks", 1);
      r.onupgradeneeded = () => r.result.createObjectStore("marks");
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => resolve(null);
      r.onblocked = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
  if (!db) return null;
  // A newer version elsewhere: this connection goes, so it does not block it, and the next operation opens another.
  db.onversionchange = () => {
    db.close();
    onClosed();
  };
  const tx = <T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T> | void) =>
    new Promise<T | undefined>((resolve, reject) => {
      const t = db.transaction("marks", mode);
      const r = f(t.objectStore("marks"));
      t.oncomplete = () => resolve(r ? (r.result as T) : undefined);
      t.onerror = () => reject(t.error);
      t.onabort = () => reject(t.error);
    });
  return {
    get: (k) => tx("readonly", (s) => s.get(k)),
    put: async (k, v) => { await tx("readwrite", (s) => { s.put(v, k); }); },
    del: async (k) => { await tx("readwrite", (s) => { s.delete(k); }); },
    close: () => db.close(),
  };
}

type Locks = {
  request(name: string, opts: { mode?: string }, cb: () => Promise<void>): Promise<void>;
  query(): Promise<{ held?: Array<{ name?: string }>; pending?: Array<{ name?: string }> }>;
};
const locks = (): Locks | null => ((globalThis as { navigator?: { locks?: Locks } }).navigator?.locks ?? null);

/**
 * One origin's ring marks and limits, under a namespace (the pool's: two
 * provers over two pools keep their own). Every operation swallows the
 * storage's own failures: a page that cannot store a marker proves as
 * before, it only loses the memory of a kill.
 */
export class RingMarks {
  private readonly markKey: string;
  private readonly dataKey: string;
  private release: (() => void) | null = null;
  private live: string | null = null;
  private db: Promise<Db | null> | null = null;
  /** After close(): nothing more is read or written (no connection is opened that nothing would close). */
  private closed = false;
  /** A clear still going to IndexedDB: what closing waits for. */
  private pending: Promise<void> | null = null;

  /** `sync`: the localStorage to use (the window's by default; null for IndexedDB); `idb`: the IndexedDB factory (a test's). */
  constructor(namespace: string, private readonly sync: Sync | null = localStore(), private readonly idb?: IDBFactory) {
    this.markKey = `pnp-ring-mark:${namespace}`;
    this.dataKey = `pnp-ring-limits:${namespace}`;
  }

  /** Where the marks are kept: "localStorage", "indexedDB" or "none" (no storage at all). */
  get kind(): "localStorage" | "indexedDB" | "none" {
    return this.sync ? "localStorage" : (this.idb ?? (globalThis as { indexedDB?: unknown }).indexedDB) ? "indexedDB" : "none";
  }

  /** IndexedDB's connection, opened once (and again only after it failed to open). */
  private store(): Promise<Db | null> {
    if (this.closed) return Promise.resolve(null);
    if (!this.db) {
      const opening: Promise<Db | null> = openIdb(this.idb ?? (globalThis as { indexedDB?: IDBFactory }).indexedDB, () => {
        // Closed under us: dropped, so the next operation reopens rather than failing on it.
        if (this.db === opening) this.db = null;
      }).then((d) => {
        if (!d && this.db === opening) this.db = null;
        return d;
      });
      this.db = opening;
    }
    return this.db;
  }

  /** The IndexedDB connection let go (the prover closed), once a clear still on its way is done. */
  close(): void {
    const db = this.db;
    this.db = null;
    this.closed = true;
    void (this.pending ?? Promise.resolve()).then(() => db?.then((d) => d?.close())).catch(() => {});
  }

  private async read<T>(key: string): Promise<T | null> {
    if (this.closed) return null;
    try {
      if (this.sync) {
        const v = this.sync.getItem(key);
        return v ? (JSON.parse(v) as T) : null;
      }
      return (((await (await this.store())?.get(key)) as T | undefined) ?? null);
    } catch {
      return null;
    }
  }

  private async write(key: string, value: unknown): Promise<void> {
    if (this.closed) return;
    try {
      if (this.sync) {
        if (value === null) this.sync.removeItem(key);
        else this.sync.setItem(key, JSON.stringify(value));
        return;
      }
      const db = await this.store();
      if (value === null) await db?.del(key);
      else await db?.put(key, value);
    } catch {
      // A marker or a limit not stored: the page proves as before.
    }
  }

  /**
   * Leave a marker (replacing this context's live one), held by a Web Lock
   * while it is live: resolved once the lock is held, so another context
   * asking right after sees it held. `clearable`: whether this context
   * clears it synchronously when it ends normally (pagehide over
   * localStorage).
   */
  async mark(m: Omit<RingMark, "id" | "at" | "sync">, clearable = !!this.sync): Promise<void> {
    if (this.closed) return;
    const id = this.live ?? `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
    await this.write(this.markKey, { ...m, sync: clearable && !!this.sync, id, at: Date.now() } satisfies RingMark);
    if (this.live !== id) {
      this.live = id;
      const l = locks();
      if (l) {
        let release!: () => void;
        const held = new Promise<void>((r) => { release = r; });
        this.release = release;
        let granted!: () => void;
        const got = new Promise<void>((r) => { granted = r; });
        void l.request(`pnp-ring-live:${id}`, { mode: "exclusive" }, () => { granted(); return held; }).catch(() => granted());
        // Held before this returns (or given up on after a second: the marker stands either way).
        await Promise.race([got, new Promise((r) => setTimeout(r, 1000))]);
      }
    }
  }

  /**
   * Clear this context's marker: synchronously where the store is
   * localStorage (pagehide may give no turn after it), else as soon as
   * IndexedDB takes it. Another context's marker is left alone.
   */
  clear(): void {
    if (!this.live) return;
    const id = this.live;
    this.live = null;
    this.release?.();
    this.release = null;
    try {
      if (this.sync) {
        const v = this.sync.getItem(this.markKey);
        if (v && (JSON.parse(v) as RingMark).id === id) this.sync.removeItem(this.markKey);
        return;
      }
    } catch {
      return;
    }
    // On the connection open now: a close() right after waits for this, and does not reopen one.
    const connection = this.store();
    const clearOn = async (db: Db | null) => {
      const m = (await db?.get(this.markKey)) as RingMark | undefined;
      if (m?.id === id) await db?.del(this.markKey);
    };
    this.pending = (async () => {
      try {
        await clearOn(await connection);
      } catch {
        // The connection closed under it (a version change elsewhere): once more on a new one, unless this store is closed.
        try {
          if (!this.closed) await clearOn(await this.store());
        } catch {
          // Not cleared: the next create takes it as another context's leftover, counted on its repeat (`sync` false).
        }
      }
    })();
  }

  /**
   * A marker no live context holds, taken (removed): what the last session
   * at that size left when it ended without clearing it. Null where there
   * is none, or where its lock is held or asked for (a live context).
   */
  async takeLeftover(): Promise<RingMark | null> {
    const m = await this.read<RingMark>(this.markKey);
    if (!m || m.id === this.live) return null;
    const l = locks();
    if (l) {
      try {
        const q = await l.query();
        const name = `pnp-ring-live:${m.id}`;
        if (q.held?.some((h) => h.name === name) || q.pending?.some((h) => h.name === name)) return null;
      } catch {
        // No answer: the marker counts.
      }
    }
    await this.write(this.markKey, null);
    return m;
  }

  /** The limit in force at `now` for this browser and device memory, or null (none, expired, or another browser or device memory). */
  async limit(now: number, browser: string, deviceMemory: number | null): Promise<RingLimit | null> {
    const d = await this.read<Stored>(this.dataKey);
    const l = d?.limit;
    if (!l) return null;
    if (now >= l.until || l.browser !== browser || l.deviceMemory !== deviceMemory) return null;
    return l;
  }

  /** Remember a limit of `maxN` rows for the period from `now` (a lower one already in force is kept). */
  async setLimit(l: Omit<RingLimit, "until">, now: number): Promise<RingLimit> {
    const d = (await this.read<Stored>(this.dataKey)) ?? {};
    // A lower limit in force is kept: by the whole where both know it, else by rows.
    const lower = (a: Omit<RingLimit, "until">, b: Omit<RingLimit, "until">) =>
      a.footprintBytes != null && b.footprintBytes != null ? a.footprintBytes <= b.footprintBytes : a.maxN <= b.maxN;
    const keep = d.limit && now < d.limit.until && d.limit.browser === l.browser && d.limit.deviceMemory === l.deviceMemory && lower(d.limit, l);
    const limit = keep ? d.limit! : { ...l, until: now + RING_LIMIT_DAYS * DAY };
    await this.write(this.dataKey, { ...d, limit });
    return limit;
  }

  /** Forget the origin's limit and leftovers for this namespace, and a marker no live context holds (`Prover.resetRingLimits`). */
  async resetLimits(): Promise<void> {
    await this.takeLeftover();
    await this.write(this.dataKey, null);
  }

  /** The plan remembered for a circuit of `k`, where in force (the period, this browser version and device memory). */
  async plan(k: number, now: number, browser: string, deviceMemory: number | null): Promise<RingPlanMemo | null> {
    const p = (await this.read<Stored>(this.dataKey))?.plans?.[String(k)];
    if (!p || now >= p.until || p.browser !== browser || p.deviceMemory !== deviceMemory) return null;
    return p;
  }

  /** Remember what a circuit of `k` was found to need, for the period from `now` (merged into what is in force). */
  async setPlan(p: Omit<RingPlanMemo, "until" | "at">, now: number): Promise<RingPlanMemo> {
    const d = (await this.read<Stored>(this.dataKey)) ?? {};
    const old = d.plans?.[String(p.k)];
    const live = old && now < old.until && old.browser === p.browser && old.deviceMemory === p.deviceMemory ? old : null;
    const memo: RingPlanMemo = {
      ...p,
      totalBytes: p.totalBytes ?? live?.totalBytes ?? null,
      floorBytes: Math.max(p.floorBytes ?? 0, live?.floorBytes ?? 0) || null,
      at: now,
      until: now + RING_LIMIT_DAYS * DAY,
    };
    await this.write(this.dataKey, { ...d, plans: { ...(d.plans ?? {}), [String(p.k)]: memo } });
    return memo;
  }

  /** Record a refusal at growth that alone is not the origin's; returns how many of that plan (its rows and whole) the period holds, this one included. */
  async refusal(x: RingRefusal, now: number): Promise<number> {
    const d = (await this.read<Stored>(this.dataKey)) ?? {};
    const refusals = [...(d.refusals ?? []).filter((r) => now - r.at < RING_LIMIT_DAYS * DAY), x].slice(-8);
    await this.write(this.dataKey, { ...d, refusals });
    return refusals.filter((r) => r.maxN === x.maxN && r.footprintBytes === x.footprintBytes).length;
  }

  /** Record a leftover marker that could not have been cleared synchronously; returns how many at that size or below the period holds, this one included. */
  async leftover(x: RingLeftover, now: number): Promise<number> {
    const d = (await this.read<Stored>(this.dataKey)) ?? {};
    const leftovers = [...(d.leftovers ?? []).filter((l) => now - l.at < RING_LIMIT_DAYS * DAY), x].slice(-8);
    await this.write(this.dataKey, { ...d, leftovers });
    return leftovers.filter((l) => l.maxN <= x.maxN).length;
  }
}
