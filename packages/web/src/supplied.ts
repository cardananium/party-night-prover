// What a transaction's supplied keys ask of the page before anything is
// proved: the circuits' sizes, read from the prover keys' own headers, and
// the GPU ring the largest of them needs.
//
// The ring is made on the page, before the worker or any key exists, and
// the bridge refuses a paged block the ring cannot hold: the block's MSM
// goes to blst and a transform to the pool. A ring sized for the deployed
// keys (k ≤ 15, 2^15 rows, ~5 MiB) answered 8 of 31 MSMs and none of 264
// transforms of a k=20 contract call; one sized for its block answered all
// of them, 36 s against 91 s. So the page sizes the ring from what is
// proved: the deployed keys' size at create, a larger circuit's block when
// a transaction (or `prepareKeys`) brings one.
import { executionProfile, pagedMaxPages, pagedMsmBlockRows } from "@cardananium/prover-core";
import type { BrowserProbe, ExecutionProfile, ExecutionProfileOptions } from "@cardananium/prover-core";
import { sha256Hex } from "@cardananium/prover-core/sha256";
import type { ProvingKeyMaterial, SuppliedKeys } from "@cardananium/prover-core/tx";

const TAG = "midnight:prover-key[";

/** Supplied keys whose proving key has at least this many bytes go to the pool by default (`unstable.suppliedKeyBlobMinBytes`): 16 MiB, a ZKIR 3 key of about k=14 (~900 B a row). */
export const SUPPLIED_BLOB_MIN_BYTES = 16 << 20;

/**
 * The SCALE compact length at `at`: `[value, width]`, or null where the
 * bytes end first. The one-, two- and four-byte forms carry the value in
 * their upper 30 bits; the big-integer form (a body of 2^30 bytes or more:
 * a k=21 key is 1.8 GB) is a byte `3 | (m - 4) << 2` and `m` little-endian
 * bytes. Lengths past 2^53 are not a key's and give null.
 */
export function compactLength(bytes: Uint8Array, at: number): [number, number] | null {
  if (at >= bytes.length) return null;
  const first = bytes[at]!;
  const mode = first & 3;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (mode === 0) return [first >> 2, 1];
  if (mode === 1) return at + 2 <= bytes.length ? [view.getUint16(at, true) >> 2, 2] : null;
  if (mode === 2) return at + 4 <= bytes.length ? [view.getUint32(at, true) >>> 2, 4] : null;
  const m = (first >> 2) + 4;
  if (m > 7 || at + 1 + m > bytes.length) return null;
  let value = 0;
  for (let i = m - 1; i >= 0; i--) value = value * 256 + bytes[at + 1 + i]!;
  return [value, 1 + m];
}

/** The circuit sizes the module proves (the 0.8 line's key prefix takes 3..=25). */
export const K_MIN = 3;
export const K_MAX = 25;

/** The first `want` bytes of a gzip stream whose first bytes are `gz`, or null where the host has no `DecompressionStream` or the stream gives nothing within `timeoutMs`. */
async function inflatePrefix(gz: Uint8Array, want: number, timeoutMs = 2000): Promise<Uint8Array | null> {
  const DS = (globalThis as { DecompressionStream?: new (format: string) => TransformStream<Uint8Array, Uint8Array> }).DecompressionStream;
  if (!DS) return null;
  const ds = new DS("gzip");
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();
  // The prefix only, and the writer never closed: a truncated stream errors
  // at its end, after the bytes wanted have come out.
  writer.write(gz.subarray(0, Math.min(gz.length, 1 << 20))).catch(() => {});
  let out = new Uint8Array(0);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), timeoutMs); });
  try {
    while (out.length < want) {
      const r = await Promise.race([reader.read(), late]);
      if (!r || r.done) break;
      const next = new Uint8Array(out.length + r.value.length);
      next.set(out);
      next.set(r.value, out.length);
      out = next;
    }
  } catch {
    // a stream cut short before `want` bytes: whatever came out is all there is
  } finally {
    clearTimeout(timer);
    reader.cancel().catch(() => {});
    writer.abort().catch(() => {});
  }
  return out.length >= want ? out.subarray(0, want) : null;
}

/**
 * The circuit size `k` of a `.prover` from its first bytes, without the
 * module: `midnight:prover-key[vN](<ir tag>):`, a SCALE compact length,
 * then the key. A ZKIR 3 key (`ir-source[v3-generic]`) is stored raw and
 * begins with `k`; a ZKIR 2 key is gzip: the retained line's inflates to
 * `[max_bit_len = 8][k]`, the current one's to `[k]`. Null for anything else
 * (another framing, a host without `DecompressionStream`): the size is then
 * the module's to find, and the ring is not grown for it.
 */
export async function proverKeyK(bytes: Uint8Array): Promise<number | null> {
  if (!(bytes instanceof Uint8Array) || bytes.length < TAG.length + 8) return null;
  const head = new TextDecoder("latin1").decode(bytes.subarray(0, Math.min(bytes.length, 256)));
  if (!head.startsWith(TAG)) return null;
  const end = head.indexOf("):");
  if (end < 0) return null;
  const inner = head.slice(head.indexOf("(") + 1, end);
  const len = compactLength(bytes, end + 2);
  if (!len) return null;
  const body = bytes.subarray(end + 2 + len[1]);
  const valid = (k: number | undefined) => (Number.isInteger(k) && k! >= K_MIN && k! <= K_MAX ? k! : null);
  if (inner === "ir-source[v3-generic]") return valid(body[0]);
  if (body[0] !== 0x1f || body[1] !== 0x8b) return null;
  const inflated = await inflatePrefix(body, 2);
  if (!inflated) return null;
  return valid(inflated[0] === 8 ? inflated[1] : inflated[0]);
}

/** Each supplied location's `k` (`proverKeyK`; null where its key does not say) and the largest. */
export async function suppliedSizes(keys: SuppliedKeys | undefined): Promise<{ ks: Record<string, number | null>; kMax: number | null }> {
  const ks: Record<string, number | null> = {};
  let kMax: number | null = null;
  for (const [location, m] of Object.entries(keys ?? {})) {
    const k = m?.proverKey instanceof Uint8Array ? await proverKeyK(m.proverKey) : null;
    ks[location] = k;
    if (k !== null && (kMax === null || k > kMax)) kMax = k;
  }
  return { ks, kMax };
}

/** The result of `ringFor`: the profile of a ring that holds the block, or none, with the reason where a ring was needed and is refused. */
export interface RingChoice {
  profile: ExecutionProfile | null;
  /** Why a larger ring is not made; null where none is needed or it is made. */
  reason: string | null;
  /** The prover's whole footprint with the grown ring: the module's maximum memory, the ring, the agent's copy, the GPU memory budget and the base cache, and the reserve under a pinned `memoryBudgetBytes`. */
  footprintBytes: number | null;
}

const MiB = 1048576;
const mib = (b: number) => `${(b / MiB).toFixed(0)} MiB`;

/**
 * The execution profile whose ring holds the paged MSM block of a `2^k`
 * circuit at the memory budget `budgetBytes` (`pagedMsmBlockRows`, the
 * block the plan uses). It returns no profile in two cases: the profile
 * that `options` gives already holds the block (`reason` null), or a larger
 * ring does not fit (`reason` gives the cause).
 *
 * The ring and the agent's copy of its inputs live outside the module. The
 * agent's GPU memory budget covers one block: 256 B a point, and never
 * under the default. A `gpuMemoryBytes` the page pinned is kept as it is.
 * The prover then holds, in all, the module's maximum memory
 * (`maxMemoryBytes`, its `maxPages`) beside them. That whole must fit:
 *
 * - `options.memoryBudgetBytes`, where the page pinned it, with the
 *   profile's reserve. It is a bound and is never grown.
 * - Otherwise a tab's share of `navigator.deviceMemory`: a quarter, the
 *   share `autoBudget` gives the memory budget. The profile's budget grows
 *   by exactly the growth of the ring, of the copy and of the GPU memory
 *   budget (the reference extension's rule), and the prover's share is
 *   unchanged.
 * - A browser that does not report its memory (Safari, Firefox) gets a ring
 *   of at most `unknownMaxRows` rows (2^19), with no share to check
 *   against. The ring's canary (`Prover`) guards it, and a page that knows
 *   the device's memory pins `memoryBudgetBytes`.
 */
export function ringFor(browser: BrowserProbe, options: ExecutionProfileOptions, k: number, budgetBytes: number, maxMemoryBytes: number, deviceMemoryGiB: number | null = browser.device_memory_gib, unknownMaxRows = UNKNOWN_MEMORY_MAX_ROWS): RingChoice {
  const base = executionProfile(browser, options);
  const msmBlockRows = pagedMsmBlockRows({ k, budgetBytes: Math.max(0, Math.floor(budgetBytes)) });
  if (msmBlockRows <= base.maxN) return { profile: null, reason: null, footprintBytes: null };
  // A GPU budget the page pinned is kept as it is; one that does not hold a block's points gets no ring for that block.
  if (options.gpuMemoryBytes !== undefined && options.gpuMemoryBytes < msmBlockRows * 256) {
    return { profile: null, reason: `the pinned GPU budget (${mib(options.gpuMemoryBytes)}) does not hold a block of ${msmBlockRows} rows (${mib(msmBlockRows * 256)})`, footprintBytes: null };
  }
  const gpuMemoryBytes = options.gpuMemoryBytes ?? Math.max(base.gpuMemoryBytes, msmBlockRows * 256);
  const outside = (p: ExecutionProfile) => p.ringBytes + p.agentInputBytes + p.gpuMemoryBytes + p.baseCacheBytes;
  if (options.memoryBudgetBytes !== undefined) {
    let p: ExecutionProfile;
    try {
      p = executionProfile(browser, { ...options, msmBlockRows, gpuMemoryBytes, baseCacheBytes: base.baseCacheBytes });
    } catch (err) {
      return { profile: null, reason: `the pinned memory budget (${mib(options.memoryBudgetBytes)}) leaves the prover too little beside a ring of ${msmBlockRows} rows (${String((err as Error)?.message ?? err)})`, footprintBytes: null };
    }
    const footprint = maxMemoryBytes + p.reserveBytes + outside(p);
    if (footprint > options.memoryBudgetBytes) {
      return { profile: null, reason: `the pinned memory budget (${mib(options.memoryBudgetBytes)}) does not hold the module's maximum memory (${mib(maxMemoryBytes)}), the reserve (${mib(p.reserveBytes)}) and a ring for k=${k} with the agent's copy and GPU budget (${mib(outside(p))}): ${mib(footprint)}`, footprintBytes: footprint };
    }
    return { profile: p, reason: null, footprintBytes: footprint };
  }
  const probe = executionProfile(browser, { ...options, msmBlockRows, memoryBudgetBytes: 0xffffffff });
  const memoryBudgetBytes = base.memoryBudgetBytes
    + (probe.ringBytes + probe.agentInputBytes) - (base.ringBytes + base.agentInputBytes)
    + (gpuMemoryBytes - base.gpuMemoryBytes);
  const p = executionProfile(browser, { ...options, msmBlockRows, memoryBudgetBytes, gpuMemoryBytes, baseCacheBytes: base.baseCacheBytes });
  const footprint = maxMemoryBytes + outside(p);
  if (typeof deviceMemoryGiB !== "number" || !(deviceMemoryGiB > 0)) {
    if (msmBlockRows <= unknownMaxRows) return { profile: p, reason: null, footprintBytes: footprint };
    return { profile: null, reason: `the browser does not say the device's memory (navigator.deviceMemory): no ring above ${unknownMaxRows} rows without a pinned profile.memoryBudgetBytes, and a ring of ${msmBlockRows} rows for k=${k} brings the prover to ${mib(footprint)}`, footprintBytes: footprint };
  }
  const deviceBytes = Math.floor((deviceMemoryGiB * 1073741824) / 4);
  if (footprint > deviceBytes) {
    return { profile: null, reason: `a ring for k=${k} brings the prover to ${mib(footprint)} (the module's maximum memory ${mib(maxMemoryBytes)}, the ring, the agent's copy and GPU budget ${mib(outside(p))}), past a tab's share of the device's ${deviceMemoryGiB} GiB (${mib(deviceBytes)})`, footprintBytes: footprint };
  }
  return { profile: p, reason: null, footprintBytes: footprint };
}

/** The largest ring a browser that does not say its memory grows to (the canary its guard): 2^19 rows. */
export const UNKNOWN_MEMORY_MAX_ROWS = 1 << 19;

/** One rung of the ring's ladder: the result of `ringFor` at a memory budget (`totalBytes`), with the module's maximum memory there (`maxPages`). */
export interface RingRung extends RingChoice {
  totalBytes: number;
  maxPages: number;
  /**
   * Which plan the rung is.
   *
   * - 0: the full plan, the circuit's block at the memory budget given at
   *   create.
   * - 1: the same block at a smaller memory budget. For k ≤ 19 it is the
   *   largest one the device holds, found by its canaries.
   * - 2: half the block, at the largest memory budget whose block that is.
   *   For k ≥ 20 the block is set by the memory budget, not by the circuit,
   *   and this plan is tried straight after the full plan.
   */
  step: number;
}

/**
 * The plans the ring of a `2^k` circuit may grow to.
 *
 * - The full plan: the block the circuit needs at the memory budget given
 *   at create (`totalBytes`, with the module's maximum memory `maxPages`).
 *   It is exactly that block, never more.
 * - Where the device cannot hold the full plan and k ≤ 19: the same block
 *   at a smaller memory budget. For these sizes the block is the whole
 *   circuit. Any memory budget between the full plan's and the least whose
 *   block still holds the circuit is a candidate (`search`). The page looks
 *   for the largest one the device holds: more of the proof stays in
 *   memory, and less scratch goes to disk. Each candidate has the maximum
 *   memory that its memory budget gives, never above a pinned one
 *   (`rungAt`).
 * - Where the device cannot hold the full plan and k ≥ 20: half the block,
 *   straight after the full plan, at the largest memory budget whose block
 *   that is (`fallback`: 2^19 rows at 319 MiB). For these sizes the 2^20
 *   block is set by the memory budget, not by the circuit. Plans of 2^20
 *   rows at 512 or 320 MiB are not tried: measured in Chrome, they read the
 *   same scratch from disk as half the block, took the same time and held
 *   more memory.
 * - A circuit whose block the ring made at create holds needs no plan
 *   (`holds`).
 *
 * Each plan is the result of `ringFor` at its memory budget. It is refused,
 * with its reason, where it does not fit a pinned `memoryBudgetBytes`, a
 * tab's share of the device's memory, or 2^19 rows where the browser does
 * not report the device's memory.
 */
export function ringLadder(browser: BrowserProbe, options: ExecutionProfileOptions, k: number, totalBytes: number, maxPages: number, threads: number, pinnedMaxPages: boolean, deviceMemoryGiB: number | null = browser.device_memory_gib): { holds: boolean; rungs: RingRung[]; search: { maxN: number; lowBytes: number; highBytes: number } | null; fallback: RingRung | null } {
  const base = executionProfile(browser, options);
  const block = pagedMsmBlockRows({ k, budgetBytes: Math.max(0, Math.floor(totalBytes)) });
  if (block <= base.maxN) return { holds: true, rungs: [], search: null, fallback: null };
  const full: RingRung = { ...ringFor(browser, options, k, totalBytes, maxPages * 65536, deviceMemoryGiB), totalBytes, maxPages, step: 0 };
  // The same block on less (k ≤ 19, whose block is the whole circuit): down to the least memory budget whose block still holds it.
  const least = smallestBudgetForBlock(k, block, totalBytes);
  // k ≥ 20: half the block at once, at the largest memory budget whose block it is — no 2^20 plans on less memory between
  // (measured in Chrome: the same scratch on disk and the same time as half the block, more memory, more canaries).
  const half = k >= 20 && block / 2 > base.maxN ? budgetForBlock(k, block / 2, least ?? totalBytes) : null;
  const fallback = half !== null && half < (least ?? totalBytes) ? rungAt(browser, options, k, half, threads, pinnedMaxPages ? maxPages : null, 2, deviceMemoryGiB) : null;
  const search = k <= 19 && least !== null && least < totalBytes ? { maxN: block, lowBytes: least, highBytes: totalBytes } : null;
  return { holds: false, rungs: fallback ? [full, fallback] : [full], search, fallback };
}

/**
 * The memory budgets the page tries for a circuit's block, from below
 * `aboveBytes` (not included) down to `lowBytes` (included), largest first:
 * halving, in whole MiB, then the least. The canaries look for the largest
 * one the device holds by bisection, the largest first, with a few canaries
 * per growth.
 */
export function memoryBudgetGrid(aboveBytes: number, lowBytes: number): number[] {
  const grid: number[] = [];
  for (let t = Math.floor(aboveBytes / 2 / MiB) * MiB; t > lowBytes; t = Math.floor(t / 2 / MiB) * MiB) grid.push(t);
  if (lowBytes < aboveBytes) grid.push(lowBytes);
  return grid;
}

/** The plan of a `2^k` circuit at `totalBytes`: the result of `ringFor` there, with the module's maximum memory that this memory budget gives (never above `maxPagesCap`). */
export function rungAt(browser: BrowserProbe, options: ExecutionProfileOptions, k: number, totalBytes: number, threads: number, maxPagesCap: number | null, step: number, deviceMemoryGiB: number | null = browser.device_memory_gib): RingRung {
  const computed = pagedMaxPages({ budgetBytes: totalBytes, threads: Math.max(1, threads) });
  const maxPages = maxPagesCap !== null ? Math.min(maxPagesCap, computed) : computed;
  return { ...ringFor(browser, options, k, totalBytes, maxPages * 65536, deviceMemoryGiB), totalBytes, maxPages, step };
}

/** The largest memory budget, in whole MiB and at most `upperBytes`, whose paged block for a `2^k` circuit is at most `rows` rows; null under 16 MiB. */
export function budgetForBlock(k: number, rows: number, upperBytes: number): number | null {
  let lo = 16, hi = Math.floor(upperBytes / MiB);
  if (hi < lo || pagedMsmBlockRows({ k, budgetBytes: lo * MiB }) > rows) return null;
  // The block only grows with the memory budget: the last MiB at which it is still `rows` or fewer.
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (pagedMsmBlockRows({ k, budgetBytes: mid * MiB }) <= rows) lo = mid;
    else hi = mid - 1;
  }
  return lo * MiB;
}

/** The smallest memory budget, in whole MiB and at most `upperBytes`, whose paged block for a `2^k` circuit is at least `rows` rows; null where none is. */
export function smallestBudgetForBlock(k: number, rows: number, upperBytes: number): number | null {
  let lo = 16, hi = Math.floor(upperBytes / MiB);
  if (hi < lo || pagedMsmBlockRows({ k, budgetBytes: hi * MiB }) < rows) return null;
  // The block only grows with the memory budget: the first MiB at which it reaches `rows`.
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (pagedMsmBlockRows({ k, budgetBytes: mid * MiB }) >= rows) hi = mid;
    else lo = mid + 1;
  }
  return lo * MiB;
}

/** Whether a ring of `maxN` rows holds the paged MSM block of a `2^k` circuit at `budgetBytes`. */
export function ringHolds(maxN: number, k: number, budgetBytes: number): boolean {
  return pagedMsmBlockRows({ k, budgetBytes: Math.max(0, Math.floor(budgetBytes)) }) <= maxN;
}

/** Whether a supplied location's key goes to the pool. It does when the location is not a built-in one (the module refuses those, and its error names the location), every part is non-empty bytes, and the proving key has at least `minBytes` bytes. */
export function poolable(location: string, m: ProvingKeyMaterial | undefined, minBytes: number): m is ProvingKeyMaterial {
  return !location.startsWith("midnight/") && minBytes >= 0 && !!m
    && [m.proverKey, m.verifierKey, m.irSource].every((p) => p instanceof Uint8Array && p.length > 0)
    && m.proverKey.length >= minBytes;
}

/** SHA-256 hex of `bytes`: WebCrypto's where the host has it (a copy of the bytes, briefly), else the core's own. */
export async function sha256Of(bytes: Uint8Array): Promise<string> {
  const subtle = (globalThis as { crypto?: Crypto }).crypto?.subtle;
  if (subtle) {
    try {
      const d = new Uint8Array(await subtle.digest("SHA-256", bytes as unknown as BufferSource));
      return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
    } catch {
      // a view over shared memory, which WebCrypto refuses: hashed below
    }
  }
  return sha256Hex(bytes);
}

/** The three parts' SHA-256, prover key, verifier key, IR: what names a supplied key's blobs in the pool. */
export async function partsSha256(m: ProvingKeyMaterial): Promise<[string, string, string]> {
  return [await sha256Of(m.proverKey), await sha256Of(m.verifierKey), await sha256Of(m.irSource)];
}
