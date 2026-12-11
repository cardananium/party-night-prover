// The shared-memory MSM protocol, in one file because it has two halves.
//
// `pnp_webgpu::bridge` is the specification; this is its JavaScript
// transcription, and it is a separate module from both the loader and the GPU
// agent so that neither can drift from the other. A word index that disagrees
// across the two agents does not fail — it reads someone else's bytes as a
// scalar and produces a wrong proof.
//
//   word 0   state      IDLE | REQUEST | RUNNING | DONE | FAILED | TAKEN
//   word 1   sequence   incremented per request, so a stale wake is ignored
//   word 2   n          points in this request
//   word 3   caps       what the agent serves (`IDX_CAPS`, below)
//   word 4   lock       0 free, 1 held by the prover thread whose request is in
//                       flight — see below
//   word 5   jobs       1..4, with one shared base table
//   word 6   operation  MSM | REGISTER | RELEASE | TRIM
//   word 7   base ID    0 means inline bases; positive IDs never reused
//   word 8   status     -1 permanent loss, -2 transient refusal
//   word 9   offset     point offset inside the registered table
//   word 10  win done   sequence of the last window piece whose output is
//                       in the ring (protocol v3, below)
//   word 11  win fail   sequence of the last window piece whose readback
//                       failed (its status in word 8)
//   word 12.. payload   n*jobs*8 scalars, optionally n*24 bases
//   ...       result    jobs*36 words, or one ID for REGISTER
//
// The lock. The ring carries ONE request, and the threads build
// has N rayon workers each of which may reach `pnpw_gpu_msm` at the same time.
// Rather than N rings — and an agent that would have to pick which to serve —
// a requester takes word 4 with `Atomics.compareExchange(0 -> 1)` before it
// touches the payload, and releases it after the result has been copied OUT of
// the ring. Waiters park on `Atomics.wait(word 4, 1)` and are woken by
// `Atomics.notify` on release; every wake re-checks the word, because a wake
// is not a grant. The GPU agent never reads this word: with the lock held by
// exactly one requester, what the agent sees is the single-requester protocol
// it always served.
//
// Protocol v3: two window pieces in flight. A window request
// is answered with TAKEN once the agent has copied its inputs into the
// device's staging and submitted the piece — the ring is the requester's
// again while the device works, and the next piece goes up. The output
// lands later, in the region the piece's shape word 11 names (`windowSlots`:
// the module lays two output slots after the bands of a full piece and
// alternates them), and the agent then stores the piece's sequence in word
// 10 and notifies it; a failed readback stores the sequence in word 11 and
// its status in word 8 first. The requester holds the lock across the whole
// window, first submit to last wait, so no other request can take the ring
// while an output is still to land. The agent keeps at most two in flight
// and finishes them in order, so word 10 only grows.

export const IDX_STATE = 0;
export const IDX_SEQ = 1;
export const IDX_N = 2;
// Word 3 is the agent's capability word: written by the agent at attach,
// read by the requesters before they offer a request an agent of before
// did not serve. An agent of before leaves it 0 in a fresh ring — nothing
// beyond the ops it always served. Bit 0 (`CAP_NTT_MANY`):
// `OP_NTT_MANY`. Bits 8..15 (`CAP_WINDOW_PIECES_SHIFT`): how many window
// pieces the agent holds in flight at once (protocol v3: 2). In the ring,
// not the meter: every requester holds the ring, and not every host hands
// the agent and each prover worker one meter.
export const IDX_CAPS = 3;
/** The old name of word 3, which became `IDX_CAPS`. */
export const IDX_FLAGS = IDX_CAPS;
export const CAP_NTT_MANY = 1;
export const CAP_WINDOW_PIECES_SHIFT = 8, CAP_WINDOW_PIECES_MASK = 0xff00;
/** Window pieces the agent keeps in flight at once (protocol v3). */
export const WINDOW_PIECES = 2;

/** The agent's capability word in `ring` (a SharedArrayBuffer or its
 *  Int32Array): 0 without a ring, or from an agent of before. */
export function ringCaps(ring) {
  if (!ring) return 0;
  const r = ring instanceof Int32Array ? ring : new Int32Array(ring);
  return r.length > IDX_CAPS ? Atomics.load(r, IDX_CAPS) : 0;
}
export const IDX_LOCK = 4;
/** The lock's third value: a request was made and not answered, or the agent is gone (`abortRing`) — every later requester answers "timed out" at once and proves on the CPU. */
export const LOCK_POISONED = 2;
// Protocol v2: jobs, operation, registered base handle, status and range offset.
export const IDX_JOBS = 5, IDX_OP = 6, IDX_BASE_ID = 7, IDX_STATUS = 8, IDX_OFFSET = 9;
export const OP_MSM = 0, OP_REGISTER = 1, OP_RELEASE = 2, OP_TRIM = 3;
// OP_NTT: `n` elements of 8 words in the scalars slot, the root (8 words) at
// the bases slot's start, the transform written back over the elements.
// The offset word (9) carries the input twist's `lo` — 0 for none; else the
// twist's two tables, `(2^lo + 2^(log2 n − lo))` elements of 8 words
// (`pnp_webgpu::ntt::NttTwist`), follow the root, and the agent multiplies
// element `i` by entry `i & (2^lo − 1)` of the first and `i >> lo` of the
// second before transforming (the four-step transform's coset
// twist, twiddle and scale, off the host's multiplier).
export const OP_NTT = 4;
// OP_WINDOW: one numerator window for the device's program
// interpreter (`pnp_webgpu::window`). The payload from the header: the shape
// (16 words, `WindowShape::to_words`), the program (ops × 4 words, then the
// rotations), the constants (× 8), the locals (4 × rows × 8), the bands
// (bands × band_rows × 8), then the output (rows × 8), which the agent
// writes — after the bands, or where shape word 11 says (words from the
// shape's start; v3's two slots). `windowSlots` lays it out on both sides.
export const OP_WINDOW = 5;
// Protocol v3: the window pipeline's two words (above).
export const IDX_WIN_DONE = 10, IDX_WIN_FAIL = 11;
export const HEADER_WORDS = 12;
export const WINDOW_SHAPE_WORDS = 16;
// OP_NTT_MANY: `k` transforms of `n` elements in one request,
// every one on the same root, of the same size and with the same input
// twist — the columns of one class list. The header: word 2 `n` (a
// column's elements), word 5 `k` (the columns), word 9 the twist's `lo` (0
// for none). The payload (`nttManySlots`): the root (8 words), then the
// twist's two tables when `lo` is not 0, then the `k` columns of `n × 8`
// words one after the other, each transformed in place. The root and the
// twist come first so a column's offset does not depend on `k`. Never
// OP_NTT with `k` in word 5: an agent of before would transform the first
// column alone and answer DONE. An agent that does not serve this op
// answers FAILED (−2) as for any op it does not know; a loader offers it
// only to an agent that says it serves it (`IDX_CAPS`).
export const OP_NTT_MANY = 6;

/** Words of a transform's input twist of `n` elements split at `lo` (0: none):
 *  two tables, `2^lo` and `2^(log2 n − lo)` elements of 8 words. */
export function nttTwistWords(n, lo) {
  return lo ? ((1 << lo) + (1 << (31 - Math.clz32(n) - lo))) * 8 : 0;
}

/**
 * Where each region of an `OP_NTT_MANY` request of `k` transforms of `n`
 * elements with the twist split `lo` begins, in words from the ring's start:
 * the root, the twist's tables, the columns (column `j` at `elementsAt + j ×
 * slotWords`). `words` is the request's extent. Throws for a shape that is
 * not one: `n` a power of two of at least 2, `k` at least 1, `lo` at most
 * `log2 n`.
 */
export function nttManySlots(n, k, lo = 0) {
  const logN = 31 - Math.clz32(n);
  if (!Number.isSafeInteger(n) || n < 2 || n > 0x40000000 || 2 ** logN !== n || !Number.isSafeInteger(k) || k < 1 || !Number.isInteger(lo) || lo < 0 || lo > logN) {
    throw new RangeError("pnp: invalid transform batch shape");
  }
  const rootAt = HEADER_WORDS;
  const twistAt = rootAt + 8;
  const elementsAt = twistAt + nttTwistWords(n, lo);
  return { rootAt, twistAt, elementsAt, slotWords: n * 8, words: elementsAt + k * n * 8 };
}

/**
 * The most transforms of `n` elements with the twist split `lo` one
 * `OP_NTT_MANY` request carries on a ring of `ringWords` words: the ring's
 * own size — not a profile's, since a ring keeps its creation size when a
 * host's profile changes (a hidden extension page) — less the header, the
 * root and the twist. 0 where not even one fits; an invalid shape is 0.
 * On the product's ring (2^15 rows, two jobs: 1 310 804 words) that is
 * 19 / 9 / 4 twisted (`lo = ⌈log2 n / 2⌉`) and 20 / 10 / 5 plain at
 * 2^13 / 2^14 / 2^15. The batch's bytes are then at most the ring's less its
 * header — the agent's copy of a batch is bounded by the ring the host
 * created, as its copy of an MSM's inputs is.
 */
export function nttManyCapacity(ringWords, n, lo = 0) {
  let first;
  try { first = nttManySlots(n, 1, lo); } catch { return 0; }
  return Math.max(0, Math.floor((ringWords - first.elementsAt) / first.slotWords));
}

/**
 * Where each region of a window request begins, in words, from the ring's
 * start, for a shape given as its 16 words (`[ops, consts, rotations, bands,
 * band_rows, rows, ..., out]` — word 11 is the output's offset from the
 * shape's start, 0 for right after the bands). `words` is the request's
 * extent: through the output or the bands, whichever ends later.
 */
export function windowSlots(shape) {
  const [ops, consts, rotations, bands, bandRows, rows] = shape;
  const shapeAt = HEADER_WORDS;
  const progAt = shapeAt + WINDOW_SHAPE_WORDS;
  const constsAt = progAt + ops * 4 + rotations;
  const localsAt = constsAt + consts * 8;
  const bandsAt = localsAt + 4 * rows * 8;
  const bandsEnd = bandsAt + bands * bandRows * 8;
  const outAt = shape[11] ? shapeAt + shape[11] : bandsEnd;
  return { shapeAt, progAt, constsAt, localsAt, bandsAt, outAt, words: Math.max(bandsEnd, outAt + rows * 8) };
}

// The meter: a second, small SharedArrayBuffer beside the ring,
// counters only, so the ring's layout — the protocol — stays as it is. The
// requesters add the wall time they spend inside a request and count them;
// the agent adds the time it spends inside the device call. Whole
// milliseconds, so a proof's totals fit the words; each adder carries its
// fraction of a millisecond to its next addition, so a word is the sum of
// its spans and not of their roundings (a request of 0.6 ms a hundred
// times is 60, not 100). `gpuStats()` reads it.
export const METER_MSM_CALLS = 0, METER_MSM_MS = 1, METER_MSM_DEVICE_MS = 2;
export const METER_NTT_CALLS = 3, METER_NTT_MS = 4, METER_NTT_DEVICE_MS = 5, METER_NTT_BUSY = 6, METER_NTT_REFUSED = 7;
// The numerator windows (`OP_WINDOW`): requests (one per piece of a window),
// the threads' time around them, the agent's inside the device, refusals
// (a shape past the ring), and the bytes copied into the ring.
export const METER_WIN_CALLS = 8, METER_WIN_MS = 9, METER_WIN_DEVICE_MS = 10, METER_WIN_REFUSED = 11, METER_WIN_MIB = 12;
// Inside the agent's window calls (`Agent.window_submit` / `window_finish`'s
// phases): the raw copies ring → staging and result → ring, the uploads to
// the queue with the encoder, the `submit` and `map_async` calls (Dawn's
// upload), and the device's time from the submit to the readback's mapping
// — overlapped by the next piece's copies and uploads (v3), so it is not
// the agent's time: METER_WIN_DEVICE_MS is the agent at work (copies,
// uploads, submit, copy out), METER_WIN_WAIT_MS the device.
export const METER_WIN_COPY_MS = 13, METER_WIN_UPLOAD_MS = 14, METER_WIN_SUBMIT_MS = 15, METER_WIN_WAIT_MS = 16;
// Inside the agent's MSM calls (`Agent.msm_phases`), summed over
// the request's submissions: the scalars' upload with the encoder (and the
// wait for the submission lock), the `submit` and `map_async` calls, the
// device from the submit to the readback's mapping, the copy out of the
// mapped result, and the Horner tail in the agent's wasm. What is left of
// METER_MSM_DEVICE_MS is the call's own crossing (wasm-bindgen's copies of
// the scalars into the agent's memory, the result's words back).
export const METER_MSM_ENCODE_MS = 17, METER_MSM_SUBMIT_MS = 18, METER_MSM_WAIT_MS = 19, METER_MSM_READ_MS = 20, METER_MSM_COMBINE_MS = 21, METER_MSM_SUBMISSIONS = 22;
// A window's tail, on the requesting thread: from its last piece's submit
// returning (the agent holds every input) to its final wait returning, and
// that final wait alone. Read with leaving off: there the tail is what
// leaving the last pieces with the device (`pnpw_gpu_window_leave`) would
// hide behind the next window's bands. With leaving on the final wait comes
// at the window's collect, so the tail spans the gap — the next window's
// bands, or for a class's last window the next class's first transform (up
// to its first request of the ring when it is the device's) — and is not a
// hidden time.
export const METER_WIN_TAIL_MS = 23, METER_WIN_LAST_MS = 24;
// The requesting threads' own copies through the ring, by kind: module
// memory into the ring at a submit (the MSM's scalars and bases, the
// transform's elements, root and twist, a window piece's shape, program,
// constants, locals and bands) and the answer out of it at the wait. Each
// copy lies inside its call's span of METER_*_MS, but the sums need not:
// those round each call, these carry each thread's fractions of a
// millisecond to its next copy (across a reset of the meter too, under a
// millisecond a thread and import). The agent's copies are its own words.
export const METER_MSM_RING_IN_MS = 25, METER_MSM_RING_OUT_MS = 26;
export const METER_NTT_RING_IN_MS = 27, METER_NTT_RING_OUT_MS = 28;
export const METER_WIN_RING_IN_MS = 29, METER_WIN_RING_OUT_MS = 30;
// A window piece's two waits on the requesting thread, their fractions
// carried: at its submit, from the request's post to the agent's TAKEN (the
// agent copies the piece out of the ring, uploads it and submits it; the
// ring is busy, so the thread cannot lay the next piece into it meanwhile),
// and at its wait, blocked until the piece's output is in the ring. More pieces left
// with the agent at once can hide the second and nothing of the first.
export const METER_WIN_TAKE_MS = 31, METER_WIN_LANDED_MS = 32;
// Transforms the agent served inside `OP_NTT_MANY` requests (a request of
// `k` adds `k`): METER_NTT_CALLS counts requests, so a per-transform figure
// divides by this plus the single requests, not by the calls.
export const METER_NTT_MANY_COLS = 33;
export const METER_WORDS = 34;

/** A fresh meter, or null where there is no SharedArrayBuffer. */
export function makeMeter() {
  return typeof SharedArrayBuffer === "undefined" ? null : new SharedArrayBuffer(METER_WORDS * 4);
}

/** The meter's counters by name. */
export function readMeter(meter) {
  const m = new Int32Array(meter);
  return {
    msmCalls: m[METER_MSM_CALLS], msmMs: m[METER_MSM_MS], msmDeviceMs: m[METER_MSM_DEVICE_MS],
    msmEncodeMs: m[METER_MSM_ENCODE_MS], msmSubmitMs: m[METER_MSM_SUBMIT_MS], msmWaitMs: m[METER_MSM_WAIT_MS],
    msmReadMs: m[METER_MSM_READ_MS], msmCombineMs: m[METER_MSM_COMBINE_MS], msmSubmissions: m[METER_MSM_SUBMISSIONS],
    nttCalls: m[METER_NTT_CALLS], nttMs: m[METER_NTT_MS], nttDeviceMs: m[METER_NTT_DEVICE_MS],
    nttBusy: m[METER_NTT_BUSY], nttRefused: m[METER_NTT_REFUSED],
    winCalls: m[METER_WIN_CALLS], winMs: m[METER_WIN_MS], winDeviceMs: m[METER_WIN_DEVICE_MS],
    winRefused: m[METER_WIN_REFUSED], winMiB: m[METER_WIN_MIB],
    winCopyMs: m[METER_WIN_COPY_MS], winUploadMs: m[METER_WIN_UPLOAD_MS], winSubmitMs: m[METER_WIN_SUBMIT_MS], winWaitMs: m[METER_WIN_WAIT_MS],
    winTailMs: m[METER_WIN_TAIL_MS], winLastMs: m[METER_WIN_LAST_MS],
    msmRingInMs: m[METER_MSM_RING_IN_MS], msmRingOutMs: m[METER_MSM_RING_OUT_MS],
    nttRingInMs: m[METER_NTT_RING_IN_MS], nttRingOutMs: m[METER_NTT_RING_OUT_MS],
    winRingInMs: m[METER_WIN_RING_IN_MS], winRingOutMs: m[METER_WIN_RING_OUT_MS],
    winTakeMs: m[METER_WIN_TAKE_MS], winLandedMs: m[METER_WIN_LANDED_MS],
    nttManyCols: m[METER_NTT_MANY_COLS] ?? 0,
  };
}

export const SCALAR_WORDS = 8;
export const BASE_WORDS = 24;
export const RESULT_WORDS = 36;

// TAKEN (v3): a window piece's inputs are in the device's staging and the
// piece submitted; its output is still to land (`IDX_WIN_DONE`).
export const IDLE = 0, REQUEST = 1, RUNNING = 2, DONE = 3, FAILED = 4, TAKEN = 5;

/** Where each region of a request for `n` points begins, in words. */
export function slots(n, jobs = 1, includeBases = true) {
  if (!Number.isSafeInteger(n) || n < 0 || n > 0x7fffffff || !Number.isInteger(jobs) || jobs < 1 || jobs > 4) throw new RangeError("pnp: invalid ring shape");
  const scalarsAt = HEADER_WORDS;
  const basesAt = scalarsAt + n * jobs * SCALAR_WORDS;
  const resultAt = basesAt + (includeBases ? n * BASE_WORDS : 0);
  return { scalarsAt, basesAt, resultAt, words: resultAt + jobs * RESULT_WORDS };
}

/**
 * Bytes a ring needs to carry any MSM up to `maxN` points.
 *
 * Sized once, up front, because `SharedArrayBuffer` cannot grow — and because
 * the alternative, reallocating between requests, would hand the two agents
 * different buffers with no protocol for saying so.
 */
export function ringBytes(maxN, maxJobs = 4) {
  return slots(maxN, maxJobs).words * 4;
}

/** A ring for MSMs up to `maxN` points. Throws where SAB is unavailable, which
 *  is the honest failure: without cross-origin isolation there is no bridge. */
export function makeRing(maxN, maxJobs = 4) {
  if (typeof SharedArrayBuffer === "undefined") {
    throw new Error(
      "pnp: no SharedArrayBuffer — the page is not cross-origin isolated, " +
        "so the GPU bridge cannot exist here. Serve with COOP/COEP.",
    );
  }
  return new SharedArrayBuffer(ringBytes(maxN, maxJobs));
}

/**
 * The agent is gone (its worker ended, its device lost): answer whatever the
 * ring's requesters wait on as a permanent loss, so none waits out its
 * timeout. A request in flight (REQUEST or RUNNING) is answered FAILED with
 * status −1 (UNAVAILABLE: the bridge is given up for the instance and the
 * proof goes on on the CPU, the same bytes); a window piece submitted whose
 * output has not come back is answered through its failure word. The agent never writes
 * this ring again (it is gone), so nothing it could still write is read as
 * an answer; a ring whose agent is alive is not one to abort. Returns
 * whether a request was waiting.
 */
export function abortRing(ring) {
  if (!ring) return false;
  const i32 = ring instanceof Int32Array ? ring : new Int32Array(ring);
  const state = Atomics.load(i32, IDX_STATE);
  Atomics.store(i32, IDX_STATUS, -1);
  // Every window piece submitted so far: failed (its requester waits on IDX_WIN_DONE).
  Atomics.store(i32, IDX_WIN_FAIL, Atomics.load(i32, IDX_SEQ));
  Atomics.store(i32, IDX_WIN_DONE, Atomics.load(i32, IDX_SEQ));
  const waiting = state === REQUEST || state === RUNNING || state === TAKEN;
  if (state === REQUEST || state === RUNNING) Atomics.store(i32, IDX_STATE, FAILED);
  // Poisoned for good: a requester parked on the lock, or one to come, answers at once instead of asking an agent that is gone.
  Atomics.store(i32, IDX_LOCK, LOCK_POISONED);
  Atomics.notify(i32, IDX_STATE);
  Atomics.notify(i32, IDX_WIN_DONE);
  Atomics.notify(i32, IDX_LOCK);
  return waiting;
}
