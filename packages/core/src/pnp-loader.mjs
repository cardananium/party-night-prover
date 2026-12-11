import { MANIFESTS, NETWORKS, PnpArtefactError, manifestFor, manifestEntry, manifestKey, manifestSrs, deployedSet } from "./manifests.mjs";
export { MANIFESTS, NETWORKS, PnpArtefactError, manifestFor, manifestEntry, manifestKey, manifestSrs, deployedSet } from "./manifests.mjs";
import { Sha256, sha256Hex } from "./sha256.mjs";
export { Sha256, sha256Hex } from "./sha256.mjs";
// The host-agnostic loader for the prover module.
//
// Nothing in here is specific to a browser, to Node, or to an extension. It
// uses `WebAssembly`, `TextDecoder` and a `store` object you pass in. That is
// deliberate and it is load-bearing: the same file is the one running under
// Node in the byte-identity gate and the one running inside the MV3 offscreen
// document's dedicated worker, so a divergence between those two runs is a
// divergence in the TARGET and not in two different pieces of glue.
//
// No wasm-bindgen. MV3 forbids remote code and reviews every byte of an
// extension bundle; a loader that is one file of plain ES modules is a loader
// that can be read.

import {
  IDX_STATE, IDX_SEQ, IDX_N, IDX_LOCK, RESULT_WORDS, IDX_JOBS, IDX_OP, IDX_BASE_ID, IDX_STATUS, IDX_OFFSET, OP_MSM, OP_REGISTER, OP_RELEASE, OP_TRIM,
  REQUEST, DONE, FAILED, TAKEN, IDX_WIN_DONE, IDX_WIN_FAIL, HEADER_WORDS, slots, ringBytes as ringBytesFor, OP_NTT, OP_WINDOW, windowSlots, WINDOW_SHAPE_WORDS,
  METER_WIN_CALLS, METER_WIN_MS, METER_WIN_REFUSED, METER_WIN_MIB, METER_WIN_TAIL_MS, METER_WIN_LAST_MS,
  METER_MSM_CALLS, METER_MSM_MS, METER_NTT_CALLS, METER_NTT_MS, METER_NTT_BUSY, METER_NTT_REFUSED, readMeter,
  METER_MSM_RING_IN_MS, METER_MSM_RING_OUT_MS, METER_NTT_RING_IN_MS, METER_NTT_RING_OUT_MS, METER_WIN_RING_IN_MS, METER_WIN_RING_OUT_MS,
  METER_WIN_TAKE_MS, METER_WIN_LANDED_MS,
  OP_NTT_MANY, nttManySlots, nttManyCapacity, IDX_CAPS, CAP_NTT_MANY, LOCK_POISONED,
} from "./pnp-ring.mjs";

const PAGE = 65536;

// -- threads -----------------------------------------------------------------
//
// The threads build of the module (`./scripts/build-wasm.sh threads`) IMPORTS its
// memory, shared, so that N Web Workers can instantiate the same module on the
// same buffer and run rayon's main loop on it. Instances share memory and
// nothing else: each has its own `__stack_pointer` and `__tls_base`, both
// initialised for the FIRST instance, so a worker is handed a stack and a TLS
// block of its own before its first call — see `runThread`.
//
// A worker's shadow stack. The module's own is 1 MiB (the linker default) and
// the prover fits in it, so 2 MiB is headroom, not a measurement. Allocated
// from the module's allocator (`pnpw_alloc`) so it is counted and out of the
// way, and never freed: a worker lives as long as the instance.
const THREAD_STACK_BYTES = 2 << 20;
// Shared memory needs a maximum (it is reserved, not committed). 2 GiB: k=13
// peaks near 100 MiB, and the point of a maximum memory that is not 4 GiB is that a
// browser can be refused a 4 GiB reservation and not a 2 GiB one.
const DEFAULT_MAX_PAGES = 32768;
// What an imported memory is given to start with when the module's own
// minimum cannot be read from its bytes. It used to be 256 pages (16 MiB) on
// the belief that "the rest grows on demand" — but the allocator never hands
// out the initial region beyond the module's data: Rust's dlmalloc on wasm32
// takes memory only from `memory.grow`, so every page an imported memory
// starts with above the module's declared minimum is dead (measured
// the k=13 proof ends at 849 pages from an initial 22, at 1083
// from an initial 256 — 234 pages, 14.6 MiB, never touched). So the default
// is the minimum the module's import declares (`importedMemoryMin`), and
// this constant is only the fallback for bytes that cannot be parsed.
const DEFAULT_INITIAL_PAGES = 256;
// The pool `executionProfile` picks when the caller names no `threads`. A
// POLICY, not the hardware's limit. Scaling of a k=13 proof in Node at
// 1/2/4/8/12 threads: 1.00 / 1.64 / 2.31 / 2.86 / 3.07× (a transaction at
// 1→4 threads: 3.35×).
//
// Interactive: `min(hc, max(8, hc − 4), 12)` — eight on every machine of up
// to twelve logical cores (a phone's 6–8 clamps itself), and above that all
// but four of them, up to twelve. Measured in Chrome on a 16-core laptop
// (12 performance + 4 efficiency cores), paged prover with the GPU, medians:
//
//   threads    k=13      k=15      k=22
//      4      651 ms   1499 ms   107.5 s
//      8      622 ms   1113 ms    85.7 s
//     12      618 ms   1078 ms    79.1 s
//     16      658 ms   1213 ms      —
//
// Twelve is the best there and all sixteen are worse than eight: the pool
// should stay off the efficiency cores, and a browser does not say which
// cores those are — leaving four out is the rule that is right on that
// machine and changes nothing below fourteen cores. One machine: an x86
// with SMT has not been measured, and a host that knows better passes
// `threads`. A worker costs its stack and TLS (2 MiB and up).
const THREADS_FLOOR_INTERACTIVE = 8;
const THREADS_CAP_INTERACTIVE = 12;
const THREADS_SPARE_INTERACTIVE = 4;
const THREADS_CAP_SUSTAINED = 4;
/** The interactive pool for `hardware` logical cores (see above). */
export function interactiveThreads(hardware) {
  const hc = Math.max(1, Math.floor(hardware || 1));
  return Math.min(hc, Math.max(THREADS_FLOOR_INTERACTIVE, hc - THREADS_SPARE_INTERACTIVE), THREADS_CAP_INTERACTIVE);
}
// The `name` a browser host gives the workers it spawns from this file, and
// the only way this module tells "I am a spawned thread" from "I was imported
// by the prover's own worker". Node has no `self` and never matches.
const THREAD_WORKER_NAME = "pnp-thread";

// The codes `pnp_wasm::gpu` reads. Negative, and each one means something
// different to the backend: UNAVAILABLE and TIMED_OUT condemn the agent for the
// life of the instance, GPU_FAILED does not.
const GPU_UNAVAILABLE = -1;
const GPU_FAILED = -2;
const GPU_TIMED_OUT = -3;
const GPU_BUSY = -4;

// A blocked prover is a hung tab if the agent never answers. Long enough that a
// k=25 MSM on a slow phone is not cut off, short enough that a dead agent
// surfaces as a fallback rather than a freeze.
const GPU_TIMEOUT_MS = 60000;

/**
 * The `pnpw_gpu_msm` host import over `ring`, for an instance whose linear
 * memory `getMem()` returns. ONE function for both the main instance and every
 * spawned thread: the two used to differ — a thread's answered UNAVAILABLE,
 * which condemned the bridge for the whole proof on the first MSM rayon
 * scheduled off the main thread — and the difference was the entire reason
 * "threads + GPU" could not be measured.
 *
 * This function BLOCKS, which is legal here only because a dedicated worker
 * may call `Atomics.wait` and the main thread may not. A main-thread host must
 * pass `ring = null`.
 *
 * `getMem` rather than a memory: the main instance's memory is only known
 * after instantiation, and `memory.grow` replaces `.buffer`, so every view is
 * made per call anyway.
 */
// (`pnp-ring.mjs`'s: a ring whose agent is gone is poisoned for good by
// `abortRing`, and every release below gives back only the holder's own 1,
// so no release turns that back into a free ring.)

// A meter word a duration at a time: `add(ms)` adds the whole milliseconds
// to the word and carries the fraction to this caller's next addition, so
// the word is the sum of what was added and not of each call's rounding (a
// request is under a millisecond at the product's sizes). Null without a
// meter, and then nothing is timed.
function meterAdd(mi, word) {
  if (!mi) return null;
  let carry = 0;
  return (ms) => {
    carry += ms;
    const whole = Math.floor(carry);
    if (whole > 0) {
      Atomics.add(mi, word, whole);
      carry -= whole;
    }
  };
}

// The same for a span: `span(t0)` adds the time since `t0`.
function meterSpan(mi, word) {
  const add = meterAdd(mi, word);
  return add && ((t0) => add(performance.now() - t0));
}

export function gpuMsmImport(ring, getMem, busy = "wait", meter = null, here = null) {
  if (busy !== "wait" && busy !== "cpu") throw new Error(`pnp: unknown GPU busy policy ${busy}`);
  if (!ring) return () => GPU_UNAVAILABLE;
  const i32 = new Int32Array(ring);
  const u32 = new Uint32Array(ring);
  const mi = meter ? new Int32Array(meter) : null;
  const ringIn = meterSpan(mi, METER_MSM_RING_IN_MS), ringOut = meterSpan(mi, METER_MSM_RING_OUT_MS);
  const spent = meterAdd(mi, METER_MSM_MS);
  return (scalarsPtr, basesPtr, n, outPtr, jobs = 1, operation = OP_MSM, baseId = 0, offset = 0) => {
    if (here?.held) return GPU_BUSY; // this thread's flight holds the ring (`gpuHostImports`): a wait would be on itself
    const includeBases = baseId === 0 && operation !== OP_RELEASE && operation !== OP_TRIM;
    const { scalarsAt, basesAt, resultAt, words } = slots(n, jobs, includeBases);
    const t0 = mi ? performance.now() : 0;
    // A ring too small for this MSM is a host configuration error, not a
    // device failure: report it as recoverable so the proof completes on
    // the CPU rather than condemning an agent that is working fine.
    if (u32.length < words) return GPU_FAILED;

    // The lock. One ring, N threads: whoever holds word IDX_LOCK owns the
    // payload and the state word until the result is out. A wake is not a
    // grant, so the exchange is retried after every one. The wait is bounded
    // by the same budget as the request itself: a holder that died mid-MSM
    // (a terminated worker) would otherwise park every other thread for the
    // life of the page.
    // A request that timed out leaves the agent possibly still writing the
    // payload for it, so its lock is not released but POISONED: the next
    // thread must not hand the same ring a new request and then read the
    // old answer as its own. A poisoned lock answers every later caller with
    // GPU_TIMED_OUT at once, which the module already treats as "the bridge
    // is dead, prove on the CPU".
    const deadline = Date.now() + GPU_TIMEOUT_MS;
    let held;
    while ((held = Atomics.compareExchange(i32, IDX_LOCK, 0, 1)) !== 0) {
      if (held === LOCK_POISONED) return GPU_TIMED_OUT;
      if (busy === "cpu") return GPU_BUSY; // recoverable; do not touch the holder's payload
      const left = deadline - Date.now();
      if (left <= 0) return GPU_TIMED_OUT;
      Atomics.wait(i32, IDX_LOCK, 1, left);
    }
    let requested = false;
    let settled = false;
    try {
      // Fresh views every call. `memory.grow` detaches the old buffer, and
      // the prover grows its memory mid-proof by construction.
      const buf = getMem().buffer;
      const c0 = ringIn ? performance.now() : 0;
      if (operation === OP_MSM) u32.set(new Uint32Array(buf, scalarsPtr, n * jobs * 8), scalarsAt);
      if (includeBases) u32.set(new Uint32Array(buf, basesPtr, n * 24), basesAt);
      if (ringIn) ringIn(c0);

      Atomics.store(i32, IDX_N, n);
      Atomics.store(i32, IDX_JOBS, jobs);
      Atomics.store(i32, IDX_OP, operation);
      Atomics.store(i32, IDX_BASE_ID, baseId);
      Atomics.store(i32, IDX_OFFSET, offset);
      Atomics.store(i32, IDX_STATUS, 0);
      Atomics.add(i32, IDX_SEQ, 1);
      Atomics.store(i32, IDX_STATE, REQUEST);
      requested = true;
      Atomics.notify(i32, IDX_STATE);

      let state = Atomics.load(i32, IDX_STATE);
      while (state !== DONE && state !== FAILED) {
        if (Atomics.wait(i32, IDX_STATE, state, GPU_TIMEOUT_MS) === "timed-out") {
          return GPU_TIMED_OUT; // the finally poisons the lock: requested, not settled
        }
        state = Atomics.load(i32, IDX_STATE);
      }
      settled = true;
      if (state === FAILED) return Atomics.load(i32, IDX_STATUS) === GPU_UNAVAILABLE ? GPU_UNAVAILABLE : GPU_FAILED;

      const resultWords = operation === OP_REGISTER ? 1 : operation === OP_MSM ? RESULT_WORDS * jobs : 0;
      const c1 = ringOut ? performance.now() : 0;
      if (resultWords) new Uint32Array(getMem().buffer, outPtr, resultWords)
        .set(u32.subarray(resultAt, resultAt + resultWords));
      if (ringOut) ringOut(c1);
      return 0;
    } finally {
      // Released when the agent answered (DONE or FAILED), or when nothing
      // was ever requested (the copy-in threw, the ring is untouched).
      // Requested and not settled — a timed-out request, or a throw after
      // the request — POISONS it: the agent may still write this payload.
      // Only this request's own hold is given back (a ring `abortRing` poisoned stays poisoned).
      if (Atomics.compareExchange(i32, IDX_LOCK, 1, settled || !requested ? 0 : LOCK_POISONED) === 1) {
        Atomics.notify(i32, IDX_LOCK);
      }
      if (mi) {
        Atomics.add(mi, METER_MSM_CALLS, 1);
        spent(performance.now() - t0);
      }
    }
  };
}

/**
 * The `pnpw_gpu_msm_submit` and `pnpw_gpu_msm_wait` host imports over
 * `ring`: one MSM as two calls, so the module prepares its next block while
 * the agent works on this one (`pnp-wasm/src/gpu.rs`, "one block in flight").
 *
 * `submit` takes the ring (the same lock `pnpw_gpu_msm` takes, with the same
 * waits and the same answers when it cannot), copies the request in, posts
 * it and returns at once; the ring stays this thread's and `here.held` says
 * so, so another request of this instance — a transform, a table's
 * registration, a window piece — answers GPU_BUSY at once instead of
 * waiting the timeout out on a lock its own thread holds. `wait` blocks for
 * the answer, copies it out and gives the ring back — or poisons it when the
 * agent never answered, exactly as the one-call import does. The request
 * layout is `pnpw_gpu_msm`'s, or with `jobs` (1 to 4, default 1) MSMs over
 * one base table `pnpw_gpu_msm_many`'s — `n * jobs` scalars, then `n`
 * bases, and `wait` copies out `jobs` answers: nothing changes for the agent.
 *
 * A call that traps between the two halves never makes its wait, and the
 * ring would stay this thread's for good: `abandon()` (the loader calls it
 * whenever a proving call throws) lets the request in flight land within
 * `timeoutMs` and gives the ring back, or poisons it when the agent does
 * not answer, as a timed-out wait does, and `here.held` is cleared. A no-op
 * when nothing is in flight.
 */
export function gpuMsmFlightImports(ring, getMem, busy = "wait", meter = null, here = null, timeoutMs = GPU_TIMEOUT_MS) {
  if (busy !== "wait" && busy !== "cpu") throw new Error(`pnp: unknown GPU busy policy ${busy}`);
  if (!ring) return { submit: () => GPU_UNAVAILABLE, wait: () => GPU_UNAVAILABLE, abandon: () => {} };
  const i32 = new Int32Array(ring);
  const u32 = new Uint32Array(ring);
  const mi = meter ? new Int32Array(meter) : null;
  const ringIn = meterSpan(mi, METER_MSM_RING_IN_MS), ringOut = meterSpan(mi, METER_MSM_RING_OUT_MS);
  const spent = meterAdd(mi, METER_MSM_MS);
  // This thread's request in flight: where its answers land, how many, and
  // the time its submit took (the meter counts a flight as one call).
  let flight = null;
  const submit = (scalarsPtr, basesPtr, n, jobs = 1) => {
    if (flight) return GPU_FAILED;
    if (here?.held) return GPU_BUSY;
    const t0 = mi ? performance.now() : 0;
    const { scalarsAt, basesAt, resultAt, words } = slots(n, jobs, true);
    if (u32.length < words) return GPU_FAILED;
    const deadline = Date.now() + GPU_TIMEOUT_MS;
    let held;
    while ((held = Atomics.compareExchange(i32, IDX_LOCK, 0, 1)) !== 0) {
      if (held === LOCK_POISONED) return GPU_TIMED_OUT;
      if (busy === "cpu") return GPU_BUSY;
      const left = deadline - Date.now();
      if (left <= 0) return GPU_TIMED_OUT;
      Atomics.wait(i32, IDX_LOCK, 1, left);
    }
    try {
      const buf = getMem().buffer;
      const c0 = ringIn ? performance.now() : 0;
      u32.set(new Uint32Array(buf, scalarsPtr, n * jobs * 8), scalarsAt);
      u32.set(new Uint32Array(buf, basesPtr, n * 24), basesAt);
      if (ringIn) ringIn(c0);
      Atomics.store(i32, IDX_N, n);
      Atomics.store(i32, IDX_JOBS, jobs);
      Atomics.store(i32, IDX_OP, OP_MSM);
      Atomics.store(i32, IDX_BASE_ID, 0);
      Atomics.store(i32, IDX_OFFSET, 0);
      Atomics.store(i32, IDX_STATUS, 0);
      Atomics.add(i32, IDX_SEQ, 1);
      Atomics.store(i32, IDX_STATE, REQUEST);
      Atomics.notify(i32, IDX_STATE);
    } catch (err) {
      // Nothing was requested: the ring is untouched, give it back.
      Atomics.compareExchange(i32, IDX_LOCK, 1, 0);
      Atomics.notify(i32, IDX_LOCK);
      throw err;
    }
    flight = { resultAt, jobs, ms: mi ? performance.now() - t0 : 0 };
    if (here) here.held = true;
    return 0;
  };
  const wait = (outPtr) => {
    const f = flight;
    if (!f) return GPU_FAILED;
    flight = null;
    const t0 = mi ? performance.now() : 0;
    let settled = false;
    try {
      let state = Atomics.load(i32, IDX_STATE);
      while (state !== DONE && state !== FAILED) {
        if (Atomics.wait(i32, IDX_STATE, state, GPU_TIMEOUT_MS) === "timed-out") return GPU_TIMED_OUT;
        state = Atomics.load(i32, IDX_STATE);
      }
      settled = true;
      if (state === FAILED) return Atomics.load(i32, IDX_STATUS) === GPU_UNAVAILABLE ? GPU_UNAVAILABLE : GPU_FAILED;
      const resultWords = RESULT_WORDS * f.jobs;
      const c0 = ringOut ? performance.now() : 0;
      new Uint32Array(getMem().buffer, outPtr, resultWords).set(u32.subarray(f.resultAt, f.resultAt + resultWords));
      if (ringOut) ringOut(c0);
      return 0;
    } finally {
      // Answered: the ring is free. Not answered: the agent may still write
      // this request's result — poisoned, as `pnpw_gpu_msm` leaves it.
      Atomics.compareExchange(i32, IDX_LOCK, 1, settled ? 0 : LOCK_POISONED);
      Atomics.notify(i32, IDX_LOCK);
      if (here) here.held = false;
      if (mi) {
        Atomics.add(mi, METER_MSM_CALLS, 1);
        spent(f.ms + performance.now() - t0);
      }
    }
  };
  const abandon = () => {
    if (!flight) return;
    flight = null;
    const settled = answered(i32, timeoutMs);
    Atomics.compareExchange(i32, IDX_LOCK, 1, settled ? 0 : LOCK_POISONED);
    Atomics.notify(i32, IDX_LOCK);
    if (here) here.held = false;
  };
  return { submit, wait, abandon };
}

// Whether the agent answers the request in the ring (DONE or FAILED) within
// `timeoutMs`: what an abandoned flight waits for before its ring is given
// back.
function answered(i32, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let state = Atomics.load(i32, IDX_STATE);
  while (state !== DONE && state !== FAILED) {
    const left = deadline - Date.now();
    if (left <= 0) return false;
    Atomics.wait(i32, IDX_STATE, state, left);
    state = Atomics.load(i32, IDX_STATE);
  }
  return true;
}

/** All workers receive the same protocol and lifetime operations. */
/**
 * The `pnpw_gpu_ntt` host import over `ring`: `n` elements (8 words each,
 * the field's Montgomery form) at `dataPtr` and the root at `omegaPtr` go
 * into the ring, the agent transforms them (`OP_NTT`), and the result lands
 * back at `dataPtr`. The same lock, states and codes as the MSM import; the
 * elements take the scalars slot of `slots(n, 1, false)`, the root the first
 * 8 words of the bases slot, so a ring sized for the MSM block holds a
 * transform of up to five times as many elements as its MSM block. When
 * `lo` is not 0 the transform's input twist goes too: the two tables at
 * `twistPtr` (`(2^lo + 2^(log2 n − lo)) × 8` words, the module's
 * `twist_tables`) follow the root, and `lo` rides in the offset word —
 * `pnp-ring.mjs` on `OP_NTT`.
 */
export function gpuNttImport(ring, getMem, busy = "wait", meter = null, here = null) {
  if (busy !== "wait" && busy !== "cpu") throw new Error(`pnp: unknown GPU busy policy ${busy}`);
  if (!ring) return () => GPU_UNAVAILABLE;
  const i32 = new Int32Array(ring);
  const u32 = new Uint32Array(ring);
  const mi = meter ? new Int32Array(meter) : null;
  const ringIn = meterSpan(mi, METER_NTT_RING_IN_MS), ringOut = meterSpan(mi, METER_NTT_RING_OUT_MS);
  const spent = meterAdd(mi, METER_NTT_MS);
  return (dataPtr, n, omegaPtr, twistPtr = 0, lo = 0) => {
    if (here?.held) {
      // This thread holds the ring (`gpuHostImports`): a wait would be on itself.
      if (mi) Atomics.add(mi, METER_NTT_BUSY, 1);
      return GPU_BUSY;
    }
    const { scalarsAt, basesAt } = slots(n, 1, false);
    const twistWords = lo ? ((1 << lo) + (1 << (31 - Math.clz32(n) - lo))) * 8 : 0;
    if (u32.length < basesAt + 8 + twistWords) {
      if (mi) Atomics.add(mi, METER_NTT_REFUSED, 1);
      return GPU_FAILED;
    }
    const t0 = mi ? performance.now() : 0;
    const deadline = Date.now() + GPU_TIMEOUT_MS;
    let held;
    while ((held = Atomics.compareExchange(i32, IDX_LOCK, 0, 1)) !== 0) {
      if (held === LOCK_POISONED) return GPU_TIMED_OUT;
      if (busy === "cpu") {
        // The agent is busy with another thread's request: this block
        // transforms on the CPU while the device finishes that one.
        if (mi) Atomics.add(mi, METER_NTT_BUSY, 1);
        return GPU_BUSY;
      }
      const left = deadline - Date.now();
      if (left <= 0) return GPU_TIMED_OUT;
      Atomics.wait(i32, IDX_LOCK, 1, left);
    }
    let requested = false;
    let settled = false;
    try {
      const buf = getMem().buffer;
      const c0 = ringIn ? performance.now() : 0;
      u32.set(new Uint32Array(buf, dataPtr, n * 8), scalarsAt);
      u32.set(new Uint32Array(buf, omegaPtr, 8), basesAt);
      if (twistWords) u32.set(new Uint32Array(buf, twistPtr, twistWords), basesAt + 8);
      if (ringIn) ringIn(c0);
      Atomics.store(i32, IDX_N, n);
      Atomics.store(i32, IDX_JOBS, 1);
      Atomics.store(i32, IDX_OP, OP_NTT);
      Atomics.store(i32, IDX_BASE_ID, 0);
      Atomics.store(i32, IDX_OFFSET, lo);
      Atomics.store(i32, IDX_STATUS, 0);
      Atomics.add(i32, IDX_SEQ, 1);
      Atomics.store(i32, IDX_STATE, REQUEST);
      requested = true;
      Atomics.notify(i32, IDX_STATE);
      let state = Atomics.load(i32, IDX_STATE);
      while (state !== DONE && state !== FAILED) {
        if (Atomics.wait(i32, IDX_STATE, state, GPU_TIMEOUT_MS) === "timed-out") return GPU_TIMED_OUT;
        state = Atomics.load(i32, IDX_STATE);
      }
      settled = true;
      if (state === FAILED) return Atomics.load(i32, IDX_STATUS) === GPU_UNAVAILABLE ? GPU_UNAVAILABLE : GPU_FAILED;
      const c1 = ringOut ? performance.now() : 0;
      new Uint32Array(getMem().buffer, dataPtr, n * 8).set(u32.subarray(scalarsAt, scalarsAt + n * 8));
      if (ringOut) ringOut(c1);
      return 0;
    } finally {
      // Only this request's own hold is given back (a ring `abortRing` poisoned stays poisoned).
      if (Atomics.compareExchange(i32, IDX_LOCK, 1, settled || !requested ? 0 : LOCK_POISONED) === 1) {
        Atomics.notify(i32, IDX_LOCK);
      }
      if (mi) {
        Atomics.add(mi, METER_NTT_CALLS, 1);
        spent(performance.now() - t0);
      }
    }
  };
}

/**
 * The `pnpw_gpu_ntt_submit` and `pnpw_gpu_ntt_wait` host imports over
 * `ring`: `pnpw_gpu_ntt` as two calls, so the module writes the transform
 * before this one and reads the one after it while the agent works
 * (`pnp_domain::device::Flight`). `submit` takes the ring (the same lock,
 * waits and answers as `pnpw_gpu_ntt`), copies the request in — the same
 * layout, so the agent serves it as one — posts it and returns at once; the
 * ring stays this thread's and `here.held` says so, so another request of
 * this instance answers GPU_BUSY at once instead of waiting on itself.
 * `wait(dataPtr)` blocks for the answer, copies it over the elements
 * submitted (`dataPtr`, again) on DONE, and gives the ring back — or
 * poisons it when the agent never answered, as the one-call import does.
 * The meter counts a flight as one call, its milliseconds the two halves'.
 * `timeoutMs` is how long either half waits for the ring or the agent
 * (GPU_TIMEOUT_MS; a test passes a short one). `abandon()` is the MSM
 * flight's (`gpuMsmFlightImports`): a transform left in flight by a call
 * that will not come back lands or times out, the ring is given back or
 * poisoned, and `here.held` is cleared.
 */
export function gpuNttFlightImports(ring, getMem, busy = "wait", meter = null, here = null, timeoutMs = GPU_TIMEOUT_MS) {
  if (busy !== "wait" && busy !== "cpu") throw new Error(`pnp: unknown GPU busy policy ${busy}`);
  if (!ring) return { submit: () => GPU_UNAVAILABLE, wait: () => GPU_UNAVAILABLE, abandon: () => {} };
  const i32 = new Int32Array(ring);
  const u32 = new Uint32Array(ring);
  const mi = meter ? new Int32Array(meter) : null;
  const ringIn = meterSpan(mi, METER_NTT_RING_IN_MS), ringOut = meterSpan(mi, METER_NTT_RING_OUT_MS);
  const spent = meterAdd(mi, METER_NTT_MS);
  // This thread's transform in flight: its elements, where they are in the
  // ring, and the time its submit took.
  let flight = null;
  const submit = (dataPtr, n, omegaPtr, twistPtr = 0, lo = 0) => {
    if (flight) return GPU_FAILED;
    if (here?.held) {
      if (mi) Atomics.add(mi, METER_NTT_BUSY, 1);
      return GPU_BUSY;
    }
    const { scalarsAt, basesAt } = slots(n, 1, false);
    const twistWords = lo ? ((1 << lo) + (1 << (31 - Math.clz32(n) - lo))) * 8 : 0;
    if (u32.length < basesAt + 8 + twistWords) {
      if (mi) Atomics.add(mi, METER_NTT_REFUSED, 1);
      return GPU_FAILED;
    }
    const t0 = mi ? performance.now() : 0;
    const deadline = Date.now() + timeoutMs;
    let held;
    while ((held = Atomics.compareExchange(i32, IDX_LOCK, 0, 1)) !== 0) {
      if (held === LOCK_POISONED) return GPU_TIMED_OUT;
      if (busy === "cpu") {
        if (mi) Atomics.add(mi, METER_NTT_BUSY, 1);
        return GPU_BUSY;
      }
      const left = deadline - Date.now();
      if (left <= 0) return GPU_TIMED_OUT;
      Atomics.wait(i32, IDX_LOCK, 1, left);
    }
    try {
      const buf = getMem().buffer;
      const c0 = ringIn ? performance.now() : 0;
      u32.set(new Uint32Array(buf, dataPtr, n * 8), scalarsAt);
      u32.set(new Uint32Array(buf, omegaPtr, 8), basesAt);
      if (twistWords) u32.set(new Uint32Array(buf, twistPtr, twistWords), basesAt + 8);
      if (ringIn) ringIn(c0);
      Atomics.store(i32, IDX_N, n);
      Atomics.store(i32, IDX_JOBS, 1);
      Atomics.store(i32, IDX_OP, OP_NTT);
      Atomics.store(i32, IDX_BASE_ID, 0);
      Atomics.store(i32, IDX_OFFSET, lo);
      Atomics.store(i32, IDX_STATUS, 0);
      Atomics.add(i32, IDX_SEQ, 1);
      Atomics.store(i32, IDX_STATE, REQUEST);
      Atomics.notify(i32, IDX_STATE);
    } catch (err) {
      // Nothing was requested: the ring is untouched, give it back.
      Atomics.compareExchange(i32, IDX_LOCK, 1, 0);
      Atomics.notify(i32, IDX_LOCK);
      throw err;
    }
    flight = { dataPtr, n, scalarsAt, ms: mi ? performance.now() - t0 : 0 };
    if (here) here.held = true;
    return 0;
  };
  const wait = (dataPtr) => {
    const f = flight;
    if (!f) return GPU_FAILED;
    flight = null;
    const t0 = mi ? performance.now() : 0;
    let settled = false;
    try {
      let state = Atomics.load(i32, IDX_STATE);
      while (state !== DONE && state !== FAILED) {
        if (Atomics.wait(i32, IDX_STATE, state, timeoutMs) === "timed-out") return GPU_TIMED_OUT;
        state = Atomics.load(i32, IDX_STATE);
      }
      settled = true;
      if (state === FAILED) return Atomics.load(i32, IDX_STATUS) === GPU_UNAVAILABLE ? GPU_UNAVAILABLE : GPU_FAILED;
      // The module lands the elements it submitted; anything else is its bug.
      if (dataPtr !== f.dataPtr) return GPU_FAILED;
      const c0 = ringOut ? performance.now() : 0;
      new Uint32Array(getMem().buffer, f.dataPtr, f.n * 8).set(u32.subarray(f.scalarsAt, f.scalarsAt + f.n * 8));
      if (ringOut) ringOut(c0);
      return 0;
    } finally {
      // Answered: the ring is free. Not answered: the agent may still write
      // this request's result — poisoned, as `pnpw_gpu_ntt` leaves it.
      Atomics.compareExchange(i32, IDX_LOCK, 1, settled ? 0 : LOCK_POISONED);
      Atomics.notify(i32, IDX_LOCK);
      if (here) here.held = false;
      if (mi) {
        Atomics.add(mi, METER_NTT_CALLS, 1);
        spent(f.ms + performance.now() - t0);
      }
    }
  };
  const abandon = () => {
    if (!flight) return;
    flight = null;
    const settled = answered(i32, timeoutMs);
    Atomics.compareExchange(i32, IDX_LOCK, 1, settled ? 0 : LOCK_POISONED);
    Atomics.notify(i32, IDX_LOCK);
    if (here) here.held = false;
  };
  return { submit, wait, abandon };
}

/**
 * The `pnpw_gpu_ntt_many_*` host imports over `ring`: several transforms of
 * one size, one root and one twist in ONE device request (`OP_NTT_MANY`,
 * `pnp-ring.mjs`), so a class list's columns share the fixed cost of a
 * request. The module streams the columns through its own transform scratch
 * — nothing of the batch is held in linear memory — so the batch is built in
 * the ring a column at a time and taken out the same way:
 *
 *   capacity(n, lo)                 how many transforms of `n` elements with
 *                                   the twist split `lo` one request carries
 *                                   on this ring (`nttManyCapacity`, from the
 *                                   ring's own words); 1 — none batched —
 *                                   unless the agent says it serves the op
 *                                   (the ring's `IDX_CAPS`), or none fit
 *   open(k, n, omegaPtr, twistPtr, lo)
 *                                   takes the ring (the lock, waits and busy
 *                                   policy of `pnpw_gpu_ntt`), copies the root
 *                                   and the twist's tables in; 0 or a code —
 *                                   GPU_FAILED past the capacity (counted
 *                                   refused), GPU_BUSY when this instance
 *                                   already holds the ring (`here.held`)
 *   put(slot, dataPtr)              column `slot`'s `n × 8` words into the ring
 *   submit()                        posts the request once every slot is put;
 *                                   returns at once
 *   ready()                         1 when `wait` would not block (answered,
 *                                   or nothing submitted), else 0
 *   wait()                          blocks for the answer: 0 on DONE, the
 *                                   agent's code on FAILED, GPU_TIMED_OUT
 *                                   after `timeoutMs` (the ring poisoned and
 *                                   the batch closed: the agent may still
 *                                   write it)
 *   take(slot, dataPtr)             column `slot`'s answer out of the ring;
 *                                   returns nothing — after a 0 `wait` it is
 *                                   a copy and cannot fail; called in any
 *                                   other state it throws (the module's bug,
 *                                   a trap, never a quiet wrong answer)
 *   close()                         gives the ring back
 *
 * The ring is this thread's from `open` to `close`, and `here.held` says so
 * between them, so another request of the instance answers GPU_BUSY at once
 * instead of waiting on a lock its own thread holds. `close` — and
 * `abandon`, which the loader calls when a proving call throws — knows the
 * batch's three states: open and not submitted, the ring goes back (nothing
 * was requested); submitted and not waited, the answer may land within
 * `timeoutMs`, then the ring goes back, or poisoned if it did not; answered or
 * failed, it goes back. The meter counts a batch as one transform call
 * (METER_NTT_CALLS), its milliseconds the time inside these calls; the agent
 * counts its columns (METER_NTT_MANY_COLS). Not imported by a module that
 * does not batch: unused imports cost nothing.
 */
export function gpuNttManyImports(ring, getMem, busy = "wait", meter = null, here = null, timeoutMs = GPU_TIMEOUT_MS) {
  if (busy !== "wait" && busy !== "cpu") throw new Error(`pnp: unknown GPU busy policy ${busy}`);
  const misuse = () => { throw new Error("pnp: a transform batch's take without a landed batch"); };
  if (!ring) {
    const none = () => GPU_UNAVAILABLE;
    return { capacity: () => 1, open: none, put: none, submit: none, ready: () => 1, wait: none, take: misuse, close: () => {}, abandon: () => {} };
  }
  const i32 = new Int32Array(ring);
  const u32 = new Uint32Array(ring);
  const mi = meter ? new Int32Array(meter) : null;
  const ringIn = meterSpan(mi, METER_NTT_RING_IN_MS), ringOut = meterSpan(mi, METER_NTT_RING_OUT_MS);
  const spent = meterAdd(mi, METER_NTT_MS);
  // The capability word is the agent's, written at its attach: read at each
  // call, so imports made before the agent attached see it.
  // In the ring's header, not the meter: batches need no meter.
  const served = () => (Atomics.load(i32, IDX_CAPS) & CAP_NTT_MANY) !== 0;
  // This thread's batch: its layout, which slots are in, its phase ("open",
  // "submitted", "landed", "failed") and the time spent in its calls.
  let batch = null;
  const timed = (b, t0) => { if (mi) b.ms += performance.now() - t0; };
  const capacity = (n, lo = 0) => (served() ? Math.max(1, nttManyCapacity(u32.length, n, lo)) : 1);
  const open = (k, n, omegaPtr, twistPtr = 0, lo = 0) => {
    if (batch) return GPU_FAILED;
    if (here?.held) {
      if (mi) Atomics.add(mi, METER_NTT_BUSY, 1);
      return GPU_BUSY;
    }
    let layout = null;
    try { layout = nttManySlots(n, k, lo); } catch { layout = null; }
    if (!served() || !layout || layout.words > u32.length) {
      if (mi) Atomics.add(mi, METER_NTT_REFUSED, 1);
      return GPU_FAILED;
    }
    const t0 = mi ? performance.now() : 0;
    const deadline = Date.now() + timeoutMs;
    let held;
    while ((held = Atomics.compareExchange(i32, IDX_LOCK, 0, 1)) !== 0) {
      if (held === LOCK_POISONED) return GPU_TIMED_OUT;
      if (busy === "cpu") {
        if (mi) Atomics.add(mi, METER_NTT_BUSY, 1);
        return GPU_BUSY;
      }
      const left = deadline - Date.now();
      if (left <= 0) return GPU_TIMED_OUT;
      Atomics.wait(i32, IDX_LOCK, 1, left);
    }
    try {
      const buf = getMem().buffer;
      const c0 = ringIn ? performance.now() : 0;
      u32.set(new Uint32Array(buf, omegaPtr, 8), layout.rootAt);
      const twistWords = layout.elementsAt - layout.twistAt;
      if (twistWords) u32.set(new Uint32Array(buf, twistPtr, twistWords), layout.twistAt);
      if (ringIn) ringIn(c0);
    } catch (err) {
      // Nothing was requested: the ring is untouched, give it back.
      Atomics.compareExchange(i32, IDX_LOCK, 1, 0);
      Atomics.notify(i32, IDX_LOCK);
      throw err;
    }
    batch = { ...layout, k, n, lo, put: new Uint8Array(k), puts: 0, phase: "open", ms: 0 };
    timed(batch, t0);
    if (here) here.held = true;
    return 0;
  };
  const put = (slot, dataPtr) => {
    const b = batch;
    if (!b || b.phase !== "open" || !Number.isInteger(slot) || slot < 0 || slot >= b.k) return GPU_FAILED;
    const t0 = mi ? performance.now() : 0;
    u32.set(new Uint32Array(getMem().buffer, dataPtr, b.slotWords), b.elementsAt + slot * b.slotWords);
    if (ringIn) ringIn(t0);
    if (!b.put[slot]) { b.put[slot] = 1; b.puts++; }
    timed(b, t0);
    return 0;
  };
  const submit = () => {
    const b = batch;
    if (!b || b.phase !== "open" || b.puts !== b.k) return GPU_FAILED;
    const t0 = mi ? performance.now() : 0;
    Atomics.store(i32, IDX_N, b.n);
    Atomics.store(i32, IDX_JOBS, b.k);
    Atomics.store(i32, IDX_OP, OP_NTT_MANY);
    Atomics.store(i32, IDX_BASE_ID, 0);
    Atomics.store(i32, IDX_OFFSET, b.lo);
    Atomics.store(i32, IDX_STATUS, 0);
    Atomics.add(i32, IDX_SEQ, 1);
    Atomics.store(i32, IDX_STATE, REQUEST);
    Atomics.notify(i32, IDX_STATE);
    b.phase = "submitted";
    timed(b, t0);
    return 0;
  };
  const ready = () => {
    const b = batch;
    if (!b || b.phase !== "submitted") return 1;
    const state = Atomics.load(i32, IDX_STATE);
    return state === DONE || state === FAILED ? 1 : 0;
  };
  // The ring back — poisoned when a request may still be answered into it —
  // the batch forgotten, the meter told.
  const finish = (b, poison) => {
    batch = null;
    Atomics.compareExchange(i32, IDX_LOCK, 1, poison ? LOCK_POISONED : 0);
    Atomics.notify(i32, IDX_LOCK);
    if (here) here.held = false;
    if (mi && b.phase !== "open") {
      Atomics.add(mi, METER_NTT_CALLS, 1);
      spent(b.ms);
    }
  };
  const wait = () => {
    const b = batch;
    if (!b || b.phase !== "submitted") return GPU_FAILED;
    const t0 = mi ? performance.now() : 0;
    const deadline = Date.now() + timeoutMs;
    let state = Atomics.load(i32, IDX_STATE);
    while (state !== DONE && state !== FAILED) {
      const left = deadline - Date.now();
      if (left <= 0) {
        timed(b, t0);
        finish(b, true);
        return GPU_TIMED_OUT;
      }
      Atomics.wait(i32, IDX_STATE, state, left);
      state = Atomics.load(i32, IDX_STATE);
    }
    timed(b, t0);
    if (state === FAILED) {
      b.phase = "failed";
      return Atomics.load(i32, IDX_STATUS) === GPU_UNAVAILABLE ? GPU_UNAVAILABLE : GPU_FAILED;
    }
    b.phase = "landed";
    return 0;
  };
  const take = (slot, dataPtr) => {
    const b = batch;
    if (!b || b.phase !== "landed" || !Number.isInteger(slot) || slot < 0 || slot >= b.k) misuse();
    const t0 = mi ? performance.now() : 0;
    const at = b.elementsAt + slot * b.slotWords;
    new Uint32Array(getMem().buffer, dataPtr, b.slotWords).set(u32.subarray(at, at + b.slotWords));
    if (ringOut) ringOut(t0);
    timed(b, t0);
  };
  // Open and not submitted: nothing was requested, the ring goes back.
  // Submitted and not waited: the answer may still land; let it within the
  // timeout, then give the ring back, or poison it. Answered or failed: back.
  const close = () => {
    const b = batch;
    if (!b) return;
    finish(b, b.phase === "submitted" && !answered(i32, timeoutMs));
  };
  return { capacity, open, put, submit, ready, wait, take, close, abandon: close };
}

/**
 * The `pnpw_gpu_window_submit` and `pnpw_gpu_window_wait` host imports over
 * `ring`: one piece of a numerator window for the device's program
 * interpreter (`OP_WINDOW`), in two halves (protocol v3). `submit` takes
 * the shape (16 words at `shapePtr`, `WindowShape::to_words`, word 11 the
 * output's offset from the shape's start), the program (`ops × 4 +
 * rotations` words at `progPtr`), the constants (`consts × 8` at
 * `constsPtr`), the bands (`bands` pointers at `bandsPtr`, each `band_rows
 * × 8` words) and the locals (4 pointers at `localsPtr`, each `rows × 8`),
 * copies every region once into the ring (`windowSlots`), and returns the
 * piece's sequence (positive) once the agent has TAKEN it — its inputs in
 * the device's staging, the piece submitted, the ring free for the next.
 * `wait(seq, outWords, rows, outPtr, last)` waits for that piece's output
 * (`IDX_WIN_DONE` reaching `seq`) and copies its `rows × 8` words from
 * `HEADER_WORDS + outWords` to `outPtr`. The lock is taken at the window's
 * first submit and held until its last wait (`last`), so no other request
 * can take the ring while an output is still to land; a failure anywhere
 * drains what is in flight and releases it, so the module needs no
 * cleanup of its own. The same codes as the other imports; a request past
 * the ring is refused with GPU_FAILED (the module sizes its pieces by
 * `pnpw_gpu_ring_words`, so it never is). The window loop runs on one
 * thread; each worker's pair keeps its own lock state.
 *
 * The module may leave a window's last pieces with the agent and wait for
 * them only after it has read the next window's bands
 * (`pnpw_gpu_window_leave`): the lock stays held across that gap, between
 * two calls. A proof that stops in the gap — a cancel or a deadline aborts
 * the instance at a checkpoint, a trap — never makes the last wait, so
 * `abandon()` (the loader calls it whenever a proving call throws) lets
 * what is in flight land and gives the ring back, or poisons it when the
 * agent does not answer in time, as a timed-out wait does. A no-op when
 * nothing is held.
 */
export function gpuWindowImports(ring, getMem, meter = null, here = null) {
  if (!ring) return { submit: () => GPU_UNAVAILABLE, wait: () => GPU_UNAVAILABLE, abandon: () => {} };
  const i32 = new Int32Array(ring);
  const u32 = new Uint32Array(ring);
  const mi = meter ? new Int32Array(meter) : null;
  const ringIn = meterSpan(mi, METER_WIN_RING_IN_MS), ringOut = meterSpan(mi, METER_WIN_RING_OUT_MS);
  const spent = meterAdd(mi, METER_WIN_MS);
  // A piece's two waits: for the agent to take it, and for it to land.
  const taken = meterSpan(mi, METER_WIN_TAKE_MS), blocked = meterSpan(mi, METER_WIN_LANDED_MS);
  let holding = false;
  // Sequences submitted and not yet waited, oldest first (at most two).
  const pending = [];
  // When the last submit returned (the meter's window tail).
  let submitted = 0;
  const release = (poison) => {
    if (!holding) return;
    holding = false;
    pending.length = 0;
    Atomics.compareExchange(i32, IDX_LOCK, 1, poison ? LOCK_POISONED : 0);
    Atomics.notify(i32, IDX_LOCK);
  };
  // Wait until the agent has completed every piece through `seq`; false on a
  // timeout (the agent may still write the ring: the caller poisons).
  const landed = (seq) => {
    const deadline = Date.now() + GPU_TIMEOUT_MS;
    let done;
    while ((done = Atomics.load(i32, IDX_WIN_DONE)) < seq) {
      const left = deadline - Date.now();
      if (left <= 0) return false;
      Atomics.wait(i32, IDX_WIN_DONE, done, left);
    }
    return true;
  };
  // A failure after pieces went up: let them land, then give the ring back.
  const fail = (code) => {
    const last = pending.length ? pending[pending.length - 1] : 0;
    release(last !== 0 && !landed(last));
    return code;
  };
  const submit = (shapePtr, progPtr, constsPtr, bandsPtr, localsPtr) => {
    if (here?.held) return GPU_BUSY; // this thread's flight holds the ring: nothing of the window's is in it
    const buf0 = getMem().buffer;
    const shape = Array.from(new Uint32Array(buf0, shapePtr, WINDOW_SHAPE_WORDS));
    const [ops, consts, rotations, bands, bandRows, rows] = shape;
    const { shapeAt, progAt, constsAt, localsAt, bandsAt, words } = windowSlots(shape);
    if (u32.length < words) {
      if (mi) Atomics.add(mi, METER_WIN_REFUSED, 1);
      return fail(GPU_FAILED);
    }
    const t0 = mi ? performance.now() : 0;
    try {
      if (!holding) {
        const deadline = Date.now() + GPU_TIMEOUT_MS;
        let held;
        while ((held = Atomics.compareExchange(i32, IDX_LOCK, 0, 1)) !== 0) {
          if (held === LOCK_POISONED) return GPU_TIMED_OUT;
          const left = deadline - Date.now();
          if (left <= 0) return GPU_TIMED_OUT;
          Atomics.wait(i32, IDX_LOCK, 1, left);
        }
        holding = true;
      }
      const buf = getMem().buffer;
      const c0 = ringIn ? performance.now() : 0;
      u32.set(new Uint32Array(buf, shapePtr, WINDOW_SHAPE_WORDS), shapeAt);
      u32.set(new Uint32Array(buf, progPtr, ops * 4 + rotations), progAt);
      u32.set(new Uint32Array(buf, constsPtr, consts * 8), constsAt);
      const localPtrs = new Uint32Array(buf, localsPtr, 4);
      for (let l = 0; l < 4; l++) u32.set(new Uint32Array(buf, localPtrs[l], rows * 8), localsAt + l * rows * 8);
      const bandPtrs = new Uint32Array(buf, bandsPtr, bands);
      for (let b = 0; b < bands; b++) u32.set(new Uint32Array(buf, bandPtrs[b], bandRows * 8), bandsAt + b * bandRows * 8);
      if (ringIn) ringIn(c0);
      Atomics.store(i32, IDX_N, rows);
      Atomics.store(i32, IDX_JOBS, 1);
      Atomics.store(i32, IDX_OP, OP_WINDOW);
      Atomics.store(i32, IDX_BASE_ID, 0);
      Atomics.store(i32, IDX_OFFSET, 0);
      Atomics.store(i32, IDX_STATUS, 0);
      const seq = Atomics.add(i32, IDX_SEQ, 1) + 1;
      Atomics.store(i32, IDX_STATE, REQUEST);
      Atomics.notify(i32, IDX_STATE);
      const w0 = taken ? performance.now() : 0;
      let state = Atomics.load(i32, IDX_STATE);
      while (state !== TAKEN && state !== FAILED) {
        if (Atomics.wait(i32, IDX_STATE, state, GPU_TIMEOUT_MS) === "timed-out") {
          release(true); // the agent may still write this payload
          return GPU_TIMED_OUT;
        }
        state = Atomics.load(i32, IDX_STATE);
      }
      if (taken) taken(w0);
      if (state === FAILED) return fail(Atomics.load(i32, IDX_STATUS) === GPU_UNAVAILABLE ? GPU_UNAVAILABLE : GPU_FAILED);
      pending.push(seq);
      if (mi) submitted = performance.now();
      return seq;
    } catch (err) {
      release(pending.length !== 0 && !landed(pending[pending.length - 1]));
      throw err;
    } finally {
      if (mi) {
        Atomics.add(mi, METER_WIN_CALLS, 1);
        spent(performance.now() - t0);
        Atomics.add(mi, METER_WIN_MIB, Math.round(((words - shapeAt) * 4) / 1048576));
      }
    }
  };
  const wait = (seq, outWords, rows, outPtr, last) => {
    if (!holding || pending[0] !== seq) return GPU_FAILED;
    const t0 = mi ? performance.now() : 0;
    try {
      const l0 = blocked ? performance.now() : 0;
      if (!landed(seq)) {
        release(true);
        return GPU_TIMED_OUT;
      }
      if (blocked) blocked(l0);
      pending.shift();
      // A failure at or after this piece: the window is lost either way.
      if (Atomics.load(i32, IDX_WIN_FAIL) >= seq) return fail(Atomics.load(i32, IDX_STATUS) === GPU_UNAVAILABLE ? GPU_UNAVAILABLE : GPU_FAILED);
      const outAt = HEADER_WORDS + outWords;
      const c0 = ringOut ? performance.now() : 0;
      new Uint32Array(getMem().buffer, outPtr, rows * 8).set(u32.subarray(outAt, outAt + rows * 8));
      if (ringOut) ringOut(c0);
      if (last) {
        release(false);
        if (mi) {
          const t1 = performance.now();
          Atomics.add(mi, METER_WIN_TAIL_MS, Math.round(t1 - submitted));
          Atomics.add(mi, METER_WIN_LAST_MS, Math.round(t1 - t0));
        }
      }
      return 0;
    } catch (err) {
      release(pending.length !== 0 && !landed(pending[pending.length - 1]));
      throw err;
    } finally {
      if (mi) spent(performance.now() - t0);
    }
  };
  // Pieces left in flight by a call that will not come back: let them land
  // within the timeout, then give the ring back (poisoned if they did not).
  const abandon = () => {
    if (!holding) return;
    const last = pending.length ? pending[pending.length - 1] : 0;
    release(last !== 0 && !landed(last));
  };
  return { submit, wait, abandon };
}

/**
 * All the GPU host imports over one ring. `busy` is the MSM's policy when
 * another thread holds the ring, `nttBusy` the transform's (`"wait"` or
 * `"cpu"`, the same words), and `meter` the counters (`makeMeter`) every
 * import adds its calls and milliseconds to, or null for none.
 */
export function gpuHostImports(ring, getMem, busy, nttBusy = busy, meter = null) {
  // Whether this instance (this thread) holds the ring across a return to
  // the module — a transform or an MSM in flight — which every other import
  // of the instance answers with GPU_BUSY at once (the CPU's, the same
  // bytes) instead of waiting on a lock its own thread holds. A window's
  // pieces hold the ring by their own record (`gpuWindowImports`): the
  // module collects a window before it asks the ring for anything else.
  const here = { held: false };
  const request = gpuMsmImport(ring, getMem, busy, meter, here);
  const flight = gpuMsmFlightImports(ring, getMem, busy, meter, here);
  const window = gpuWindowImports(ring, getMem, meter, here);
  const nttFlight = gpuNttFlightImports(ring, getMem, nttBusy, meter, here);
  const nttMany = gpuNttManyImports(ring, getMem, nttBusy, meter, here);
  // Not an import: the ring back from whatever this instance left with the
  // agent — a window's last pieces, a transform, a batch of transforms or
  // an MSM in flight — for the loader's paths where a proving call throws.
  // At most one of the four holds the ring. Not enumerable, so a spread of
  // these imports into `pnpw_host` leaves it out.
  const abandonRing = () => {
    window.abandon();
    nttFlight.abandon();
    nttMany.abandon();
    flight.abandon();
  };
  return Object.defineProperty({
    pnpw_gpu_msm: request,
    pnpw_gpu_msm_submit: flight.submit,
    pnpw_gpu_msm_wait: flight.wait,
    pnpw_gpu_ntt: gpuNttImport(ring, getMem, nttBusy, meter, here),
    pnpw_gpu_ntt_submit: nttFlight.submit,
    pnpw_gpu_ntt_wait: nttFlight.wait,
    // Several transforms in one request (`gpuNttManyImports`). A module
    // that does not import them instantiates as before.
    pnpw_gpu_ntt_many_capacity: nttMany.capacity,
    pnpw_gpu_ntt_many_open: nttMany.open,
    pnpw_gpu_ntt_many_put: nttMany.put,
    pnpw_gpu_ntt_many_submit: nttMany.submit,
    pnpw_gpu_ntt_many_ready: nttMany.ready,
    pnpw_gpu_ntt_many_wait: nttMany.wait,
    pnpw_gpu_ntt_many_take: nttMany.take,
    pnpw_gpu_ntt_many_close: nttMany.close,
    pnpw_gpu_window_submit: window.submit,
    pnpw_gpu_window_wait: window.wait,
    // The ring's size in words: what the module slices a window into pieces by.
    pnpw_gpu_ring_words: () => (ring ? new Uint32Array(ring).length : 0),
    pnpw_gpu_msm_many: (sc, bs, n, jobs, out) => request(sc, bs, n, out, jobs),
    pnpw_gpu_register: (bs, n, out) => request(0, bs, n, out, 1, OP_REGISTER),
    pnpw_gpu_registered: (sc, id, offset, n, jobs, out) => request(sc, 0, n, out, jobs, OP_MSM, id, offset),
    pnpw_gpu_release: (id) => request(0, 0, 0, 0, 1, OP_RELEASE, id),
    pnpw_gpu_trim: () => request(0, 0, 0, 0, 1, OP_TRIM),
  }, "abandonRing", { value: abandonRing });
}

// -- cancel (ABI 6) -----------------------------------------------------
//
// A proof is one synchronous wasm call; the worker's queue does not turn until
// it returns, so the only thing a page can do to a running proof is write to
// memory the module polls. That memory is ONE Int32 in a SharedArrayBuffer —
// the "cell" — read by the module's `pnpw_host.pnpw_cancelled` import at every
// checkpoint (once per store block, and at the phase boundaries). A shared
// buffer exists only where the page is `crossOriginIsolated` (COOP/COEP; Node
// always has it); without it the cell is null, the import answers 0, and the
// page's only cancel is `worker.terminate()`. The two are told apart by name:
// `reason: "cancelled"` (the module stopped at a checkpoint — no unwinding on
// wasm32, so it aborted the instance, which is then condemned) and
// `reason: "terminated"` (the worker was killed; the browser closed its OPFS
// handles). Either way the store is reopenable afterwards
// (e2e/node/tests/cancel.test.mjs).
const CANCEL_CLEAR = 0;
const CANCEL_SET = 1;
// Deadline: the cell's third
// value. A deadline is a cancel from a clock, and the clock is read by the
// `pnpw_cancelled` import itself (`cancelImport(cell, clock)`): once
// `performance.now()` is past `clock.at` the entering instance's next
// checkpoint answers this — and stores it into the cell, so every thread
// instance and the page read the same reason. No timer, no worker: a
// blocked worker's loop never turns, but its checkpoints do. The page's
// `ProverCancel.run({deadlineMs})` stores the same value from a `setTimeout`
// (or terminates, without a cell). Either way `reason` is "deadline".
const CANCEL_DEADLINE = 2;
// How long a page waits, after setting the cell, for the worker to report the
// cancelled proof before it terminates the worker instead: a checkpoint is a
// block or an MSM away, seconds at most on the slowest host; a worker that has
// not answered in this long is not going to.
const CANCEL_GRACE_MS = 30000;

/**
 * The cancel cell: `Int32Array(1)` over a `SharedArrayBuffer`, or null when
 * this context has no shared memory (a page that is not cross-origin
 * isolated). `load()` makes one by default and hands it to every spawned
 * thread; the page gets it through `announceCancelCell` and sets it with
 * `Atomics.store` while the worker is blocked inside the proof.
 */
export function cancelCell() {
  if (typeof SharedArrayBuffer !== "function" || typeof Atomics !== "object") return null;
  try {
    return new Int32Array(new SharedArrayBuffer(4));
  } catch {
    return null;
  }
}

/**
 * The `pnpw_cancelled` import over `cell` (an `Int32Array`, or null → 0
 * unless a clock says otherwise) and, for the entering instance, over the
 * deadline `clock` (`deadlineClock()`): past `clock.at` the
 * import answers `CANCEL_DEADLINE`, records it in `clock.fired` and, with a
 * cell, stores it there for the threads and the page. Thread instances get
 * the cell alone (`runThread`): the entering instance drives every pass and
 * publishes the deadline into the cell at its own next checkpoint.
 */
export function cancelImport(cell, clock = null) {
  if (!cell && !clock) return () => 0;
  if (!clock) return () => Atomics.load(cell, 0);
  return () => {
    const v = cell ? Atomics.load(cell, 0) : clock.fired;
    if (v !== CANCEL_CLEAR) return v;
    if (performance.now() >= clock.at) {
      clock.fired = CANCEL_DEADLINE;
      if (cell) Atomics.store(cell, 0, CANCEL_DEADLINE);
      return CANCEL_DEADLINE;
    }
    return CANCEL_CLEAR;
  };
}

/** The deadline clock an instance's import reads: `at` (a `performance.now()`
 *  value, `Infinity` = none) and `fired` (0, or `CANCEL_DEADLINE` once it went off). */
export function deadlineClock() {
  return { at: Infinity, fired: CANCEL_CLEAR };
}

/** A cancelled, terminated or timed-out proof. `reason` is "cancelled" (the
 *  module stopped at a checkpoint), "terminated" (the worker was killed from
 *  outside) or "deadline" (the clock ran out — `how` says
 *  whether a checkpoint stopped it ("cell") or the worker was killed
 *  ("terminated")). */
export class PnpCancelledError extends Error {
  constructor(reason, extra = {}) {
    super(`pnp: proof ${reason}`);
    this.name = "PnpCancelledError";
    this.reason = reason;
    Object.assign(this, extra);
  }
}

/** The transaction's scratch ceiling is not met (`proveTransaction` /
 *  `estimateTransaction` with `scratchLimitBytes`, or the scratch ceiling a module was
 *  attached with): the scratch its proofs would put on the pool's scratch slot
 *  does not fit it — refused before any proof — or a proof outgrew its share
 *  while it ran. The module's `-30` (`pnpw_tx_scratch_limit`), distinct from
 *  the memory budget's refusal; `code` is -30, `detail` the module's text
 *  (the proof that needs most, its k, what it needs and the scratch ceiling), and the
 *  instance is whole afterwards (an ordinary failure, not a cancel). */
export class PnpScratchLimitError extends Error {
  constructor(message, detail = "") {
    super(message);
    this.name = "PnpScratchLimitError";
    this.code = TX_SCRATCH_LIMIT_CODE;
    this.detail = detail;
  }
}

/** The module's code for a refused or outgrown scratch ceiling (`pnp_wasm::tx::codes::SCRATCH_LIMIT`). */
export const TX_SCRATCH_LIMIT_CODE = -30;

// midnight-curves declares `getrandom` with its `js` feature for wasm32, so the
// module imports the wasm-bindgen placeholder namespace even though the proving
// path here never draws entropy — every seed is explicit, which is what makes
// the bytes reproducible. Hand back stubs that THROW rather than stubs that
// return zero: if that assumption is ever wrong we want a named exception, not
// a silently different proof.
function stubImports(module, extra = {}) {
  const imports = { ...extra };
  for (const { module: m, name } of WebAssembly.Module.imports(module)) {
    if (imports[m]?.[name] !== undefined) continue;
    imports[m] ??= {};
    imports[m][name] = () => {
      throw new Error(`pnp: unstubbed host import ${m}.${name} was called`);
    };
  }
  return imports;
}

/**
 * A store is `{ readInto(id, off, view) -> n, writeFrom(id, off, view) -> n,
 * flush(id), size(id), truncate(id, len) }`, all SYNCHRONOUS. `view` is a
 * `Uint8Array` over the module's linear memory, made per call; `readInto`
 * fills it from `off` and returns how many bytes it got (short at the end of
 * the blob, never an error), `writeFrom` writes it at `off` and returns how
 * many it wrote. The older `read(id, off, len) -> Uint8Array` /
 * `write(id, off, bytes)` pair is still accepted, and is the wrong shape for
 * the paged prover: every read allocates a JavaScript buffer of the
 * block's size — 128 MiB per block at the budgets a k=25 proof runs at —
 * outside the module's maximum memory (`maxPages`), and copies it twice. Both Chrome's
 * `FileSystemSyncAccessHandle.read/write` and Node's `fs.readSync/writeSync`
 * take a view over a `WebAssembly.Memory` buffer, shared or not (verified),
 * so a store has no reason to own a buffer at all.
 *
 * Synchronous is not a convenience here. A proof is one wasm call during which
 * the event loop never turns, so anything the prover reaches from inside a
 * proof cannot be a promise. In a browser the only store that satisfies this is
 * an OPFS `FileSystemSyncAccessHandle`, and only in a dedicated worker.
 *
 * `ring` is the `SharedArrayBuffer` from `pnp-ring.mjs` that a GPU agent is
 * serving, or null. Null is a supported configuration and not a degraded one:
 * the module answers every MSM with blst and `gpuStats()` says `gpu: 0`.
 * With a ring, `opts.gpuBusy` and `opts.gpuNttBusy` (`"wait"` or `"cpu"`)
 * say what a thread does when another holds the ring at an MSM or at a
 * transform, and `opts.gpuMeter` (`makeMeter()` from `pnp-ring.mjs`) takes
 * the request and device times `gpuStats()` then reports — see
 * `gpuHostImports`.
 *
 * The same "one wasm call, event loop never turns" fact is why the GPU cannot
 * live in THIS agent. `mapAsync` resolves on the calling agent's event loop, so
 * the agent that blocks must not be the agent that owns the device. That is the
 * entire reason there is a ring at all.
 */
export async function load(bytes, store = null, ring = null, opts = {}) {
  const maxPages = opts.maxPages ?? DEFAULT_MAX_PAGES;
  // `bytes` may be a `WebAssembly.Module` already compiled by
  // `compileModule` — once per page, streamed, and handed to this worker
  // (and to the next one after a cancel) through `postMessage` instead of
  // 15 MiB of bytes compiled again per worker. A Module carries no bytes to
  // parse, so the two things `load` reads off them come in `opts`:
  // `importedMin` (the import's minimum page count; `compileModule` gives
  // it) and, for an owned-memory build, the promise that `capOwnedMemory`
  // was applied at THIS `maxPages` before compiling.
  const precompiled = typeof WebAssembly.Module === "function" && bytes instanceof WebAssembly.Module;
  const module = precompiled ? bytes : await WebAssembly.compile(capOwnedMemory(bytes, maxPages));
  let inst;
  // The memory: the module's own export in the single-threaded build, or the
  // shared one this loader supplies (or is handed) when the module imports it.
  // Resolved once, after instantiation, and read through `mem` everywhere
  // below — `memory.grow` replaces `.buffer`, so views are made per call.
  let mem;
  const importsMemory = WebAssembly.Module.imports(module).some(
    (i) => i.module === "env" && i.name === "memory" && i.kind === "memory"
  );
  const shared = WebAssembly.Module.exports(module).some(i => i.name === "__tls_size");
  const importedMin = precompiled ? (opts.importedMin ?? null) : importedMemoryMin(bytes);
  const initialPages = opts.initialPages ?? Math.min(importedMin ?? DEFAULT_INITIAL_PAGES, maxPages);
  if (!Number.isInteger(initialPages) || initialPages < 0 || initialPages > maxPages)
    throw new RangeError("pnp: invalid initialPages");
  const memory = importsMemory
    ? opts.memory ??
      new WebAssembly.Memory({
        initial: initialPages,
        maximum: maxPages,
        shared,
      })
    : null;
  if (opts.memory && !importsMemory) throw new TypeError("pnp: module owns its memory");
  if (memory) validateMemoryLimit(memory, maxPages, shared);
  // Who starts a worker. A browser can do it from here; Node has no `Worker`
  // global and passes its own (`e2e/node/threads-gate.mjs`).
  const spawn = opts.spawn ?? (typeof Worker !== "undefined" ? browserSpawn : null);
  // The cancel cell (ABI 6): the caller's, or a fresh one where shared
  // memory exists, or null. `opts.cancel: null` asks for none.
  const cancel = opts.cancel === undefined ? cancelCell()
    : opts.cancel instanceof SharedArrayBuffer ? new Int32Array(opts.cancel)
    : opts.cancel ?? null;
  // Deadline: the clock this instance's import reads (`provePaged({deadlineMs})`).
  const clock = deadlineClock();
  // The exceptions the store threw in a call, for `Pnp.storeError()` (the
  // call's first: a step's failure, not what a later write that ignores its
  // own error threw after it), `storeErrorBlob()` (the blob it was about; null
  // for the entropy import) and `storeErrorList()` (the call's first 16):
  // the module only sees `-2`, and "the host store threw" is not a diagnosis.
  const storeErrors = { last: null, blob: null, all: [] };
  const noteStoreError = (e, blob) => {
    if (storeErrors.last === null) {
      storeErrors.last = e;
      storeErrors.blob = blob;
    }
    if (storeErrors.all.length < 16) storeErrors.all.push({ error: e, blob });
  };
  // The progress channel (ABI 6): what the module's `pnpw_progress`
  // / `pnpw_event` imports land in. See `progressChannel`.
  const progress = progressChannel(opts);
  const gpu = gpuHostImports(ring, () => mem, opts.gpuBusy, opts.gpuNttBusy ?? opts.gpuBusy, opts.gpuMeter ?? null);
  const host = {
    env: memory ? { memory } : {},
    pnpw_host: {
      pnpw_blob_read: (id, off, ptr, len) => {
        if (!store) return -1;
        try {
          // Straight into linear memory: no buffer of the block's size on
          // the JavaScript heap, no second copy. The view is made per call
          // because `memory.grow` replaces `.buffer`.
          if (store.readInto) return store.readInto(id, Number(off), new Uint8Array(mem.buffer, ptr, len));
          const got = store.read(id, Number(off), len);
          new Uint8Array(mem.buffer, ptr, got.length).set(got);
          return got.length;
        } catch (e) {
          noteStoreError(e, id);
          return -2;
        }
      },
      pnpw_blob_write: (id, off, ptr, len) => {
        if (!store) return -1;
        try {
          const src = new Uint8Array(mem.buffer, ptr, len);
          if (store.writeFrom) return store.writeFrom(id, Number(off), src);
          return store.write(id, Number(off), src);
        } catch (e) {
          noteStoreError(e, id);
          return -2;
        }
      },
      pnpw_blob_flush: (id) => {
        if (!store) return -1;
        try {
          store.flush(id);
          return 0;
        } catch (e) {
          noteStoreError(e, id);
          return -2;
        }
      },
      pnpw_blob_size: (id) => {
        if (!store) return -1n;
        try {
          return BigInt(store.size(id));
        } catch (e) {
          noteStoreError(e, id);
          return -2n;
        }
      },
      pnpw_blob_truncate: (id, len) => {
        if (!store) return -1;
        try {
          store.truncate(id, Number(len));
          return 0;
        } catch (e) {
          noteStoreError(e, id);
          return -2;
        }
      },
      // The host's CSPRNG, for the sealed scratch: `crypto.getRandomValues`
      // straight into linear memory —
      // the view is over the module's buffer, so the session key never
      // exists on the JavaScript heap. `OsRng` cannot reach this: the
      // module's `getrandom` is the wasm-bindgen `js` backend, whose
      // placeholder imports are the throwing stubs below. 64 KiB is the
      // platform's cap per call; the module asks for 40 bytes.
      //
      // On the threads build the memory is a SharedArrayBuffer, and the
      // Web Crypto spec (getRandomValues, step 2) has the browser throw a
      // TypeError for a view over shared memory — Chrome does ("The
      // provided ArrayBufferView value must not be shared"; observed in the
      // extension), Node does not, which is why
      // the Node threads gate never saw it. There the bytes go through a
      // private buffer of at most 64 KiB that is zeroed right after the
      // copy: the key is on the JavaScript heap for one `set`, not kept.
      pnpw_entropy: (ptr, len) => {
        try {
          const c = globalThis.crypto;
          if (!c || typeof c.getRandomValues !== "function") return -3;
          const shared = typeof SharedArrayBuffer !== "undefined" && mem.buffer instanceof SharedArrayBuffer;
          for (let at = 0; at < len; at += 65536) {
            const n = Math.min(65536, len - at);
            if (!shared) {
              c.getRandomValues(new Uint8Array(mem.buffer, ptr + at, n));
            } else {
              const tmp = new Uint8Array(n);
              c.getRandomValues(tmp);
              new Uint8Array(mem.buffer, ptr + at, n).set(tmp);
              tmp.fill(0);
            }
          }
          return 0;
        } catch (e) {
          noteStoreError(e, null);
          return -2;
        }
      },
      // Cooperative cancel (ABI 6): one `Atomics.load` per checkpoint on the
      // cell the page shares, or a constant 0 where there is no shared
      // memory. The same import goes to every spawned thread (`runThread`).
      pnpw_cancelled: cancelImport(cancel, clock),
      // Progress and events (ABI 6): called on the proving thread —
      // `pnpw_progress` no more often than ~100 ms or at a phase boundary
      // (the module throttles itself on the clock this returns), `pnpw_event`
      // as each event happens. Byte counts arrive as f64. Neither may throw:
      // an exception out of an import unwinds the proof.
      pnpw_progress: (phase, bytesDone, bytesPlanned, blocksDone) => progress.onProgress(phase, bytesDone, bytesPlanned, blocksDone),
      pnpw_event: (kind, a, b) => progress.onEvent(kind, a, b),
      // The host's clock for the module's own sub-stage timers (the window
      // loop's phases in `gpuStats`); no side effect, unlike `pnpw_progress`.
      pnpw_now_ms: () => (typeof performance !== "undefined" ? performance.now() : Date.now()),
      // The GPU, across the agent boundary — the same import every thread
      // gets, see `gpuMsmImport`.
      ...gpu,
      // A thread. rayon's spawn handler in `pnp_wasm::threads` lands here
      // once per worker with the pointer the worker must hand back to
      // `pnpw_worker_entry`. This call must NOT wait for the worker: the pool
      // is being built inside one synchronous call on this thread.
      //
      // The stack and the TLS block are allocated HERE, on the main instance,
      // because this is the instance whose allocator is known to be
      // initialised and whose TLS is known to be valid — a worker's is neither
      // until it has been given exactly these two things.
      pnpw_spawn: (thread) => {
        if (!memory || !spawn) return -1;
        try {
          const e = inst.exports;
          const tlsSize = e.__tls_size.value;
          const tlsAlign = e.__tls_align.value;
          const stack = e.pnpw_alloc(THREAD_STACK_BYTES, 16);
          const tls = e.pnpw_alloc(tlsSize, tlsAlign);
          if (!stack || !tls) return -2;
          // The ring goes with the thread. A `SharedArrayBuffer` is
          // transferable by reference through `postMessage`, so the worker
          // ends up on the SAME ring as this instance and its MSMs reach the
          // GPU agent instead of answering UNAVAILABLE.
          // The cancel cell goes with the thread too: a rayon worker's
          // checkpoint asks its own instance's import, which must read the
          // page's one cell.
          spawn({ module, memory, ring, gpuBusy: opts.gpuBusy, gpuNttBusy: opts.gpuNttBusy ?? opts.gpuBusy, gpuMeter: opts.gpuMeter ?? null, cancel, thread, stackTop: stack + THREAD_STACK_BYTES, tls });
          return 0;
        } catch (err) {
          return -3;
        }
      },
    },
  };
  const instance = await WebAssembly.instantiate(module, stubImports(module, host));
  inst = instance;
  mem = memory ?? instance.exports.memory;
  const pnp = new Pnp(instance, store, ring, mem);
  pnp.meter = opts.gpuMeter ?? null;
  // The ring back from what this instance's proving thread left with the
  // agent, when a proving call throws (`gpuHostImports`).
  pnp.abandonRing = gpu.abandonRing;
  pnp.storeErrors = storeErrors;
  // The progress channel this instance reports into (`Pnp.onProgress`,
  // `Pnp.onEvent`, `provePaged({onProgress, onEvent})`).
  pnp.progressChannel = progress;
  // The cell this instance (and its threads) poll; null without shared memory.
  pnp.cancel = cancel;
  // Deadline: the clock behind `provePaged({deadlineMs})`.
  pnp.deadline = clock;
  // The maximum memory this instance runs under: what `autoBudget` derives a
  // paged proof's total from when the caller gives none.
  pnp.maxPages = maxPages;
  pnp.profile = opts.profile ?? null;
  // The scratch sealing policy this instance opens every scratch under,
  // when the caller names one (the default is sealed).
  if (opts.scratchSealing != null) pnp.scratchSealing(opts.scratchSealing);
  return pnp;
}

function leb(n) {
  const out = [];
  do { const b = n % 128; n = Math.floor(n / 128); out.push(b | (n ? 128 : 0)); } while (n);
  return out;
}

/** Set the engine-enforced maximum memory on an owned wasm32 memory before compilation.
 * Preserve every other section byte for byte. No allocator cooperation needed:
 * memory.grow fails even in single-thread builds and after repeated proofs. */
export function capOwnedMemory(input, maxPages) {
  if (!Number.isInteger(maxPages) || maxPages < 1 || maxPages > 65536)
    throw new RangeError("pnp: invalid maxPages");
  const b = input instanceof ArrayBuffer ? new Uint8Array(input)
    : ArrayBuffer.isView(input) ? new Uint8Array(input.buffer, input.byteOffset, input.byteLength) : null;
  if (!b || b.length < 8) throw new TypeError("pnp: wasm bytes required");
  let at = 8;
  function read() {
    let n = 0, shift = 0;
    for (let i = 0; i < 5; i++) {
      if (at >= b.length) throw new RangeError("pnp: truncated wasm");
      const v = b[at++]; n += (v & 127) * 2 ** shift;
      if (!(v & 128)) return n;
      shift += 7;
    }
    throw new RangeError("pnp: invalid wasm integer");
  }
  while (at < b.length) {
    const start = at, id = b[at++], size = read(), end = at + size;
    if (end > b.length) throw new RangeError("pnp: truncated wasm section");
    if (id === 5) {
      if (read() !== 1) throw new TypeError("pnp: exactly one wasm memory required");
      const flags = read(), min = read();
      if (flags > 1) throw new TypeError("pnp: unsupported owned memory type");
      const max = Math.min(flags & 1 ? read() : 65536, maxPages);
      if (min > max) throw new RangeError("pnp: maxPages below module minimum");
      if (at !== end) throw new RangeError("pnp: invalid memory section");
      const payload = [1, 1, ...leb(min), ...leb(max)];
      const section = [5, ...leb(payload.length), ...payload];
      const out = new Uint8Array(start + section.length + b.length - end);
      out.set(b.subarray(0, start)); out.set(section, start);
      out.set(b.subarray(end), start + section.length);
      return out;
    }
    at = end;
  }
  return b;
}

/** The minimum page count the module's `env.memory` import declares, or
 *  null when the module imports no memory (or the bytes cannot be parsed).
 *  The JS API does not expose import limits; the import section does. */
export function importedMemoryMin(input) {
  const b = input instanceof ArrayBuffer ? new Uint8Array(input)
    : ArrayBuffer.isView(input) ? new Uint8Array(input.buffer, input.byteOffset, input.byteLength) : null;
  if (!b || b.length < 8) return null;
  let at = 8;
  const read = () => {
    let n = 0, shift = 0;
    for (let i = 0; i < 5; i++) {
      if (at >= b.length) throw new RangeError("pnp: truncated wasm");
      const v = b[at++]; n += (v & 127) * 2 ** shift;
      if (!(v & 128)) return n;
      shift += 7;
    }
    throw new RangeError("pnp: invalid wasm integer");
  };
  try {
    while (at < b.length) {
      const id = b[at++], size = read(), end = at + size;
      if (id === 2) {
        const count = read();
        for (let i = 0; i < count; i++) {
          const ml = read(); const mod = new TextDecoder().decode(b.subarray(at, at + ml)); at += ml;
          const nl = read(); const name = new TextDecoder().decode(b.subarray(at, at + nl)); at += nl;
          const kind = b[at++];
          if (kind === 0) read();                                   // func: type index
          else if (kind === 1) { read(); const f = read(); read(); if (f & 1) read(); } // table
          else if (kind === 2) { const f = read(); const min = read(); if (f & 1) read(); if (mod === "env" && name === "memory") return min; }
          else if (kind === 3) { read(); read(); }                  // global
          else return null;
        }
        return null;
      }
      at = end;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Compile the module ONCE, for every worker that will instantiate it.
 *
 * `load(bytes)` compiles whatever it is given, and a page that spawns a
 * prover worker per job (one after every cancel — the instance is
 * condemned, no unwinding on wasm32) paid `WebAssembly.compile` of 15.3
 * MiB in every one of them: +194 ms on a recent laptop, seconds on a
 * phone. A `WebAssembly.Module` clones through `postMessage` (the thread
 * workers already get theirs that way), so the page compiles here and
 * hands the Module to the worker — `load(module, store, ring, {importedMin,
 * maxPages})` — and keeps it for the next worker.
 *
 * `{url}` streams it: `WebAssembly.compileStreaming(fetch(url))` compiles
 * as the bytes arrive and lets the engine cache the compiled code against
 * the URL (Chrome does, from the second load on, for a response it can
 * cache). Two things stand between a URL and that path, and both are
 * decided from the module's first 64 KiB, read off a tee of the same
 * response before the compile starts: an owned-memory build (the
 * single-threaded module) must have its memory maximum rewritten to
 * `maxPages` by `capOwnedMemory` BEFORE it is compiled, which needs the
 * bytes — so that build is read whole and compiled from bytes, as before
 * (`streamed: false`); the threads build imports its memory, its bytes are
 * not touched, and it streams. A response without `Content-Type:
 * application/wasm` (what `compileStreaming` insists on) falls back the
 * same way. `{bytes}` skips the fetch and compiles as `load` would.
 *
 * Returns `{module, importedMin, bytes, streamed}`: the Module, the
 * imported memory's minimum page count (null for an owned-memory build —
 * pass it to `load` as `importedMin`), the byte length when known (the
 * `Content-Length`, or the bytes') and whether it streamed.
 */
export async function compileModule({ url = null, bytes = null, maxPages = DEFAULT_MAX_PAGES, fetchImpl = globalThis.fetch, keepBytes = false } = {}) {
  // `keepBytes`: an owned-memory build's bytes come back (`source`), so a host compiles it again at another maximum memory offline.
  const kept = (b) => (keepBytes ? { source: b } : {});
  if (bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    return { module: await WebAssembly.compile(capOwnedMemory(b, maxPages)), importedMin: importedMemoryMin(b), bytes: b.byteLength, streamed: false, ...kept(b) };
  }
  if (!url) throw new TypeError("pnp: compileModule needs a url or bytes");
  if (typeof fetchImpl !== "function") throw new TypeError("pnp: compileModule: no fetch available");
  const res = await fetchImpl(String(url));
  if (!res.ok) throw new Error(`pnp: ${url}: HTTP ${res.status}`);
  const length = Number(res.headers?.get?.("content-length")) || null;
  const type = (res.headers?.get?.("content-type") ?? "").split(";")[0].trim().toLowerCase();
  const canStream = typeof WebAssembly.compileStreaming === "function" && type === "application/wasm" && res.body && typeof res.body.tee === "function";
  if (!canStream) {
    const b = new Uint8Array(await res.arrayBuffer());
    return { module: await WebAssembly.compile(capOwnedMemory(b, maxPages)), importedMin: importedMemoryMin(b), bytes: b.byteLength, streamed: false, ...kept(b) };
  }
  // The tee: `head` reads the first MiB (the import section follows the
  // type section, tens of KiB for this module) and is cancelled; `body` is
  // untouched until the decision, so the tee buffers only what `head`
  // pulled. A prefix that does not reach the import section parses as
  // null and takes the bytes path: slower, never wrong.
  const [body, head] = res.body.tee();
  const prefix = await readPrefix(head, 1 << 20);
  const importedMin = importedMemoryMin(prefix);
  if (importedMin === null) {
    // Owned memory (or unparseable): the maximum must be rewritten before
    // compiling, so the rest of the response is read as bytes.
    const b = new Uint8Array(await new Response(body).arrayBuffer());
    return { module: await WebAssembly.compile(capOwnedMemory(b, maxPages)), importedMin: importedMemoryMin(b), bytes: b.byteLength, streamed: false, ...kept(b) };
  }
  const streamed = new Response(body, { status: res.status, statusText: res.statusText, headers: res.headers });
  const module = await WebAssembly.compileStreaming(streamed);
  return { module, importedMin, bytes: length, streamed: true };
}

/** The first `limit` bytes of a stream, then cancel it. */
async function readPrefix(stream, limit) {
  const reader = stream.getReader();
  const chunks = [];
  let got = 0;
  try {
    while (got < limit) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      got += value.byteLength;
    }
  } finally {
    reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(got);
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.byteLength; }
  return out;
}

// Import subtyping checks the supplied Memory's declared maximum, which the JS
// API cannot otherwise inspect. Checking current buffer length is insufficient.
function validateMemoryLimit(memory, maxPages, shared) {
  const payload = [1, 3, 101, 110, 118, 6, 109, 101, 109, 111, 114, 121,
    2, shared ? 3 : 1, 0, ...leb(maxPages)];
  const module = new WebAssembly.Module(new Uint8Array([
    0, 97, 115, 109, 1, 0, 0, 0, 2, ...leb(payload.length), ...payload,
  ]));
  new WebAssembly.Instance(module, {env: {memory}});
}

// -- a spawned thread ----------------------------------------------------------

// What a worker's instance answers. It never journals — the journal is the
// main instance's — and it never spawns. The GPU import is NOT a stub: it is
// the real one over the ring `pnpw_spawn` handed the thread (null when the
// host has no bridge, which answers UNAVAILABLE exactly as the main instance
// would). A stub here would condemn the bridge for the rest of the proof at
// the first MSM rayon schedules onto a worker.
const threadStubs = {
  pnpw_blob_read: () => -1,
  pnpw_blob_write: () => -1,
  pnpw_blob_flush: () => -1,
  pnpw_blob_size: () => -1n,
  pnpw_blob_truncate: () => -1,
  pnpw_spawn: () => -1,
  // A scratch is opened on the entering instance; a worker has no store
  // and draws no key.
  pnpw_entropy: () => -1,
  // Progress is reported by the entering instance (the passes run there);
  // a worker's instance has nothing to say. 0 = "no clock".
  pnpw_progress: () => 0,
  pnpw_event: () => {},
  pnpw_now_ms: () => 0,
  // A transform is offered on the entering instance (the pass thread); a
  // worker never reaches the ring for one.
  pnpw_gpu_ntt: () => -1,
  pnpw_gpu_ntt_submit: () => -1,
  pnpw_gpu_ntt_wait: () => -1,
  pnpw_gpu_ntt_many_capacity: () => 1,
  pnpw_gpu_ntt_many_open: () => -1,
  pnpw_gpu_ntt_many_put: () => -1,
  pnpw_gpu_ntt_many_submit: () => -1,
  pnpw_gpu_ntt_many_ready: () => 1,
  pnpw_gpu_ntt_many_wait: () => -1,
  pnpw_gpu_ntt_many_take: () => {},
  pnpw_gpu_ntt_many_close: () => {},
  pnpw_gpu_window_submit: () => -1,
  pnpw_gpu_window_wait: () => -1,
  pnpw_gpu_ring_words: () => 0,
};

/**
 * Run one rayon worker on this thread, forever.
 *
 * `msg` is exactly what `pnpw_spawn` handed the host's `spawn`: the compiled
 * module, the shared memory, the GPU ring (or null), the rayon thread pointer,
 * the top of the stack allocated for this worker and its TLS block. The three
 * steps are ordered and
 * none is optional: the stack pointer is set BEFORE the first call into the
 * instance (a call made on the linker's default stack would run on the main
 * instance's), `__wasm_init_tls` points `__tls_base` at this thread's block
 * (rayon's "which worker am I" is a thread-local), and only then does the
 * worker enter rayon's main loop, which returns when the pool is torn down —
 * i.e. never, for the global pool.
 */
export async function runThread({ module, memory, ring = null, gpuBusy = "wait", gpuNttBusy = gpuBusy, gpuMeter = null, cancel = null, thread, stackTop, tls }, { onReady } = {}) {
  // The cell arrives as the `Int32Array` the main instance made (a view over
  // a SharedArrayBuffer clones by reference) or as the bare buffer.
  const cell = cancel instanceof SharedArrayBuffer ? new Int32Array(cancel) : cancel;
  const instance = await WebAssembly.instantiate(
    module,
    stubImports(module, {
      env: { memory },
      // The cancel cell is the SAME one the main instance reads (ABI 6): a
      // checkpoint on this thread sees the page's store as soon as it lands.
      pnpw_host: { ...threadStubs, pnpw_cancelled: cancelImport(cell), ...gpuHostImports(ring, () => memory, gpuBusy, gpuNttBusy, gpuMeter) },
    })
  );
  const e = instance.exports;
  if (!(e.__stack_pointer instanceof WebAssembly.Global)) {
    throw new Error("pnp: the module does not export __stack_pointer; this is not a threads build");
  }
  e.__stack_pointer.value = stackTop;
  e.__wasm_init_tls(tls);
  // The last moment this thread can say anything: the next call never
  // returns. A host that wants to time a proof with every worker already up
  // counts these.
  if (onReady) onReady();
  e.pnpw_worker_entry(thread);
}

/** Create one thread worker. Call this from a context that is NOT about to
 *  block: in Chrome a nested worker starts through its parent's event loop,
 *  so a prover worker that spawns its own threads and then enters the
 *  synchronous proof never sees them start, and rayon — injecting from
 *  outside the pool — waits for ever (observed: 45 minutes, no
 *  row). The page creates them instead and relays `msg` here. */
export function spawnThreadWorker(msg, onReady, onError = console.error) {
  const w = new Worker(new URL("./pnp-loader.mjs", import.meta.url), {
    type: "module",
    name: THREAD_WORKER_NAME,
  });
  let ready = false;
  w.onerror = (ev) => onError(new Error(`pnp thread worker: ${ev.message ?? ev}`));
  w.onmessageerror = () => onError(new Error("pnp thread worker: message could not be cloned"));
  w.onmessage = (ev) => {
    if (ev.data?.pnpThreadError) onError(new Error(`pnp thread worker: ${ev.data.pnpThreadError}`));
    if (ev.data?.pnpThreadReady && !ready) {
      ready = true;
      if (onReady) onReady();
    }
  };
  try {
    w.postMessage(msg);
  } catch (err) {
    w.terminate();
    throw err;
  }
  return w;
}

/** Supervise a pool from its nonblocking parent page. threadsStart itself can
 * block in Rayon, so a timer/error handler in the prover cannot rescue it.
 * Dispose the entire wasm instance on failure; a partial pool cannot restart. */
export class ThreadWorkerSupervisor {
  constructor(prover, onFailure, { startupTimeoutMs = 15000 } = {}) {
    this.prover = prover;
    this.onFailure = onFailure;
    this.startupTimeoutMs = startupTimeoutMs;
    this.workers = [];
    this.closed = false;
    this.timer = null;
    prover.onerror = (ev) => this.fail(new Error(`prover worker: ${ev.message ?? ev}`));
    prover.onmessageerror = () => this.fail(new Error("prover worker: message could not be cloned"));
  }

  handle(msg) {
    if (this.closed) return true;
    if (msg?.pnpThreadsStarting) {
      if (this.timer === null) {
        this.timer = setTimeout(() => this.fail(new Error("thread pool startup timed out")), this.startupTimeoutMs);
      }
      return true;
    }
    if (msg?.pnpThreadsReady) {
      clearTimeout(this.timer);
      this.timer = null;
      return true;
    }
    if (!msg?.pnpThread) return false;
    try {
      this.workers.push(spawnThreadWorker(msg.pnpThread, () => {
        if (this.closed) return;
        try {
          this.prover.postMessage({ pnpThreadReady: true });
        } catch (err) {
          this.fail(err);
        }
      }, (err) => this.fail(err)));
    } catch (err) {
      this.fail(err);
    }
    return true;
  }

  fail(err) {
    if (this.closed) return;
    this.dispose();
    this.onFailure(err);
  }

  dispose() {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.timer);
    this.timer = null;
    for (const w of this.workers) w.terminate();
    this.workers.length = 0;
    this.prover.terminate();
  }
}

/** Called in the prover worker, with a ThreadWorkerSupervisor on its parent. */
export async function startThreadPool(pnp, threads) {
  if (!Number.isInteger(threads) || threads < 1) throw new Error("invalid thread count");
  let ready = 0;
  let onReady;
  const allReady = new Promise((resolve) => {
    onReady = (ev) => {
      if (ev.data?.pnpThreadReady && ++ready >= threads - 1) resolve();
    };
    self.addEventListener("message", onReady);
  });
  try {
    self.postMessage({ pnpThreadsStarting: true });
    const rc = pnp.threadsStart(threads);
    if (rc < 0) throw new Error(`threadsStart(${threads}) returned ${rc}`);
    if (threads > 1) await allReady;
    // The page learns the cancel cell here, with the pool: what it stores
    // into while this worker is blocked inside a proof (ABI 6).
    self.postMessage({ pnpThreadsReady: true, pnpCancelCell: pnp.cancel ? pnp.cancel.buffer : null });
    return pnp.threads();
  } finally {
    self.removeEventListener("message", onReady);
  }
}

/** Called in the prover worker: tell the page the cell it may store into
 *  (`{pnpCancelCell: SharedArrayBuffer | null}`). `startThreadPool` does it
 *  with the pool; a single-threaded worker calls this after `load`. */
export function announceCancelCell(pnp, post = (m) => self.postMessage(m)) {
  post({ pnpCancelCell: pnp.cancel ? pnp.cancel.buffer : null });
}

/**
 * The page's handle on a proof running in a worker: `cancel()` is
 * `Atomics.store` on the cell when the worker announced one, and
 * `worker.terminate()` when it did not — the page has no other way in. Feed
 * it every message from the worker (`handle` consumes the cell
 * announcement and the `pnpDone` that ends a job); `follow(signal)` wires
 * an `AbortSignal`; `reason` is what the cancel became.
 *
 * `run(request, {signal})` is the whole protocol as a promise: post the
 * request, resolve with the worker's `{pnpDone, ...}` message, and on abort
 * cancel — rejecting with a `PnpCancelledError` whose `reason` is
 * "cancelled" once the worker has reported the cancelled proof (so the
 * store's handles are closed and the latency is known), or "terminated" at
 * once when the worker was killed (no cell, or the grace ran out).
 */
export class ProverCancel {
  constructor(worker, { graceMs = CANCEL_GRACE_MS } = {}) {
    this.worker = worker;
    this.cell = null;
    this.reason = null;
    this.requestedAt = null;
    this.graceMs = graceMs;
    this.timer = null;
    this.waiters = [];
    // Deadline: how the proof was stopped ("cell" or "terminated") and
    // the `run({deadlineMs})` timer.
    this.how = null;
    this.deadlineTimer = null;
    this.deadlineMs = null;
  }

  /** Consume a worker message. True when it was ours. */
  handle(msg) {
    if (msg && "pnpCancelCell" in msg) {
      this.cell = msg.pnpCancelCell ? new Int32Array(msg.pnpCancelCell) : null;
      return !("pnpThreadsReady" in msg);
    }
    if (msg?.pnpDone) {
      clearTimeout(this.timer);
      this.timer = null;
      clearTimeout(this.deadlineTimer);
      this.deadlineTimer = null;
      const waiters = this.waiters.splice(0);
      for (const w of waiters) w(msg);
      return false;
    }
    return false;
  }

  /** Stop the proof. `why` is "cancel" (the default) or "deadline"
   *  (the cell gets `CANCEL_DEADLINE`, the reason is "deadline"
   *  whichever way it ends). Returns the reason it became. */
  cancel(why = "cancel") {
    if (this.reason) return this.reason;
    this.requestedAt = Date.now();
    clearTimeout(this.deadlineTimer);
    this.deadlineTimer = null;
    const deadline = why === "deadline";
    if (this.cell) {
      Atomics.store(this.cell, 0, deadline ? CANCEL_DEADLINE : CANCEL_SET);
      this.reason = deadline ? "deadline" : "cancelled";
      this.how = "cell";
      // A module outside every checkpoint for the whole grace is not going
      // to answer: kill it, and say so.
      this.timer = setTimeout(() => this.terminate(), this.graceMs);
    } else {
      if (deadline) this.reason = "deadline";
      this.terminate();
    }
    return this.reason;
  }

  terminate() {
    clearTimeout(this.timer);
    this.timer = null;
    clearTimeout(this.deadlineTimer);
    this.deadlineTimer = null;
    // A deadline keeps its name; everything else that ends here was killed.
    this.reason = this.reason === "deadline" ? "deadline" : "terminated";
    this.how = "terminated";
    try {
      this.worker.terminate();
    } catch {
      // A worker already gone is the outcome asked for.
    }
    const waiters = this.waiters.splice(0);
    for (const w of waiters) w(null);
  }

  /** Cancel on `signal`'s abort (or now, if already aborted). Returns the unlisten. */
  follow(signal) {
    if (!signal) return () => {};
    if (signal.aborted) {
      this.cancel();
      return () => {};
    }
    const onAbort = () => this.cancel();
    signal.addEventListener("abort", onAbort, { once: true });
    return () => signal.removeEventListener("abort", onAbort);
  }

  /** The next `pnpDone` from the worker, or null once it was terminated. */
  done() {
    return new Promise((resolve) => this.waiters.push(resolve));
  }

  /** `deadlineMs`: a `setTimeout` from the post to
   *  `cancel("deadline")` — the cell, or `terminate()` without one — and the
   *  rejection's `reason` is "deadline" (`how` tells which). */
  run(request, { signal, deadlineMs } = {}) {
    if (deadlineMs != null && !(Number.isFinite(deadlineMs) && deadlineMs >= 0)) {
      return Promise.reject(new RangeError(`pnp: deadlineMs must be a non-negative number, not ${deadlineMs}`));
    }
    // A signal aborted before the post: nothing is sent and nothing is
    // stopped — the worker is untouched (`follow` would otherwise cancel a
    // proof that was never posted, and with the waiter pushed after
    // `terminate()` had already drained the list, `run` would never settle).
    if (signal?.aborted) {
      return Promise.reject(new PnpCancelledError("cancelled", { before: true, how: null, requestedAt: Date.now() }));
    }
    const finished = this.done();
    const unlisten = this.follow(signal);
    if (!this.reason) {
      try {
        this.worker.postMessage(request);
      } catch (err) {
        unlisten();
        return Promise.reject(err);
      }
      if (deadlineMs != null) {
        this.deadlineMs = deadlineMs;
        this.deadlineTimer = setTimeout(() => this.cancel("deadline"), deadlineMs);
      }
    }
    return finished.then((msg) => {
      unlisten();
      clearTimeout(this.deadlineTimer);
      this.deadlineTimer = null;
      const extra = { requestedAt: this.requestedAt, how: this.how, deadlineMs: this.deadlineMs };
      if (this.how === "terminated" || msg === null) {
        throw new PnpCancelledError(this.reason === "deadline" ? "deadline" : "terminated", extra);
      }
      const reported = msg.reason === "cancelled" || msg.reason === "deadline" ? msg.reason : null;
      if (this.reason === "cancelled" || this.reason === "deadline" || reported) {
        const err = new PnpCancelledError(this.reason ?? reported, { ...extra, how: this.how ?? "cell", result: msg });
        if (msg.cancelLatencyMs != null) err.latencyMs = msg.cancelLatencyMs;
        throw err;
      }
      return msg;
    });
  }
}

function browserSpawn(msg) {
  if (typeof DedicatedWorkerGlobalScope !== "undefined" && self instanceof DedicatedWorkerGlobalScope) {
    // Inside a worker: hand the request up. The host listens for
    // `pnpThread` and calls `spawnThreadWorker` on the main thread, then
    // relays `pnpThreadReady` back so the caller can wait before proving.
    self.postMessage({ pnpThread: msg });
    return;
  }
  spawnThreadWorker(msg);
}

// This file, started as a worker by `browserSpawn`, IS the thread.
if (
  typeof self !== "undefined" &&
  typeof DedicatedWorkerGlobalScope !== "undefined" &&
  self instanceof DedicatedWorkerGlobalScope &&
  self.name === THREAD_WORKER_NAME
) {
  self.onmessage = (ev) => {
    runThread(ev.data, { onReady: () => self.postMessage({ pnpThreadReady: true }) }).catch((err) => {
      self.postMessage({ pnpThreadError: String(err?.stack ?? err) });
    });
  };
}

export class Pnp {
  constructor(instance, store, ring = null, memory = null) {
    this.e = instance.exports;
    this.store = store;
    this.ring = ring;
    // The GPU meter (`makeMeter`) when the host gave `load` one; `gpuStats`
    // folds its counters in.
    this.meter = null;
    // `load` sets it: the ring imports' `abandon`s (`gpuHostImports`).
    this.abandonRing = null;
    // Exported by the single-threaded build, imported (and shared) by the
    // threads build. Everything that reads linear memory goes through this.
    this.mem = memory ?? instance.exports.memory;
    const v = this.e.pnpw_abi_version();
    if (v !== 7) throw new Error(`pnp: module ABI ${v}, loader supports 7`);
    this.abi = v;
    // The ledger epoch the transaction entry points are called with
    // (`setLedgerVersion`): 9 until a host says 8 (ledger 8 is legacy, for
    // local networks); 8 on a module without the transaction prover, which
    // has no ledger 9 and no entry point that reads it.
    this.txLedgerVersion = typeof this.e.pnpw_prove_tx === "function" ? 9 : 8;
    // The cancel cell (`load` sets it) and, after a cancelled proof, the
    // reason this instance may not be called again.
    this.cancel = null;
    this.condemned = null;
    // Deadline: the clock `load` gives this instance's import, and the
    // blobs an aborted stream left partial (`installKeyFrom` /
    // `openSrsFrom` with a `signal`): id → bytes kept.
    this.deadline = null;
    this.partialBlobs = new Map();
  }

  /** Why the cell (or, without one, this instance's clock) says stop:
   *  "cancelled", "deadline", or null. */
  cancelReason() {
    const v = this.cancel ? Atomics.load(this.cancel, 0) : (this.deadline?.fired ?? CANCEL_CLEAR);
    return v === CANCEL_DEADLINE ? "deadline" : v !== CANCEL_CLEAR ? "cancelled" : null;
  }

  /** Whether the cell — or a fired deadline — says stop. False without either. */
  cancelRequested() {
    return this.cancelReason() !== null;
  }

  /** Ask the NEXT checkpoint to stop — from this worker, between calls
   *  (a page stores into the announced cell while the worker is blocked). */
  requestCancel() {
    if (!this.cancel) return false;
    Atomics.store(this.cancel, 0, CANCEL_SET);
    return true;
  }

  /** Clear a request that no proof consumed (a signal aborted before the
   *  call). An instance condemned by a cancelled proof stays condemned. */
  resetCancel() {
    if (this.cancel) Atomics.store(this.cancel, 0, CANCEL_CLEAR);
    if (this.deadline) {
      this.deadline.at = Infinity;
      this.deadline.fired = CANCEL_CLEAR;
    }
  }

  /** The synchronous proving call under the cell: what turns a trap at a
   *  checkpoint into a `PnpCancelledError` and condemns the instance. */
  #cancellable(what, signal, call, deadlineMs = null) {
    if (this.condemned) throw new Error(`pnp: ${what} on an instance condemned by a ${this.condemned} proof; load the module again`);
    if (signal?.aborted || this.cancelRequested()) throw new PnpCancelledError(this.cancelReason() ?? "cancelled", { before: true });
    // Deadline: the clock the import reads. Needs the import (ABI 6);
    // an older module has no checkpoint that asks, so the deadline would
    // silently not fire — refuse instead.
    if (deadlineMs != null) {
      if (!(Number.isFinite(deadlineMs) && deadlineMs >= 0)) throw new RangeError(`pnp: deadlineMs must be a non-negative number, not ${deadlineMs}`);
      if (this.abi < 6) throw new Error(`pnp: ${what}({deadlineMs}) needs an ABI 6 module (pnpw_cancelled imported); this one is ABI ${this.abi}`);
      if (!this.deadline) throw new Error(`pnp: ${what}({deadlineMs}): this instance has no deadline clock (loaded without load())`);
      this.deadline.at = performance.now() + deadlineMs;
    }
    // Only reachable if this worker's loop turns before the call — it
    // never does inside the call — but a listener costs nothing and keeps
    // the in-worker and page-side spellings the same.
    const onAbort = () => this.requestCancel();
    signal?.addEventListener("abort", onAbort, { once: true });
    const t0 = Date.now();
    try {
      return call();
    } catch (e) {
      // A call that threw did not make the wait of what it had left with
      // the agent — a window's last pieces, a transform or an MSM in
      // flight: the ring back first, whatever the reason (`gpuHostImports`).
      this.abandonRing?.();
      const reason = this.cancelReason();
      if (reason) {
        this.condemned = reason;
        throw new PnpCancelledError(reason, { cause: e, elapsedMs: Date.now() - t0, deadlineMs, how: "cell" });
      }
      throw e;
    } finally {
      signal?.removeEventListener("abort", onAbort);
      if (this.deadline) this.deadline.at = Infinity;
    }
  }

  /** The first exception the store threw inside a host call of the current
   *  (or last) paged or transaction call, or null: each such call starts
   *  without one. The module sees only `-2`; this is the reason. */
  storeError() {
    return this.storeErrors?.last ?? null;
  }

  /** The blob id `storeError()` was about (null where none was, or for the entropy import): which write the storage refused, by identity. */
  storeErrorBlob() {
    return this.storeErrors?.last ? this.storeErrors.blob ?? null : null;
  }

  /** Every exception the store threw in the current (or last) call, in order (its first 16), each with its blob id: `[{error, blob}]`. */
  storeErrorList() {
    return [...(this.storeErrors?.all ?? [])];
  }

  /**
   * Hide an attached location from the transaction calls from here on
   * (`hidden` true), or show it again (`pnpw_tx_hide`): a hidden location
   * finds no key material, while its attachment, its material and the warm
   * context over it stay; nothing else is detached. Returns whether the
   * module did it: false on a module without the export, or for a location
   * that is not attached.
   */
  /**
   * The bytes an attached location's key index would take
   * (`pnpw_tx_index_bytes`), read from its key's head before any install:
   * what a host makes room for when the storage refuses the slot. Null on a
   * module without the export, or where the module cannot size it (a
   * retained-line key, a location not attached).
   */
  txIndexBytes(location) {
    if (typeof this.e.pnpw_tx_index_bytes !== "function") return null;
    const n = this.e.pnpw_tx_index_bytes(this.#txLocation(location));
    return Number.isFinite(n) && n > 0 ? n : null;
  }

  txHide(location, hidden = true) {
    if (typeof this.e.pnpw_tx_hide !== "function") return false;
    const rc = this.e.pnpw_tx_hide(this.#txLocation(location), hidden ? 1 : 0);
    if (rc === 0) return true;
    if (rc === -22) return false;
    throw this.#txFail(`txHide(${location})`, rc);
  }

  /**
   * Install the GPU bridge as the MSM backend. Returns true if it took.
   *
   * `minPoints` is the size below which the round trip loses to blst outright.
   * It is the caller's number because the crossover is a property of the
   * device: measured through Dawn on this project's reference host it is near
   * 2^13, and a phone's is different. Pass what you measured.
   *
   * Calling this without a ring is not an error and not a no-op: the backend
   * installs, every request reports UNAVAILABLE once, and the bridge answers
   * everything with blst from then on. That is the same code path a device loss
   * takes, which is why it is worth being able to exercise deliberately.
   */
  gpuInstall(minPoints = 1 << 13, threadCap = 0, profile = null) {
    const ok = this.e.pnpw_gpu_install(minPoints, threadCap) === 0;
    if (ok && profile) this.e.pnpw_gpu_configure?.(profile.maxBatch, profile.baseCacheBytes);
    return ok;
  }

  gpuTrim() { this.e.pnpw_gpu_trim?.(); }

  /** Give the agent up for this instance (`pnpw_gpu_disable`): every MSM from here on is blst's. */
  gpuDisable() {
    return typeof this.e.pnpw_gpu_disable === "function" && this.e.pnpw_gpu_disable() === 0;
  }

  /**
   * Route the paged prover's in-memory transforms of `2^minLogN` elements and
   * up to the GPU agent (`pnpw_gpu_install_ntt`; needs `gpuInstall` first
   * and a ring that holds the block). `false` on a module without it or
   * when the bridge is not installed.
   */
  gpuInstallNtt(minLogN = 16) {
    if (typeof this.e.pnpw_gpu_install_ntt !== "function") return false;
    return this.e.pnpw_gpu_install_ntt(minLogN) === 0;
  }

  /**
   * After `gpuInstallNtt`: a class's list of one-block transforms and the
   * blocks of a four-step's block pass go to the agent in two halves, one
   * in flight while the one before it is written and the one after it read
   * (`pnpw_gpu_install_ntt_flight`). The same bytes. `false` on a module
   * without it, or without the transforms installed.
   */
  gpuInstallNttFlight() {
    if (typeof this.e.pnpw_gpu_install_ntt_flight !== "function") return false;
    return this.e.pnpw_gpu_install_ntt_flight() === 0;
  }

  /**
   * Route the paged prover's numerator windows to the GPU agent's program
   * interpreter (`pnpw_gpu_install_windows`; needs `gpuInstall` first). The
   * row loop is compiled once per proof into a program the device runs one
   * row a thread; a window the device declines runs on the CPU as before.
   * `false` on a module without it or when the bridge is not installed.
   */
  gpuInstallWindows() {
    if (typeof this.e.pnpw_gpu_install_windows !== "function") return false;
    return this.e.pnpw_gpu_install_windows() === 0;
  }

  /** `{installed, gpu, cpu, gave_up, busy, streams_gpu, stream_blocks, streams_cpu, ntt_gpu, ntt_cpu, ntt_flown, win_gpu, win_cpu, win_drained, win_drained_mid, win_cross}` — how many MSMs
   *  and transforms each side actually answered — and, with a meter, the
   *  milliseconds the threads spent inside their requests (`msmMs`, `nttMs`)
   *  and the agent inside the device (`msmDeviceMs`, `nttDeviceMs`). A
   *  performance number taken with `gpu: 0` is a CPU number. */
  gpuStats() {
    const n = this.e.pnpw_gpu_stats(0);
    const s = JSON.parse(this.text(this.e.pnpw_result_ptr(), n));
    return this.meter ? Object.assign(s, readMeter(this.meter)) : s;
  }

  /** Zero the meter's counters (between measured runs). */
  gpuMeterReset() {
    if (this.meter) new Int32Array(this.meter).fill(0);
  }

  /** Linear memory in MiB. `memory.grow` is one-way, so this is a high-water
   *  mark by construction, not a current occupancy. */
  memMiB() {
    return this.mem.buffer.byteLength / (1024 * 1024);
  }

  memPages() {
    return this.mem.buffer.byteLength / PAGE;
  }

  bytes(ptr, len) {
    return new Uint8Array(this.mem.buffer, ptr, len).slice();
  }

  text(ptr, len) {
    // `.slice()` first: a `TextDecoder` refuses a view over a
    // SharedArrayBuffer, which is what the threads build's memory is.
    return new TextDecoder().decode(new Uint8Array(this.mem.buffer, ptr, len).slice());
  }

  // -- threads -------------------------------------------------------------

  /**
   * Build the rayon pool with `n` threads: this one plus `n - 1` workers.
   *
   * Must be the FIRST call after `load` — a proof or a setup before it builds
   * rayon's single-thread fallback and the size is then fixed. Returns the
   * pool size, or a negative code: -6 this is not a threads build, -7 a pool
   * already exists, -8 the host could not spawn.
   */
  threadsStart(n) {
    return this.e.pnpw_threads_start(n);
  }

  /** Threads the next proof will run on. 1 until `threadsStart` succeeds. */
  threads() {
    return this.e.pnpw_threads();
  }

  /** Whether the module imports a shared memory — the threads build. */
  sharedMemory() {
    return this.mem.buffer instanceof SharedArrayBuffer;
  }

  // -- the journal ---------------------------------------------------------

  /** Attach the journal to an OPFS file the host has already opened. Returns
   *  the number of records that survived the last kill. */
  journalAttach(id) {
    return this.e.pnpw_journal_attach(id);
  }

  /** Attach a journal that is explicitly NOT durable. Never the shipping path. */
  journalAttachMemory() {
    return this.e.pnpw_journal_attach_memory();
  }

  journal() {
    return {
      records: this.e.pnpw_journal_records(),
      torn: this.e.pnpw_journal_torn() === 1,
      durable: this.e.pnpw_journal_durable() === 1,
      flushes: this.e.pnpw_journal_flushes(),
    };
  }

  // -- proving -------------------------------------------------------------

  /**
   * One proof, with the intent journalled and flushed before the attempt.
   *
   * `t_ms` is passed in because `Instant::now()` panics on this target — the
   * module cannot read a clock at all.
   */
  prove({ witnessBytes = 24, seed = 7, tx = 0, step = 0, k = 13, proverKind = "auto", signal, deadlineMs = null } = {}) {
    this.#stand("pnpw_prove");
    // The fastest path: with a store attached
    // and a module that has the paged prover, the same goldens go through
    // the paged prover under a budget the host derives — the key written to
    // the store, its index installed (or reopened), the SRS opened where it
    // lies in the key file, the scratch in a RAM tier — and the bytes are
    // the resident prover's (`gate.mjs` holds the two equal). `proverKind:
    // "resident"` is the A/B: the resident fixture prover, as before.
    if (proverKind === "auto" && this.store && this.abi >= 5 && this.e.pnpw_budget_split) {
      const t0 = Date.now();
      const kk = this.goldenKeyWrite({ witnessBytes, seed, id: POOL.key });
      const key = this.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: this.budgetPlan({ k: kk, budgetBytes: 0 }).blockRows });
      const srs = this.openSrs({ id: POOL.key, offset: 12 });
      try {
        const r = this.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, seed, mode: "golden", threads: 0, signal, deadlineMs });
        return { ...r, proverKind: "paged", k: kk, setupMs: Math.max(0, Date.now() - t0 - r.ms), keyReopened: key.reopened };
      } finally {
        if (!this.condemned) {
          this.keyRelease(key.handle);
          this.srsRelease(srs);
        }
      }
    }
    if (proverKind !== "auto" && proverKind !== "resident") throw new Error(`pnp: unknown proverKind ${proverKind}`);
    const t0 = Date.now();
    // Under the same cell as `provePaged`: the resident prover's checkpoints
    // (the seam's, at every MSM tile) read it too.
    const len = this.#cancellable("prove", signal, () => this.e.pnpw_prove(witnessBytes, seed, tx, step, k, t0), deadlineMs);
    if (len < 0) throw new Error(`pnp: prove failed with ${len}`);
    return {
      len,
      ms: Date.now() - t0,
      digest: this.text(this.e.pnpw_digest_hex_ptr(), 64),
      peakMiB: this.memMiB(),
      proverKind: "resident",
    };
  }

  /**
   * One proof against a published `bls_filecoin_2p<k>` SRS.
   *
   * `srs` is copied into the module once and the raw allocation is released
   * after key preparation. Linear memory cannot shrink, but that allocation
   * can be reused by the proof. Use prepareWithSrs for repeated proofs.
   *
   * The digest will NOT equal the committed goldens and is not meant to: those
   * were recorded through `unsafe_setup`. What it must equal is what every
   * other host produces from the same file.
   */
  proveWithSrs(srs, { witnessBytes = 24, seed = 7 } = {}) {
    this.#stand("pnpw_prove_with_srs");
    const ptr = this.e.pnpw_input_ptr(srs.length);
    new Uint8Array(this.mem.buffer, ptr, srs.length).set(srs);
    const t0 = Date.now();
    const len = this.e.pnpw_prove_with_srs(srs.length, witnessBytes, seed);
    if (len < 0) throw new Error(`pnp: prove_with_srs failed with ${len}`);
    return {
      len,
      ms: Date.now() - t0,
      digest: this.text(this.e.pnpw_digest_hex_ptr(), 64),
      peakMiB: this.memMiB(),
    };
  }

  /** Prepare deterministic test parameters once. Test-only: unsafe_setup. */
  prepareGolden({ witnessBytes = 24, seed = 7 } = {}) {
    if (!this.e.pnpw_prepare_golden) throw new Error("pnp: module lacks prepared keys; rebuild wasm");
    const start = performance.now();
    const id = this.e.pnpw_prepare_golden(witnessBytes, seed);
    return this.#prepared(id, witnessBytes, performance.now() - start, seed);
  }

  /** Own a key prepared from the exact published SRS and selected quotient.
   * One live key per module; release it before preparing another. */
  prepareWithSrs(srs, { witnessBytes = 24, seed = 7 } = {}) {
    if (!this.e.pnpw_prepare_srs) throw new Error("pnp: module lacks prepared keys; rebuild wasm");
    const start = performance.now();
    if (srs.buffer === this.mem.buffer) srs = srs.slice();
    const ptr = this.e.pnpw_input_ptr(srs.length);
    new Uint8Array(this.mem.buffer, ptr, srs.length).set(srs);
    const id = this.e.pnpw_prepare_srs(srs.length, witnessBytes, seed);
    return this.#prepared(id, witnessBytes, performance.now() - start, seed);
  }

  #prepared(id, witnessBytes, prepareMs, defaultSeed) {
    if (id < 0) throw new Error(`pnp: prepare failed with ${id}`);
    let released = false;
    const check = () => { if (released) throw new Error("pnp: prepared key was released"); };
    const result = (len, start) => {
      if (len < 0) throw new Error(`pnp: prepared prove failed with ${len}`);
      return { len, ms: Date.now() - start, digest: this.text(this.e.pnpw_digest_hex_ptr(), 64), peakMiB: this.memMiB() };
    };
    return Object.freeze({
      prepareMs,
      witnessBytes,
      // Deterministic saved witness and proof RNG, for conformance only.
      proveGolden: ({ seed = defaultSeed, tx = 0, step = 0 } = {}) => {
        check();
        const start = Date.now();
        return result(this.e.pnpw_prove_prepared_golden(id, seed, tx, step, start), start);
      },
      prove: ({ witness, randomness, tx = 0, step = 0 } = {}) => {
        check();
        if (!(witness instanceof Uint8Array) || witness.length !== witnessBytes) throw new Error(`pnp: expected ${witnessBytes} witness bytes`);
        // No implicit seeded randomness on this API. The host provides entropy.
        if (!(randomness instanceof Uint8Array) || randomness.length !== 32) throw new Error("pnp: expected 32 fresh randomness bytes");
        // They may alias linear memory (including INPUT). Snapshot before
        // input_ptr clears/reallocates it or memory.grow detaches the views.
        witness = witness.slice();
        randomness = randomness.slice();
        const start = Date.now();
        const n = 32 + witnessBytes;
        const ptr = this.e.pnpw_input_ptr(n);
        const input = new Uint8Array(this.mem.buffer, ptr, n);
        input.set(randomness);
        input.set(witness, 32);
        return result(this.e.pnpw_prove_prepared(id, n, tx, step, start), start);
      },
      release: () => {
        if (released) return;
        const rc = this.e.pnpw_prepared_release(id);
        if (rc < 0) throw new Error(`pnp: release failed with ${rc}`);
        released = true;
      },
    });
  }

  /** Peak live bytes for the SETUP half alone, measured in isolation. */
  setupPeak({ witnessBytes = 24, seed = 7 } = {}) {
    this.#stand("pnpw_setup_only");
    this.e.pnp_metrics_reset_peak_live();
    const rc = this.e.pnpw_setup_only(witnessBytes, seed);
    if (rc < 0) throw new Error(`pnp: setup_only failed with ${rc}`);
    return this.e.pnp_metrics_peak_live_bytes();
  }

  proof() {
    return this.bytes(this.e.pnpw_proof_ptr(), this.e.pnpw_proof_len());
  }

  // -- planning ------------------------------------------------------------

  #input(obj) {
    const b = new TextEncoder().encode(JSON.stringify(obj));
    const ptr = this.e.pnpw_input_ptr(b.length);
    new Uint8Array(this.mem.buffer, ptr, b.length).set(b);
    return b.length;
  }

  #result() {
    return JSON.parse(this.text(this.e.pnpw_result_ptr(), this.e.pnpw_result_len()));
  }

  /** The four-proof shielded transfer, planned for the facts you hand it. */
  planTransaction(facts) {
    const n = this.#input(facts);
    const rc = this.e.pnpw_plan_transaction(n);
    if (rc < 0) throw new Error(`pnp: plan failed with ${rc}`);
    return this.#result();
  }

  planOne(facts, k) {
    const n = this.#input(facts);
    const rc = this.e.pnpw_plan_one(n, k);
    if (rc < 0) throw new Error(`pnp: plan failed with ${rc}`);
    return this.#result();
  }

  // -- an arbitrary circuit size -------------------------------------------

  /** Forecast SRS bytes for `2^k`, without building one. `null` on a module
   *  without the synthetic path. */
  syntheticSrsBytes(k) {
    return this.e.pnpw_synthetic_srs_bytes ? this.e.pnpw_synthetic_srs_bytes(k) : null;
  }

  /**
   * Prove the narrow control circuit at an arbitrary `k`.
   *
   * NOT a proof anyone should compare to anything: seeded trapdoor SRS, a
   * circuit no Midnight relation matches, no golden. It exists so `k` can be a
   * knob — every other entry point here takes a witness size and lets the
   * circuit pick its own k (24 and 128 are k=13, 512 is k=15).
   *
   * **This can kill the instance.** Running out of linear memory on this target
   * aborts, which is a trap, and a trapped instance is dead. Give every `k` a
   * fresh module and treat the throw as the measurement.
   */
  syntheticProve({ k, seed = 7 } = {}) {
    if (!this.e.pnpw_synthetic_prove) throw new Error("pnp: module has no synthetic path");
    const t0 = Date.now();
    const len = this.e.pnpw_synthetic_prove(k, seed);
    if (len < 0) throw new Error(`pnp: synthetic k=${k} rejected with ${len}`);
    return { len, ms: Date.now() - t0, digest: this.text(this.e.pnpw_digest_hex_ptr(), 64) };
  }

  /**
   * Build the key for `k` and keep it, as a host that downloaded one would.
   *
   * The pair to use for the number that matters: prepare, reset the peak, then
   * `syntheticProvePrepared`. What that reports is the proving phase's own
   * high-water WITH the key resident — a real circuit's key is read from a
   * file, never generated on the device, so any figure that includes keygen is
   * answering a question nobody asks.
   */
  syntheticPrepare({ k, seed = 7 } = {}) {
    if (!this.e.pnpw_synthetic_prepare) throw new Error("pnp: module has no synthetic path");
    const rc = this.e.pnpw_synthetic_prepare(k, seed);
    if (rc < 0) throw new Error(`pnp: synthetic prepare k=${k} rejected with ${rc}`);
    return true;
  }

  /** Prove from the retained key. */
  syntheticProvePrepared({ seed = 7 } = {}) {
    if (!this.e.pnpw_synthetic_prove_prepared) throw new Error("pnp: module has no synthetic path");
    const t0 = Date.now();
    const len = this.e.pnpw_synthetic_prove_prepared(seed);
    if (len < 0) throw new Error(`pnp: nothing prepared (${len})`);
    return { len, ms: Date.now() - t0, digest: this.text(this.e.pnpw_digest_hex_ptr(), 64) };
  }

  syntheticRelease() { this.e.pnpw_synthetic_release?.(); }

  /**
   * Build the key for `k` and write it to host blob `blobId`, keeping nothing.
   *
   * The store handed to `load()` is where it lands. This is the half a device
   * never runs: keys are produced once, elsewhere, and shipped.
   */
  syntheticKeyWrite({ k, seed = 7, blobId = 2 } = {}) {
    if (!this.e.pnpw_synthetic_key_write) throw new Error("pnp: module has no key blob path");
    const rc = this.e.pnpw_synthetic_key_write(k, seed, blobId);
    if (rc < 0) throw new Error(`pnp: key write k=${k} failed with ${rc}`);
    return true;
  }

  /**
   * Read a key from host blob `blobId` and retain it — what a device does.
   *
   * A process that does only this and then proves is the only one whose memory
   * figure describes a real prover: it never generates a key, and generation is
   * the phase that ends the climb at k=21 while the SRS is still under 0.4 GiB.
   */
  syntheticKeyRead({ blobId = 2 } = {}) {
    if (!this.e.pnpw_synthetic_key_read) throw new Error("pnp: module has no key blob path");
    const rc = this.e.pnpw_synthetic_key_read(blobId);
    if (rc < 0) throw new Error(`pnp: key read failed with ${rc}`);
    return true;
  }

  /**
   * Read a production-shaped key from host blob `blobId`. Returns its `k`.
   *
   * The key is written by `pnp-workload`'s `real_key` example, natively —
   * at these sizes it cannot be generated on this target at all, and a device
   * never generates one either.
   */
  realKeyRead({ blobId = 3 } = {}) {
    if (!this.e.pnpw_real_key_read) throw new Error("pnp: module has no production key path");
    const k = this.e.pnpw_real_key_read(blobId);
    if (k < 0) throw new Error(`pnp: production key read failed with ${k}`);
    return k;
  }

  /** Prove the production-shaped circuit from the key just read. */
  realProvePrepared({ seed = 7 } = {}) {
    if (!this.e.pnpw_real_prove_prepared) throw new Error("pnp: module has no production key path");
    const t0 = Date.now();
    const len = this.e.pnpw_real_prove_prepared(seed);
    if (len < 0) throw new Error(`pnp: nothing loaded (${len})`);
    return { len, ms: Date.now() - t0, digest: this.text(this.e.pnpw_digest_hex_ptr(), 64) };
  }

  /**
   * Prove, releasing the key's Lagrange columns at the phase boundary.
   *
   * Half the key is dead once the quotient starts. Handing it over is worth
   * about a quarter of the peak — and on this host the peak is permanent, so
   * it is a quarter of what the tab is charged for afterwards.
   *
   * **The loaded key is spent**: call `realKeyRead` again for another proof.
   */
  realProveReleasing({ seed = 7 } = {}) {
    if (!this.e.pnpw_real_prove_releasing) throw new Error("pnp: module has no releasing path");
    const t0 = Date.now();
    const len = this.e.pnpw_real_prove_releasing(seed);
    if (len < 0) throw new Error(`pnp: nothing loaded (${len})`);
    return { len, ms: Date.now() - t0, digest: this.text(this.e.pnpw_digest_hex_ptr(), 64) };
  }

  /**
   * Prove with the classified quotient columns spilled to a host blob, a
   * window at a time — what makes the resident set independent of `k`.
   *
   * `reach` is the circuit's rotation span: six rows on the production shape,
   * measured. The window is the row chunk plus that on either side, so 47
   * columns cost about 1.5 MiB whatever `k` is.
   */
  realProveSpilled({ seed = 7, blobId = 4, reach = 8 } = {}) {
    if (!this.e.pnpw_real_prove_spilled) throw new Error("pnp: module has no spilled path");
    const t0 = Date.now();
    const len = this.e.pnpw_real_prove_spilled(seed, blobId, reach);
    if (len < 0) throw new Error(`pnp: spilled prove failed with ${len}`);
    return { len, ms: Date.now() - t0, digest: this.text(this.e.pnpw_digest_hex_ptr(), 64) };
  }

  realRelease() { this.e.pnpw_real_release?.(); }

  /** The setup half alone, so the peak can be split. Same trap warning. */
  syntheticSetup({ k, seed = 7 } = {}) {
    if (!this.e.pnpw_synthetic_setup) throw new Error("pnp: module has no synthetic path");
    const rc = this.e.pnpw_synthetic_setup(k, seed);
    if (rc < 0) throw new Error(`pnp: synthetic k=${k} rejected with ${rc}`);
    return true;
  }

  // -- admission -----------------------------------------------------------

  /** Bytes of a key's head to fetch, or `null` on a module without admission. */
  admitHeadBytes() {
    return this.e.pnpw_admit_head_bytes ? this.e.pnpw_admit_head_bytes() : null;
  }

  /**
   * Describe the circuit behind a proving key WITHOUT fetching the key.
   *
   * `head` is the first `admitHeadBytes()` bytes of the `.prover` file,
   * `fileLen` its total size, and `gzipIsize` the little-endian uint32 in its
   * LAST FOUR bytes. `fetchKeyRanges` does both reads over HTTP; a host with a
   * local file does the same two reads itself.
   *
   * For `zswap/spend` that is 8 200 bytes of 11 020 001 — a factor of 1 344.
   */
  describeKey(head, fileLen, gzipIsize) {
    if (!this.e.pnpw_describe_key) throw new Error("pnp: module has no admission ABI");
    const bytes = head instanceof Uint8Array ? head : new Uint8Array(head);
    const ptr = this.e.pnpw_input_ptr(bytes.length);
    new Uint8Array(this.mem.buffer, ptr, bytes.length).set(bytes);
    const rc = this.e.pnpw_describe_key(bytes.length, Number(fileLen), gzipIsize >>> 0);
    if (rc < 0) throw new Error(`pnp: describeKey failed with ${rc}`);
    return this.#result();
  }

  /**
   * Can this host prove that circuit, and if not, what is missing?
   *
   * `descriptor` comes from `describeKey`. `facts` is the same object
   * `planOne` takes — what only JavaScript can see (`probeBrowser`'s output
   * under `browser`, `hardwareConcurrency`, the GPU class) — because the module
   * probes the rest of the host itself. `{}` is valid.
   *
   * The answer carries `feasibility`, the full `plan` with its trace, and a
   * `missing` array whose every entry has an amount attached.
   *
   * It never refuses. A prediction that does not fit comes back as a shortfall
   * in bytes, because completion is the requirement.
   */
  admit({ descriptor, facts = {}, resources = {}, intent = "interactive" }) {
    if (!this.e.pnpw_admit) throw new Error("pnp: module has no admission ABI");
    // On a paged host `resources` is `pagedResources(...)`'s object: the
    // budget, the scratch directory, the advisory free space and whether the
    // key index is installed (see `admitPaged`).
    const n = this.#input({ descriptor, facts, resources, intent });
    const rc = this.e.pnpw_admit(n);
    if (rc < 0) throw new Error(`pnp: admit failed with ${rc}`);
    return this.#result();
  }

  /**
   * `admit` for a paged host: the same answer, with `resources` built by
   * `pagedResources` from the budget the caller will hand `provePaged`. The
   * answer's `route` is `"in-core"` when the resident prover fits the budget,
   * `"paged"` when only the paged floor does (and the scratch fits the free
   * space), `"neither"` otherwise; `verdict` is the sentence, `paged` the
   * model (floor by phase, disk, I/O, time).
   */
  async admitPaged({ descriptor, facts = {}, intent = "interactive", ...paged }) {
    const resources = await pagedResources(paged);
    return this.admit({ descriptor, facts, resources, intent });
  }

  configureSrsCache(bytes) {
    if (!this.e.pnpw_srs_cache_configure) return false;
    const rc = this.e.pnpw_srs_cache_configure(bytes);
    if (rc < 0) throw new Error(`pnp: SRS cache configuration failed with ${rc}`);
    return true;
  }

  trimSrsCache() { this.e.pnpw_srs_cache_trim?.(); }
  srsCacheStats() {
    if (!this.e.pnpw_srs_cache_stats) return null;
    this.e.pnpw_srs_cache_stats(); return this.#result();
  }
  enableDiagnostics(enabled = true) { this.e.pnpw_diagnostics_enable?.(+enabled); }
  takeDiagnostics() {
    if (!this.e.pnpw_diagnostics_take) return [];
    this.e.pnpw_diagnostics_take(); return this.#result();
  }

  // -- the paged prover (ABI 5) ------------------------------------------------
  //
  // Everything of size `n` lives in the store the module was loaded with:
  // the key index (both forms of every key column), the SRS (the published
  // file, read where it lies) and the scratch. The module holds the key's
  // head and one block at a time, sized from `budgetBytes`. Handles are
  // `i32`s the module hands out and takes back; a stale one is refused.

  #paged(name) {
    if (this.abi < 5 || !this.e[name]) throw new Error(`pnp: module has no paged prover (ABI ${this.abi}); rebuild wasm`);
    this.#scopeStoreError();
  }

  /** A call begins: the store's last exception is this call's from here, not one an earlier call left (`storeError()`, the `(store: …)` of a failure). */
  #scopeStoreError() {
    if (this.storeErrors) {
      this.storeErrors.last = null;
      this.storeErrors.blob = null;
      this.storeErrors.all = [];
    }
  }

  /** The reason for the last negative code from the paged path. */
  pagedError() {
    if (!this.e.pnpw_paged_error) return "";
    const n = this.e.pnpw_paged_error();
    return n > 0 ? this.text(this.e.pnpw_result_ptr(), n) : "";
  }

  #pagedFail(what, rc) {
    const why = this.pagedError();
    const host = this.storeError();
    return new Error(`pnp: ${what} failed with ${rc}${why ? `: ${why}` : ""}${host ? ` (store: ${host.message ?? host})` : ""}`);
  }

  /**
   * The scratch sealing policy of every scratch this instance
   * opens from now on — `storeOpen` / `storeOpenTiered` / `provePaged`'s
   * own store, a resumable set's scratch and journal, the transaction
   * host's slots: `"sealed"` (the default: ciphertext under a
   * fresh key from `crypto.getRandomValues` per scratch, held only in the
   * module's memory), `{key}` (ciphertext under the page's own 32-byte key
   * — every scratch under it, each with its own random session id; the
   * key is copied into the input buffer for the call and zeroed after),
   * or `"plain"` (no cipher: a proof's witness-derived rows land in OPFS
   * as they are — only for a host that has decided its storage needs
   * none). A store already open keeps the policy it was opened under; a
   * `pnp_tx` prover already built is rebuilt at its next call. The
   * proof's bytes are the same under every policy. `"sealed"` is a no-op
   * on a module from before the option; anything else needs the
   * `pnpw_scratch_sealing` export.
   */
  scratchSealing(sealing) {
    const { mode, keyLen } = this.#sealingArgs(sealing);
    if (typeof this.e.pnpw_scratch_sealing !== "function") {
      if (mode === 0) return;
      throw new Error("pnp: module has no scratch sealing option (pnpw_scratch_sealing); rebuild wasm");
    }
    const rc = this.#withSealingKey(sealing, () => this.e.pnpw_scratch_sealing(mode, keyLen));
    if (rc < 0) throw this.#pagedFail(`scratchSealing(${typeof sealing === "string" ? sealing : "{key}"})`, rc);
    this.instanceSealingMode = mode;
  }

  /**
   * The store the class forms of the key's own columns (fixed,
   * permutation — functions of the public proving key) go to for one
   * proof, over host blob `publicId` — `publicSealing` "authenticated"
   * (the default: the rows as they are, each chunk tagged, so an altered
   * chunk is refused as a sealed one is) or "plain" (no tag); `null` when
   * not taken. Taken
   * where it pays: the module has `pnpw_public_store`, the scratch is
   * sealed (a plain scratch has no cipher to save), and the scratch
   * reaches the blob — on the auto path the split's route is "paged" (a
   * proof whose scratch fits its RAM tier seals nothing; its key bands
   * would only move from memory to OPFS). `publicScratch: true` takes it
   * whenever the module can, `false` never.
   */
  #openPublic({ publicId, publicScratch, publicSealing = "authenticated", plan, sealingMode }) {
    if (publicId == null || publicScratch === false) return null;
    if (typeof this.e.pnpw_public_store !== "function") {
      if (publicScratch === true) throw new Error("pnp: module has no public store (pnpw_public_store); rebuild wasm");
      return null;
    }
    if (publicScratch !== true) {
      if (sealingMode === 2) return null;
      if (plan && plan.route !== "paged") return null;
    }
    if (publicSealing !== "authenticated" && publicSealing !== "plain") throw new TypeError(`pnp: publicSealing is "authenticated" or "plain" (got ${JSON.stringify(publicSealing)})`);
    const h = this.storeOpenWith(publicId, 0, publicSealing);
    const rc = this.e.pnpw_public_store(h);
    if (rc < 0) {
      this.storeRelease(h);
      throw this.#pagedFail("publicStore", rc);
    }
    return h;
  }

  /** The public store's stats, and the store cleared and released. */
  #closePublic(h) {
    if (h == null) return null;
    let stats = null;
    try {
      stats = this.storeStats(h);
    } finally {
      this.e.pnpw_public_store(0);
      this.storeRelease(h);
    }
    return stats;
  }

  /** `(mode, key_len)` as `pnpw_scratch_sealing` / `pnpw_store_open_with` take them. */
  #sealingArgs(sealing) {
    if (sealing === "sealed") return { mode: 0, keyLen: 0 };
    if (sealing === "plain") return { mode: 2, keyLen: 0 };
    // For one store (`storeOpenWith`): the rows as they are, each
    // chunk tagged under a fresh key; not an instance policy.
    if (sealing === "authenticated") return { mode: 3, keyLen: 0 };
    if (sealing && typeof sealing === "object" && sealing.key instanceof Uint8Array) {
      if (sealing.key.length !== 32) throw new RangeError("pnp: scratchSealing.key must be 32 bytes");
      return { mode: 1, keyLen: 32 };
    }
    throw new TypeError(`pnp: scratchSealing is "sealed", "plain" or {key: Uint8Array(32)} (got ${JSON.stringify(sealing)})`);
  }

  /** Run `call` with the key (if the policy has one) in the input buffer, zeroed after whatever happens. */
  #withSealingKey(sealing, call) {
    if (!(sealing && typeof sealing === "object")) return call();
    const ptr = this.e.pnpw_input_ptr(32);
    new Uint8Array(this.mem.buffer, ptr, 32).set(sealing.key);
    try {
      return call();
    } finally {
      new Uint8Array(this.mem.buffer, ptr, 32).fill(0);
    }
  }

  /**
   * A scratch store over blob `id` under an explicit policy for THIS store
   * (`pnpw_store_open_with`): `sealing` as `scratchSealing`
   * takes it; `ramTier` 0 is `storeOpen`, above 0 `storeOpenTiered`. The
   * instance's policy is untouched. Returns the handle.
   */
  storeOpenWith(id, ramTier, sealing) {
    this.#paged("pnpw_store_open");
    if (typeof this.e.pnpw_store_open_with !== "function") throw new Error("pnp: module has no scratch sealing option (pnpw_store_open_with); rebuild wasm");
    const { mode, keyLen } = this.#sealingArgs(sealing);
    const h = this.#withSealingKey(sealing, () => this.e.pnpw_store_open_with(id, ramTier, mode, keyLen));
    if (h < 0) throw this.#pagedFail(`storeOpenWith(${id}, ${ramTier}, ${typeof sealing === "string" ? sealing : "{key}"})`, h);
    return h;
  }

  /** A scratch store over blob `id` (truncated), under the instance's sealing policy. Returns its handle. */
  storeOpen(id) {
    this.#paged("pnpw_store_open");
    const h = this.e.pnpw_store_open(id);
    if (h < 0) throw this.#pagedFail(`storeOpen(${id})`, h);
    return h;
  }

  storeRelease(handle) { this.e.pnpw_store_release?.(handle); }

  /**
   * A scratch store over blob `id` with a RAM tier of `ramTier` bytes in
   * front of it: the first `ramTier` bytes of
   * the store's address space live in linear memory, a 1 MiB chunk at a
   * time as they are written, and only what lands past them reaches the
   * blob. `storeStats` says how much did. Returns the handle.
   */
  storeOpenTiered(id, ramTier) {
    this.#paged("pnpw_store_open_tiered");
    const h = this.e.pnpw_store_open_tiered(id, ramTier);
    if (h < 0) throw this.#pagedFail(`storeOpenTiered(${id}, ${ramTier})`, h);
    return h;
  }

  /** `{bytes, highWater, reserved, ioRead, ioWritten, columns, ramTier,
   *  ramBytes, ramRead, ramWritten, diskRead, diskWritten}` of a store:
   *  live column bytes, their peak, the file's footprint, the I/O the
   *  proof did through it — and how that I/O split between the RAM tier
   *  and the blob beneath (`diskRead === diskWritten === 0`: the proof
   *  never touched the blob). Over a plain store every byte is the disk's. */
  storeStats(handle) {
    this.#paged("pnpw_store_stats");
    const n = this.e.pnpw_store_stats(handle);
    if (n < 0) throw this.#pagedFail(`storeStats(${handle})`, n);
    const s = JSON.parse(this.text(this.e.pnpw_result_ptr(), n));
    return {
      bytes: s.bytes, highWater: s.high_water, reserved: s.reserved, ioRead: s.io_read, ioWritten: s.io_written, columns: s.columns,
      ramTier: s.ram_tier ?? 0, ramBytes: s.ram_bytes ?? 0,
      ramRead: s.ram_read ?? 0, ramWritten: s.ram_written ?? 0,
      diskRead: s.disk_read ?? s.io_read, diskWritten: s.disk_written ?? s.io_written,
    };
  }

  /**
   * Copy a key's index into linear memory (when
   * the split's spare holds it), so every read of the key during a proof
   * is answered from memory and the blob keeps its bytes for the next
   * open. Returns the bytes copied; 0 when it was there already.
   */
  keyToRam(handle) {
    this.#paged("pnpw_key_to_ram");
    const n = this.e.pnpw_key_to_ram(handle);
    if (n < 0) throw this.#pagedFail(`keyToRam(${handle})`, n);
    return n;
  }

  /**
   * Divide `totalBytes` of linear memory between the paged prover's blocks
   * and the scratch's RAM tier for `key` — `pnp_store::Budget::split` on
   * this host's calibration, the same function every host runs:
   * `{total, gpuReserved, budget, floor, largestPhase, need, scratchEstimate,
   * ramTier, tierSlack, spare, indexBytes, indexInRam, route, fits,
   * blockRows, blocksPerColumn, transformPath, ioVolumes, windowRows,
   * msmBlockRows, sortRunRows}`. `budget` is what `provePaged` takes,
   * `ramTier` what `storeOpenTiered` takes; `route` is
   * `"in-core (tiered)"` when the tier covers the scratch estimate — no
   * disk I/O — else `"paged"`.
   *
   * `gpuReservedBytes` is what an accelerator holds beside the
   * prover that the total does not already exclude; it comes off the total
   * before the split (`pnpw_budget_split_reserving`). In a browser the
   * WebGPU ring and the agent's copy live outside linear memory and are in
   * the profile's `memoryBudget` already, so it is 0 unless a host says
   * otherwise; on a module from before the export the loader takes it off
   * the total itself. `tierSlack` is the allocator's slack the split
   * leaves beside the tier (8 % of it on this host — dlmalloc's `linear −
   * live` over the tier's chunks); `blocksPerColumn`,
   * `transformPath` (`"InMemory"`, `"FourStep"`, `"Blocked"`) and
   * `ioVolumes` (the modelled transform I/O at the chosen block, in column
   * volumes of `32·n` bytes) say what the block guard chose and why; a
   * module from before them reports `null` for each.
   */
  budgetSplit({ key, totalBytes, threads = 0, gpuReservedBytes = 0 } = {}) {
    this.#paged("pnpw_budget_split");
    if (!Number.isFinite(totalBytes) || totalBytes < 0) throw new RangeError("pnp: invalid totalBytes");
    if (!Number.isFinite(gpuReservedBytes) || gpuReservedBytes < 0) throw new RangeError("pnp: invalid gpuReservedBytes");
    const reserving = typeof this.e.pnpw_budget_split_reserving === "function";
    const n = reserving
      ? this.e.pnpw_budget_split_reserving(key, totalBytes, gpuReservedBytes, threads)
      : this.e.pnpw_budget_split(key, Math.max(0, totalBytes - gpuReservedBytes), threads);
    if (n < 0) throw this.#pagedFail(`budgetSplit(${key}, ${totalBytes}, gpu ${gpuReservedBytes})`, n);
    const p = JSON.parse(this.text(this.e.pnpw_result_ptr(), n));
    return Object.freeze({
      total: reserving ? p.total : p.total + gpuReservedBytes, gpuReserved: reserving ? p.gpu_reserved : gpuReservedBytes,
      budget: p.budget, floor: p.floor, largestPhase: p.largest_phase, need: p.need,
      scratchEstimate: p.scratch_estimate, ramTier: p.ram_tier, tierSlack: p.tier_slack ?? 0, spare: p.spare, indexBytes: p.index_bytes,
      indexInRam: p.index_in_ram, route: p.route, fits: p.fits,
      blockRows: p.block_rows, blocksPerColumn: p.blocks_per_column ?? null, transformPath: p.transform_path ?? null, ioVolumes: p.io_volumes ?? null,
      windowRows: p.window_rows, msmBlockRows: p.msm_block_rows, sortRunRows: p.sort_run_rows,
    });
  }

  /**
   * Select the ledger epoch of the transaction (`proveTransaction`,
   * `checkTransaction`, `estimateTransaction`: the module's entry points
   * take it as their first argument): 9, the default, or 8 (legacy, for
   * local networks). Select it before attaching keys — the attachments are
   * the epoch's artefacts, so the keys of another epoch are detached first.
   * A module with the transaction prover starts on 9; a module without it
   * starts on 8, its only epoch, and refuses 9.
   */
  setLedgerVersion(version = 9) {
    if (version !== 8 && version !== 9) throw new RangeError("pnp: ledger version must be 8 or 9");
    if (version === 9 && typeof this.e.pnpw_prove_tx !== "function") throw new Error("pnp: this wasm module has no transaction prover (so no ledger 9 either); rebuild the module");
    if (this.txLedgerVersion === version) return version;
    if (this.txBound && Object.keys(this.txBound).length) throw new Error("pnp: detach transaction keys before changing ledger version");
    this.txLedgerVersion = version;
    return version;
  }

  /**
   * The key in blob `keyId` — `[u64 witness bytes][u32 k][SRS][pk]`, what
   * `real_key` writes and `goldenKeyWrite` writes — as a key handle over an
   * index in blob `indexId`.
   *
   * Reopens the index when `indexId` already holds one for exactly these
   * key bytes (their digest is recomputed and compared), and installs
   * otherwise: every column, both forms (or the ones `keyIndexForms` of
   * `@cardananium/prover-core/unstable` chose), `block` rows at a time,
   * then a header so the next call reopens. `{handle, k, bytes, columns,
   * forms, store, digest, reopened}`.
   */
  installKey({ keyId, indexId, block = 4096, reopen = true, digestHint = null } = {}) {
    this.#paged("pnpw_key_install");
    this.#refusePartial(`installKey(${keyId} -> ${indexId})`, keyId, "key");
    let handle = reopen ? this.#keyOpen(keyId, indexId, digestHint) : -11;
    let reopened = handle > 0;
    if (handle === -11) handle = this.e.pnpw_key_install(keyId, indexId, block);
    if (handle < 0) throw this.#pagedFail(`installKey(${keyId} -> ${indexId})`, handle);
    return Object.freeze({ handle, reopened, hinted: reopened && this.#hintUsable(digestHint), ...this.keyInfo(handle) });
  }

  /**
   * `pnpw_key_open`, or — with a `digestHint` and a module that exports
   * `pnpw_key_open_hinted` — the open that takes the key's index digest as
   * given instead of hashing the whole key blob again (1.4 s at
   * k=20 on every reopen, ~19 MB of blake2b per launch at k≤15). The hint
   * is the digest a previous open on this host computed (`indexDigest`),
   * remembered against the artefact's SHA-256 that `fetchArtefacts`
   * verified — as trustworthy as the ledger that holds it. The module is
   * fail-soft on a wrong hint (the index header does not match: `-11`,
   * install); a module without the export ignores the hint.
   */
  #keyOpen(keyId, indexId, digestHint) {
    const hint = this.#hintBytes(digestHint);
    if (hint && typeof this.e.pnpw_key_open_hinted === "function") {
      const ptr = this.e.pnpw_input_ptr(32);
      new Uint8Array(this.mem.buffer, ptr, 32).set(hint);
      return this.e.pnpw_key_open_hinted(keyId, indexId, ptr, 32);
    }
    return this.e.pnpw_key_open(keyId, indexId);
  }

  #hintBytes(hint) {
    if (hint == null) return null;
    if (hint instanceof Uint8Array) return hint.length === 32 ? hint : null;
    if (typeof hint === "string" && /^[0-9a-f]{64}$/i.test(hint)) return Uint8Array.from(hint.match(/../g), (h) => parseInt(h, 16));
    return null;
  }

  #hintUsable(hint) {
    return !!this.#hintBytes(hint) && typeof this.e.pnpw_key_open_hinted === "function";
  }

  /**
   * The index digest an open key handle is keyed by, as 64 hex chars:
   * `pnpw_index_digest` when the module exports it, else `keyInfo`'s
   * `digest`. What a host remembers (beside the artefact's SHA-256) to pass
   * as `digestHint` on the next open.
   */
  indexDigest(handle) {
    if (typeof this.e.pnpw_index_digest === "function") {
      const ptr = this.e.pnpw_input_ptr(32);
      const rc = this.e.pnpw_index_digest(handle, ptr);
      if (rc === 0) return Array.from(new Uint8Array(this.mem.buffer, ptr, 32), (b) => b.toString(16).padStart(2, "0")).join("");
    }
    const d = this.keyInfo(handle).digest;
    return typeof d === "string" ? d : null;
  }

  /**
   * `installKey` from a source: stream `url` (or a `Blob`) into blob `keyId`
   * of this instance's store — chunk by chunk, never an `ArrayBuffer` of
   * the key — then install or reopen. Async only for the download; the
   * install itself is the one synchronous call.
   */
  async installKeyFrom({ url, blob, keyId = POOL.key, indexId = POOL.keyIndex, block, reopen = true, fetchImpl, onProgress, signal } = {}) {
    if (!this.store) throw new Error("pnp: installKeyFrom needs the store the module was loaded with");
    await this.#streamInto("installKeyFrom", { url, blob, id: keyId, fetchImpl, onProgress, signal });
    return this.installKey({ keyId, indexId, block, reopen });
  }

  /** `openSrs` from a source: stream a published SRS file into blob `id`, then open it paged. */
  async openSrsFrom({ url, blob, id = POOL.srs, fetchImpl, onProgress, signal } = {}) {
    if (!this.store) throw new Error("pnp: openSrsFrom needs the store the module was loaded with");
    await this.#streamInto("openSrsFrom", { url, blob, id, fetchImpl, onProgress, signal });
    return this.openSrs({ id, offset: 0 });
  }

  /**
   * The download half of `installKeyFrom` / `openSrsFrom` (`signal`). An
   * abort stops the fetch and the stream, leaves the blob
   * truncated to the bytes that were flushed (`streamToBlob`), remembers
   * the blob as partial so `installKey` / `openSrs` refuse it by name, and
   * rethrows the `AbortError` — the install or open is never started. A
   * stream that completes clears the mark.
   */
  async #streamInto(what, { url, blob, id, fetchImpl, onProgress, signal }) {
    if (!url && !blob) throw new Error(`pnp: ${what} needs a url or a blob`);
    try {
      const n = url
        ? await fetchToBlob(url, this.store, id, { fetchImpl, onProgress, signal })
        : await streamToBlob(blob, this.store, id, { onProgress, signal });
      this.partialBlobs.delete(id);
      return n;
    } catch (e) {
      if (e?.name === "AbortError") this.partialBlobs.set(id, e.bytes ?? 0);
      throw e;
    }
  }

  #refusePartial(what, id, kind) {
    if (!this.partialBlobs.has(id)) return;
    const bytes = this.partialBlobs.get(id);
    throw new Error(`pnp: ${what}: blob ${id} holds a partial ${kind} — the stream into it was aborted after ${bytes} bytes (the blob is truncated to them); stream it again before ${kind === "key" ? "installing" : "opening"}`);
  }

  /** `{k, bytes, columns, forms, store, digest, installed}` for a key handle. */
  keyInfo(handle) {
    this.#paged("pnpw_key_info");
    const n = this.e.pnpw_key_info(handle);
    if (n < 0) throw this.#pagedFail(`keyInfo(${handle})`, n);
    const i = JSON.parse(this.text(this.e.pnpw_result_ptr(), n));
    // `inRam` / `indexBytes`: whether the index
    // was copied into linear memory, and its size; absent on older modules.
    return { ...i, inRam: i.in_ram ?? false, indexBytes: i.index_bytes ?? null };
  }

  keyRelease(handle) { this.e.pnpw_key_release?.(handle); }

  /**
   * The published SRS at byte `offset` of blob `id` as a paged source —
   * read where it lies, decoded a block at a time. `offset` is 0 for a
   * `bls_midnight_2p<k>` file and 12 for the SRS inside a key file.
   * Returns the handle.
   */
  openSrs({ id, offset = 0 } = {}) {
    this.#paged("pnpw_srs_open");
    this.#refusePartial(`openSrs(${id}@${offset})`, id, "SRS");
    const h = this.e.pnpw_srs_open(id, offset);
    if (h < 0) {
      // The module refuses a blob shorter than its header says (a partial
      // stream this instance did not make); say how long it is when the
      // store can tell.
      const err = this.#pagedFail(`openSrs(${id}@${offset})`, h);
      let size = null;
      try { size = typeof this.store?.size === "function" ? this.store.size(id) : null; } catch { size = null; }
      if (size != null) err.message += ` (blob ${id} is ${size} bytes)`;
      throw err;
    }
    return h;
  }

  /** `{k, paged, bytesRead}` for an SRS handle. */
  srsInfo(handle) {
    this.#paged("pnpw_srs_info");
    const n = this.e.pnpw_srs_info(handle);
    if (n < 0) throw this.#pagedFail(`srsInfo(${handle})`, n);
    const s = JSON.parse(this.text(this.e.pnpw_result_ptr(), n));
    return { k: s.k, paged: s.paged, bytesRead: s.bytes_read };
  }

  srsRelease(handle) { this.e.pnpw_srs_release?.(handle); }

  /**
   * Write the conformance key for `witnessBytes` at `seed` — the goldens'
   * key, built as `Prepared::seeded` builds it — into blob `id` in the key
   * file layout, keeping the goldens' witness for `provePaged({mode:
   * "golden"})`. Returns `k`. This is what makes `gate.mjs --paged` a byte
   * gate for the paged prover.
   */
  goldenKeyWrite({ witnessBytes = 24, seed = 7, id } = {}) {
    this.#paged("pnpw_golden_key_write");
    const k = this.e.pnpw_golden_key_write(witnessBytes, seed, id);
    if (k < 0) throw this.#pagedFail(`goldenKeyWrite(${witnessBytes}, ${seed})`, k);
    return k;
  }

  /**
   * One proof through the paged prover.
   *
   * `key` and `srs` are handles; `scratchId` names the scratch blob (a store
   * is opened over it for the proof and read for its stats after), or pass
   * an open `scratch` handle. `budgetBytes` is what the prover may hold, 0 for
   * unbounded; `threads` 0 means the pool the module has. The witness is
   * either seeded — `mode: "real"` draws it as `pnpw_real_prove_prepared`
   * does, `mode: "golden"` uses the goldens' — or explicit: `witness` plus
   * 32 bytes of fresh `randomness`, as `prepared.prove` takes them.
   *
   * Journalled like every other proof. Returns `{len, ms, digest, peakMiB,
   * scratch, srs}` with the scratch store's stats and the SRS bytes read.
   */
  provePaged(opts) {
    try {
      return this.#provePaged(opts);
    } finally {
      this.#endHooks();
    }
  }

  /**
   * The per-call `onProgress` / `onEvent` belong to the call that passed
   * them: cleared when it returns or throws, so a key install outside a
   * proof (a mark event) does not reach a finished call's callbacks.
   */
  #endHooks() {
    if (this.progressChannel) this.progressChannel.hooks = { onProgress: null, onEvent: null };
  }

  #provePaged({ key, srs, scratchId, scratch, budgetBytes, threads = 0, seed = 7, mode = "real", witness, randomness, totalBytes, profile, indexToRam = true, gpuReservedBytes = 0, signal, deadlineMs = null, onProgress, onEvent, resumable = null, scratchSealing = null, publicId = null, publicScratch = "auto", publicSealing = "authenticated" } = {}) {
    this.#paged("pnpw_prove_paged");
    // `scratchSealing`: the policy of the store THIS call opens
    // (`pnpw_store_open_with`; the instance's default is untouched). With
    // a caller's `scratch` handle there is nothing to open, so the two
    // together are a mistake, said so; a resumable proof opens its set
    // under the instance's policy, so here it SETS the instance's
    // (`scratchSealing()`) before the call — and leaves it.
    if (scratchSealing != null) {
      this.#sealingArgs(scratchSealing);
      if (scratch != null) throw new Error("pnp: provePaged({scratch, scratchSealing}): a caller's store handle has its own policy; pass one or the other");
      if (resumable != null) this.scratchSealing(scratchSealing);
    }
    // `resumable`:
    // `{key, checkpointId, ramTier}` — the 32-byte session key the page
    // keeps OUTSIDE the module (`sessionKeys()` wraps it under a
    // non-extractable WebCrypto key in IndexedDB), the blob the checkpoint
    // journal lives in (`POOL.checkpoint`), and the RAM tier's cap (the
    // split's on the auto path). The module opens the scratch itself —
    // sealed under the key, neither blob truncated — writes a record at
    // every phase boundary and sub-step, and a record a killed worker left
    // for this key index and witness is resumed: the same bytes. On
    // success both blobs are cleared. `resume` in the result says whether
    // it resumed and from where (`resumeStats()`).
    if (resumable != null) {
      if (!(resumable.key instanceof Uint8Array) || resumable.key.length !== 32) throw new Error("pnp: resumable.key must be 32 bytes");
      if (typeof this.e.pnpw_prove_paged_resumable !== "function") throw new Error("pnp: module has no resumable prover (pnpw_prove_paged_resumable); rebuild wasm");
      if (scratch != null) throw new Error("pnp: a resumable proof opens its own scratch over scratchId; pass no store handle");
    }
    // Progress: `onProgress(p)` / `onEvent(e)` for THIS proof, in
    // the worker, beside the `postMessage`s the channel makes and the
    // subscriptions `Pnp.onProgress` / `Pnp.onEvent` hold. Reset per call.
    if (this.progressChannel) this.progressChannel.hooks = { onProgress: onProgress ?? null, onEvent: onEvent ?? null };
    // `signal`: an `AbortSignal` already aborted, or a cell already
    // set, refuses before any work with `reason: "cancelled"`; a cell set
    // while the module is inside the call stops it at the next checkpoint,
    // which on this target aborts the instance — the call throws, this
    // method rethrows a `PnpCancelledError` and marks the instance
    // condemned, and the scratch handle is NOT released (any further call
    // would trap): the host closes the blob's handles and reopens the
    // store on the next load. A page cancels through `ProverCancel`.
    // `deadlineMs`: the clock the import reads — the call
    // stops at the first checkpoint past it, `reason: "deadline"`, the
    // instance condemned as for a cancel. No timer is involved (a blocked
    // worker has none); a page with no shared memory has the same through
    // `ProverCancel.run({deadlineMs})`, which terminates instead.
    if (this.condemned) throw new Error(`pnp: provePaged on an instance condemned by a ${this.condemned} proof; load the module again`);
    if (signal?.aborted || this.cancelRequested()) throw new PnpCancelledError(this.cancelReason() ?? "cancelled", { before: true });
    // No budget: the fastest path. The total is
    // `autoBudget`'s — the maximum memory this instance runs under, the profile's
    // prover share, the device's hint, whichever is tightest — split by
    // the module between the prover and the RAM tier; the index goes into
    // memory when the spare holds it; the scratch opens tiered. `0` is
    // still "unbounded" (block = n, everything on the blob), as before.
    let plan = null;
    let auto = null;
    if ((budgetBytes === undefined || budgetBytes === null) && !this.e.pnpw_budget_split) {
      // A module from before the split: unbounded (block = n) on the blob,
      // what an omitted budget always meant there.
      budgetBytes = 0;
    }
    if (budgetBytes === undefined || budgetBytes === null) {
      const t = threads || (this.threads ? this.threads() : 1) || 1;
      auto = totalBytes != null
        ? { totalBytes, source: "caller", gpuReservedBytes }
        : autoBudget({ maxPages: this.maxPages, threads: t, profile: profile ?? this.profile, gpuReservedBytes });
      // The reservation goes to the split (`pnpw_budget_split_reserving`),
      // which takes it off the total itself and reports it; `autoBudget`
      // only carries it.
      plan = this.budgetSplit({ key, totalBytes: auto.totalBytes, threads, gpuReservedBytes: auto.gpuReservedBytes ?? 0 });
      if (!plan.fits) throw new Error(`pnp: the paged floor (${plan.floor} B, ${plan.largestPhase}) is above the ${auto.totalBytes - (auto.gpuReservedBytes ?? 0)} B this host allows (${auto.totalBytes} B less ${auto.gpuReservedBytes ?? 0} B reserved for the accelerator)`);
      if (plan.indexInRam && indexToRam) this.keyToRam(key);
      budgetBytes = plan.budget;
    }
    if (resumable != null) {
      const t0 = Date.now();
      const ramTier = resumable.ramTier ?? plan?.ramTier ?? 0;
      const checkpointId = resumable.checkpointId ?? POOL.checkpoint;
      let n, m;
      if (witness) {
        if (!(witness instanceof Uint8Array)) throw new Error("pnp: witness must be a Uint8Array");
        if (!(randomness instanceof Uint8Array) || randomness.length !== 32) throw new Error("pnp: expected 32 fresh randomness bytes");
        n = 64 + witness.length;
        const ptr = this.e.pnpw_input_ptr(n);
        const input = new Uint8Array(this.mem.buffer, ptr, n);
        input.set(resumable.key);
        input.set(randomness, 32);
        input.set(witness, 64);
        m = 2;
      } else {
        if (mode !== "golden") throw new Error(`pnp: a resumable proof takes a witness, or mode "golden" (got ${mode})`);
        n = 32;
        const ptr = this.e.pnpw_input_ptr(n);
        new Uint8Array(this.mem.buffer, ptr, n).set(resumable.key);
        m = 1;
      }
      const sealingMode = scratchSealing != null ? this.#sealingArgs(scratchSealing).mode : (this.instanceSealingMode ?? 0);
      const pub = this.#openPublic({ publicId, publicScratch, publicSealing, plan, sealingMode });
      let len, publicStats;
      try {
        len = this.#cancellable("provePaged", signal, () => this.e.pnpw_prove_paged_resumable(key, srs, scratchId ?? POOL.scratch, checkpointId, ramTier, budgetBytes, threads, seed, m, n, t0), deadlineMs);
      } finally {
        if (!this.condemned) publicStats = this.#closePublic(pub);
      }
      if (len < 0) throw this.#pagedFail("provePaged", len);
      const resume = this.resumeStats();
      return {
        len,
        ms: Date.now() - t0,
        digest: this.text(this.e.pnpw_digest_hex_ptr(), 64),
        peakMiB: this.memMiB(),
        scratch: resume.scratch,
        srs: this.srsInfo(srs),
        budgetBytes,
        budget: plan ? { ...plan, auto } : null,
        route: resume.scratch.diskRead === 0 && resume.scratch.diskWritten === 0 ? "in-core (tiered)" : "paged",
        resume,
        public: publicStats ?? null,
      };
    }
    const own = scratch == null;
    const store = !own
      ? scratch
      : scratchSealing != null
        ? this.storeOpenWith(scratchId ?? POOL.scratch, plan && plan.ramTier > 0 ? plan.ramTier : 0, scratchSealing)
        : (plan && plan.ramTier > 0 ? this.storeOpenTiered(scratchId ?? POOL.scratch, plan.ramTier) : this.storeOpen(scratchId ?? POOL.scratch));
    const sealingMode = scratchSealing != null ? this.#sealingArgs(scratchSealing).mode : (this.instanceSealingMode ?? 0);
    let pub = null;
    try {
      pub = this.#openPublic({ publicId, publicScratch, publicSealing, plan, sealingMode });
      const t0 = Date.now();
      let len;
      if (witness) {
        if (!(witness instanceof Uint8Array)) throw new Error("pnp: witness must be a Uint8Array");
        if (!(randomness instanceof Uint8Array) || randomness.length !== 32) throw new Error("pnp: expected 32 fresh randomness bytes");
        witness = witness.slice();
        randomness = randomness.slice();
        const n = 32 + witness.length;
        const ptr = this.e.pnpw_input_ptr(n);
        const input = new Uint8Array(this.mem.buffer, ptr, n);
        input.set(randomness);
        input.set(witness, 32);
        len = this.#cancellable("provePaged", signal, () => this.e.pnpw_prove_paged_input(key, srs, store, budgetBytes, threads, n, t0), deadlineMs);
      } else {
        const m = mode === "golden" ? 1 : mode === "real" ? 0 : -1;
        if (m < 0) throw new Error(`pnp: unknown witness mode ${mode}`);
        len = this.#cancellable("provePaged", signal, () => this.e.pnpw_prove_paged(key, srs, store, budgetBytes, threads, seed, m, t0), deadlineMs);
      }
      if (len < 0) throw this.#pagedFail("provePaged", len);
      const scratchStats = this.storeStats(store);
      const publicStats = this.#closePublic(pub);
      pub = null;
      return {
        len,
        ms: Date.now() - t0,
        digest: this.text(this.e.pnpw_digest_hex_ptr(), 64),
        peakMiB: this.memMiB(),
        scratch: scratchStats,
        srs: this.srsInfo(srs),
        budgetBytes,
        // The split and where the total came from, on the auto path; the
        // route as it ran, from the counters.
        budget: plan ? { ...plan, auto } : null,
        route: scratchStats.diskRead === 0 && scratchStats.diskWritten === 0 ? "in-core (tiered)" : "paged",
        // The key's class forms' store, when the proof had one.
        public: publicStats,
      };
    } finally {
      if (pub != null && !this.condemned) this.#closePublic(pub);
      // A condemned instance takes no further call: the handle dies with it.
      if (own && !this.condemned) this.storeRelease(store);
    }
  }

  /**
   * What the last resumable `provePaged` did (`pnpw_resume_stats`):
   * `{resumedFromPhase, resumedFromPhaseId, resumedFromStep, checkpoints,
   * tierFlushed, discarded, scratch}` — `resumedFromPhase` is `null` for a
   * proof that ran from the start, the phase's name (`"cosets"`) when a
   * killed worker's record was resumed, `resumedFromStep` that record's
   * sub-step; `checkpoints` the records this run wrote; `tierFlushed` the
   * bytes the RAM tier wrote down for them; `discarded` why a record found
   * was not resumed (another witness) or `null`; `scratch` the store's
   * counters as `storeStats` reports them.
   */
  resumeStats() {
    this.#paged("pnpw_resume_stats");
    const n = this.e.pnpw_resume_stats();
    if (n < 0) throw this.#pagedFail("resumeStats", n);
    const s = JSON.parse(this.text(this.e.pnpw_result_ptr(), n));
    return {
      resumedFromPhase: s.resumed_from_phase, resumedFromPhaseId: s.resumed_from_phase_id, resumedFromStep: s.resumed_from_step,
      checkpoints: s.checkpoints, tierFlushed: s.tier_flushed, discarded: s.discarded,
      scratch: {
        bytes: s.bytes, highWater: s.high_water, reserved: s.reserved, ioRead: s.io_read, ioWritten: s.io_written, columns: 0,
        ramTier: s.ram_tier, ramBytes: s.ram_bytes, ramRead: s.ram_read, ramWritten: s.ram_written, diskRead: s.disk_read, diskWritten: s.disk_written,
      },
    };
  }

  /** What a budget buys at `k`, from the store's own derivations:
   *  `{n, blockRows, sortRunRows, msmBlockRows}`. */
  /**
   * The estimate with a band (`pnpw_estimate`): what the proof of `key` on
   * `totalBytes` of linear
   * memory — split as `budgetSplit` splits it — will hold, move and take:
   * `{floorBytes, tierBytes, totalBytes, budgetBytes, blockRows,
   * blocksPerColumn, volumes, ioBytes, diskIoBytes, route, fits, wallMs,
   * wallMsLo, wallMsHi, band, bandLo, bandHi, bandAssumed, bandSetBy, backend,
   * regime, sealed, sealedMs, unmeasured, forecast}`. `wallMsLo..wallMsHi`
   * is `wallMs · [bandLo, bandHi]`, the least and the largest
   * measured/model over every wall measured on this host class
   * (`pnp-admit/tests/estimate.rs`: `[0.85, 1.01]` in the browser at the
   * blocks the model was fitted at); `route` is `"in-core"` when the tier
   * covers the scratch, `"paged"` when OPFS takes the rest, `"neither"`
   * when the floor does not fit. `gpu: true` prices the WebGPU ring at the
   * native Metal ratio (0.82) with the CPU band, and says so in
   * `unmeasured` / `bandAssumed`. `totalBytes` omitted is `autoBudget`'s.
   * Byte counts cross as `f64`; `null` on a module without the export.
   */
  estimate({ key, totalBytes, threads = 0, gpu = false, profile } = {}) {
    if (typeof this.e.pnpw_estimate !== "function") return null;
    if (totalBytes == null) {
      const t = threads || (this.threads ? this.threads() : 1) || 1;
      totalBytes = autoBudget({ maxPages: this.maxPages, threads: t, profile: profile ?? this.profile }).totalBytes;
    }
    if (!Number.isFinite(totalBytes) || totalBytes < 0) throw new RangeError("pnp: invalid totalBytes");
    const n = this.e.pnpw_estimate(key, totalBytes, threads, gpu ? 1 : 0);
    if (n < 0) throw this.#pagedFail(`estimate(${key}, ${totalBytes})`, n);
    const p = JSON.parse(this.text(this.e.pnpw_result_ptr(), n));
    return Object.freeze({
      floorBytes: p.floor_bytes, tierBytes: p.tier_bytes, totalBytes: p.total_bytes, budgetBytes: p.budget_bytes,
      largestPhase: p.largest_phase, scratchEstimateBytes: p.scratch_estimate_bytes, keyIndexBytes: p.key_index_bytes,
      blockRows: p.block_rows, blocksPerColumn: p.blocks_per_column, volumes: p.volumes, ioBytes: p.io_bytes, diskIoBytes: p.disk_io_bytes,
      route: p.route, fits: p.fits, k: p.k, threads: p.threads, host: p.host, backend: p.backend, regime: p.regime,
      sealed: p.sealed, sealedMs: p.sealed_ms,
      wallMs: p.wall_ms, wallMsLo: p.wall_ms_lo, wallMsHi: p.wall_ms_hi,
      band: p.band, bandLo: p.band_lo, bandHi: p.band_hi, bandAssumed: p.band_assumed, bandSetBy: p.band_set_by,
      unmeasured: p.unmeasured, basis: p.basis, forecast: p.forecast,
    });
  }

  /** What a budget buys at `k`, from the store's own derivations:
   *  `{n, blockRows, sortRunRows, msmBlockRows}` — and, given `key` (an
   *  installed key handle) on a module with `pnpw_estimate`, the estimate's
   *  fields beside them (`estimate`: floor, tier, volumes, I/O, route,
   *  `wallMs` with `wallMsLo`/`wallMsHi` and the band) for
   *  `totalBytes` (default: `budgetBytes` when non-zero, else `autoBudget`'s
   *  total) on the backend `gpu` names. `estimate` is `null` without a key or
   *  the export. */
  budgetPlan({ k, budgetBytes = 0, threads = 1, key, totalBytes, gpu = false } = {}) {
    this.#paged("pnpw_budget_plan");
    const n = this.e.pnpw_budget_plan(k, budgetBytes, threads);
    if (n < 0) throw new Error(`pnp: budgetPlan failed with ${n}`);
    const p = JSON.parse(this.text(this.e.pnpw_result_ptr(), n));
    // `msmRingRows` (ABI 5): the largest MSM block any commitment of
    // this budget issues — what a GPU ring must hold whole; `undefined` on a
    // module built before the field existed.
    const plan = { n: p.n, blockRows: p.block_rows, sortRunRows: p.sort_run_rows, msmBlockRows: p.msm_block_rows, msmRingRows: p.msm_ring_rows, estimate: null };
    if (key != null) {
      plan.estimate = this.estimate({ key, totalBytes: totalBytes ?? (budgetBytes || undefined), threads, gpu });
    }
    return plan;
  }

  // -- progress (ABI 6) ---------------------------------------------------

  /**
   * The running (or last) proof's progress, polled: `{phase, phaseName,
   * phases, bytesDone, bytesPlanned, blocksDone, gpuBlocksDone, msElapsed,
   * msPaused, running, paused}` from the module's own snapshot
   * (`pnpw_progress_snapshot`), or `null` on a module without it. In a
   * worker blocked inside a proof this cannot run — the channel's messages
   * are the way out then; a page polls the last message it got.
   */
  progress() {
    if (!this.e.pnpw_progress_snapshot) return null;
    const n = this.e.pnpw_progress_snapshot();
    const s = JSON.parse(this.text(this.e.pnpw_result_ptr(), n));
    return {
      phase: s.phase, phaseName: s.phase_name, phases: s.phases,
      bytesDone: s.bytes_done, bytesPlanned: s.bytes_planned, blocksDone: s.blocks_done, gpuBlocksDone: s.gpu_blocks_done,
      msElapsed: s.ms_elapsed, msPaused: s.ms_paused, running: s.running, paused: s.paused, stride: s.stride,
      // The transaction's counters (0 outside a proveTransaction; absent on an older module).
      proofsDone: s.proofs_done ?? 0, proofsTotal: s.proofs_total ?? 0,
    };
  }

  /**
   * The last proof's phase marks on the host clock (`pnpw_stage_spans`):
   * `[{phase, name, atMs}]` in the order reached, the last one `finish`
   * when the proving call returned; a stage's time is the difference
   * between two marks. `null` on a module without the export.
   */
  stageSpans() {
    if (!this.e.pnpw_stage_spans) return null;
    const n = this.e.pnpw_stage_spans();
    return JSON.parse(this.text(this.e.pnpw_result_ptr(), n)).map((m) => ({ phase: m.phase, name: m.name, atMs: m.at_ms }));
  }

  /** Subscribe to every proof's progress on this instance; returns the unsubscribe. */
  onProgress(fn) {
    return this.progressChannel ? this.progressChannel.subscribe("progress", fn) : () => {};
  }

  /** Subscribe to every proof's events on this instance; returns the unsubscribe. */
  onEvent(fn) {
    return this.progressChannel ? this.progressChannel.subscribe("event", fn) : () => {};
  }

  // -- the transaction (over pnp_tx::Prover on the module's OpfsHost — the
  //    same prover as natively; one module carries it) -------------------

  /** Refuse unless the module carries the transaction prover
   *  (`pnpw_prove_tx` exported). */
  #tx(name, why = "") {
    if (typeof this.e[name] !== "function") throw new Error(`pnp: module has no transaction prover (${name})${why ? `: ${why}` : "; build it with scripts/build-wasm.sh"}`);
    this.#scopeStoreError();
  }

  /** Refuse unless the module is a stand build: the golden, synthetic and
   *  production-shaped circuits and the A/B switches are not in the module a
   *  wallet loads (`scripts/build-wasm.sh stand` builds the one that has them). */
  #stand(name) {
    if (typeof this.e[name] !== "function") throw new Error(`pnp: module has no ${name}: that entry point is in the stand build (scripts/build-wasm.sh stand), not in the product module`);
  }

  /** A location's name into the input buffer; returns its length. */
  #txLocation(location) {
    const name = new TextEncoder().encode(location);
    const ptr = this.e.pnpw_input_ptr(name.length);
    new Uint8Array(this.mem.buffer, ptr, name.length).set(name);
    return name.length;
  }

  #txFail(what, rc) {
    const n = this.e.pnpw_tx_error ? this.e.pnpw_tx_error() : 0;
    const why = n > 0 ? this.text(this.e.pnpw_result_ptr(), n) : "";
    const host = this.storeError();
    const message = `pnp: ${what} failed with ${rc}${why ? `: ${why}` : ""}${host ? ` (store: ${host.message ?? host})` : ""}`;
    // The failure's own code (`pnpw_tx_error_code`): a journalled step answers -3 whatever failed, and a host
    // tells a witness its circuit rejects (-23) from material that does not decode (-21), verify (-24) or read (-25) by it.
    const own = typeof this.e.pnpw_tx_error_code === "function" ? this.e.pnpw_tx_error_code() : 0;
    const err = rc === TX_SCRATCH_LIMIT_CODE ? new PnpScratchLimitError(message, why) : new Error(message);
    err.txCode = own || rc;
    return err;
  }

  /**
   * The scratch ceiling for the next transaction call (`pnpw_tx_scratch_limit`):
   * the call's own `bytes`, else the one `attachTxKeys` was given, else none.
   * Always handed to the module — it keeps the last value, and a call that
   * names none must not inherit the previous call's. A module without the
   * export has no scratch ceiling to keep: a scratch ceiling asked of it is refused by name,
   * never silently ignored.
   */
  #txScratchLimit(bytes, what) {
    const limit = bytes ?? this.txScratchLimit ?? 0;
    if (!Number.isFinite(limit) || limit < 0) throw new RangeError(`pnp: ${what}: invalid scratchLimitBytes`);
    if (typeof this.e.pnpw_tx_scratch_limit !== "function") {
      if (limit !== 0) throw new Error(`pnp: ${what}: this module cannot hold a scratch ceiling (no pnpw_tx_scratch_limit); rebuild it with scripts/build-wasm.sh`);
      return;
    }
    const rc = this.e.pnpw_tx_scratch_limit(limit);
    if (rc < 0) throw this.#txFail(`${what}(scratchLimitBytes)`, rc);
  }

  /** `[u32 tx_len][tx][keys blob]` into the input buffer; returns its length. */
  #txInput(tx, keys) {
    const buf = frameTxInput(tx, keys);
    const ptr = this.e.pnpw_input_ptr(buf.length);
    new Uint8Array(this.mem.buffer, ptr, buf.length).set(buf);
    return buf.length;
  }

  /**
   * Attach the built-in locations' material for the transaction prover:
   * `keys` is `{[location]: {prover, verifier, ir}}` of blob ids (or of
   * `{id}` records, as `resolveKeys(...).resolve(location)` gives them),
   * `srs` is `{[k]: id}`, `indexes` is `{[location]: id}` — the blob each
   * location's key index is installed into and reopened from across loads
   * (`txBlobIds(manifest)` names all three for a store the
   * artefacts were fetched into; a location without one keeps its index
   * in linear memory for this instance's life). The `.prover` and the SRS
   * are read where they lie, never copied into linear memory; the `.prover`
   * is digested once per attach. `scratchId` / `journalId` are the pool
   * slots the transaction's proofs run on (default `POOL.scratch` /
   * `POOL.checkpoint`) and `totalBytes` the whole transaction's memory budget
   * in linear memory (default `autoBudget` for this instance's maximum memory and
   * pool) — `pnpw_tx_host`, once per attach. `scratchLimitBytes` is the
   * default scratch ceiling of the transactions that follow (a call's own
   * overrides it; 0 or absent = none, see `proveTransaction`). Returns
   * `{locations, srs, indexes, totalBytes}` counts.
   */
  attachTxKeys({ keys = {}, srs = {}, indexes = {}, scratchId = POOL.scratch, journalId = POOL.checkpoint, totalBytes, threads = 0, profile, scratchLimitBytes } = {}) {
    this.#tx("pnpw_tx_attach");
    if (scratchLimitBytes !== undefined) {
      if (scratchLimitBytes !== null && (!Number.isFinite(scratchLimitBytes) || scratchLimitBytes < 0)) throw new RangeError("pnp: attachTxKeys: invalid scratchLimitBytes");
      this.txScratchLimit = scratchLimitBytes ?? 0;
    }
    if (typeof this.e.pnpw_tx_host === "function") {
      if (totalBytes == null) totalBytes = autoBudget({ maxPages: this.maxPages, threads: Math.max(1, threads || this.threads?.() || 1), profile: profile ?? this.profile }).totalBytes;
      const rc = this.e.pnpw_tx_host(scratchId, journalId, totalBytes);
      if (rc < 0) throw this.#txFail("attachTxKeys(host)", rc);
    }
    let locations = Object.keys(this.txBound ?? {}).length;
    const idOf = (v) => (typeof v === "number" ? v : v?.id);
    for (const [location, parts] of Object.entries(keys)) {
      const prover = idOf(parts.prover), verifier = idOf(parts.verifier), ir = idOf(parts.ir ?? parts.bzkir);
      if (![prover, verifier, ir].every(Number.isInteger)) throw new TypeError(`pnp: attachTxKeys: ${location} needs prover, verifier and ir blob ids`);
      const rc = this.e.pnpw_tx_attach(this.#txLocation(location), prover, verifier, ir);
      if (rc < 0) throw this.#txFail(`attachTxKeys(${location})`, rc);
      locations = rc;
    }
    let withIndex = Object.values(this.txBound ?? {}).filter(parts => parts.index != null).length;
    this.txBound = this.txBound ?? {};
    for (const [location, parts] of Object.entries(keys)) {
      this.txBound[location] = { prover: idOf(parts.prover), verifier: idOf(parts.verifier), ir: idOf(parts.ir ?? parts.bzkir), index: this.txBound[location]?.index ?? null };
    }
    if (typeof this.e.pnpw_tx_attach_index === "function") {
      for (const [location, id] of Object.entries(indexes)) {
        const index = idOf(id);
        if (!Number.isInteger(index)) throw new TypeError(`pnp: attachTxKeys: indexes[${location}] must be a blob id`);
        if (!(location in keys)) continue;
        const rc = this.e.pnpw_tx_attach_index(this.#txLocation(location), index);
        if (rc < 0) throw this.#txFail(`attachTxKeys(index ${location})`, rc);
        this.txBound[location].index = index;
        withIndex = rc;
      }
    }
    this.txSrs = this.txSrs ?? {};
    let count = Object.keys(this.txSrs).length;
    for (const [k, id] of Object.entries(srs)) {
      const rc = this.e.pnpw_tx_attach_srs(Number(k), idOf(id));
      if (rc < 0) throw this.#txFail(`attachTxKeys(srs ${k})`, rc);
      this.txSrs[k] = idOf(id);
      count = rc;
    }
    return { locations, srs: count, indexes: withIndex, totalBytes: totalBytes ?? null };
  }

  /** Forget every attached location and SRS, and the prover's warm contexts. */
  detachTxKeys() {
    this.#tx("pnpw_tx_detach");
    this.e.pnpw_tx_detach();
    this.txBound = {};
    this.txSrs = {};
  }

  /**
   * Install (or reopen) a deployed key's index ahead of its first
   * transaction: `location` is an attached built-in location,
   * whose `.prover` and `.bzkir` blobs and index slot `attachTxKeys` named
   * — or `keyId` / `indexId` say which blobs outright. The `.prover` is the
   * network's own framing (gzip, `ProverKey<IrSource>` tagged); the index
   * is the store `pnp_tx::install_index` builds through the module's
   * `pnpw_key_install` — the same bytes `pnp_artefacts::index::install`
   * writes natively (`e2e/node/tests/tx-index.test.mjs` pins the digest of
   * the three deployed keys' indexes against the cache's), after a 64 KiB
   * header holding the native head. `block` 0 is the install budget's rule
   * (256 MiB: `B = n` up to k=20, what the native install uses). With
   * `reopen` the slot's index is reopened when it is this key's
   * (`pnpw_key_open`), else installed. Returns `{handle, reopened, k,
   * digest, columns, indexBytes, deployed: true, location, slot}`.
   */
  installDeployedKey({ location, keyId, indexId, block = 0, reopen = true, digestHint = null } = {}) {
    this.#paged("pnpw_key_install");
    this.#tx("pnpw_tx_attach_index");
    if (keyId == null || indexId == null) {
      const bound = this.txBound?.[location];
      if (!bound) throw new TypeError(`pnp: installDeployedKey: ${location} was not attached with an index (attachTxKeys({keys, indexes}))`);
      keyId ??= bound.prover;
      indexId ??= bound.index;
    }
    if (!Number.isInteger(keyId) || !Number.isInteger(indexId)) throw new TypeError("pnp: installDeployedKey: keyId and indexId must be blob ids");
    this.#refusePartial(`installDeployedKey(${keyId} -> ${indexId})`, keyId, "key");
    // `digestHint` (64 hex chars or 32 bytes, from `indexDigest` of an
    // earlier open on this host): skips the re-hash of the `.prover` on a
    // module that exports `pnpw_key_open_hinted`; see `#keyOpen`.
    let handle = reopen ? this.#keyOpen(keyId, indexId, digestHint) : -11;
    const reopened = handle > 0;
    if (handle === -11) handle = this.e.pnpw_key_install(keyId, indexId, block);
    if (handle < 0) throw this.#txFail(`installDeployedKey(${location ?? keyId} -> ${indexId})`, handle);
    return Object.freeze({ handle, reopened, hinted: reopened && this.#hintUsable(digestHint), ...this.keyInfo(handle) });
  }

  /**
   * Prove a transaction: `tx` is
   * the unproven transaction's bytes as the wallet serialises it
   * (`Uint8Array`), `keys` the dApp's material for locations the attached
   * built-ins do not cover — `{[location]: {proverKey, verifierKey,
   * irSource}}`, each a `Uint8Array` — framed into the call beside the
   * transaction. The walk is the deployed ledger's own `Transaction::prove`
   * inside the module; the root RNG is seeded from `crypto.getRandomValues`
   * through `pnpw_entropy`. `signal` / `deadlineMs` work as for any proof (the cell
   * is read between the proofs; a cancel condemns the instance as for any
   * proof), `onProgress(p)` gets the running proof's snapshot with `proofs:
   * {done, total}` from the transaction's own events, `onEvent(e)` every
   * event (`tx_proof`: `a` = done, `b` = total; `(0, total)` first).
   * Returns `{bytes, len, digest, ms, proofs}` — `bytes` the proven,
   * UNSEALED transaction (`tagged_serialize`; the binding is the wallet's
   * to seal), `digest` its SHA-256 hex. A stand module also takes `seed` (a
   * u64 as a number), the conformance fixture's root: reach it through
   * `proveTransactionSeeded` of `@cardananium/prover-core/unstable`, never
   * with a real witness.
   *
   * The walk runs over `pnp_tx::Prover` on the module's
   * `OpfsHost` (the same prover as `pnp_prove_tx` natively: the paged
   * contexts over the attached blobs, the proofs one after another on this
   * thread with the pool's rayon inside each, the bytes the goldens'), and
   * the cell is read at every checkpoint inside the proofs, as for any
   * paged proof. `totalBytes` is the transaction's memory budget in linear
   * memory for this call (else the one `attachTxKeys` set, else
   * `autoBudget`'s for this instance). `scratchLimitBytes` is the most
   * scratch the transaction's proofs may put on the pool's scratch slot at
   * once, for this call (else the one `attachTxKeys` set, else none; 0 =
   * none): the plan predicts what each proof puts on the slot — the scratch
   * estimate less the RAM tier, sealed as the slot holds it — against the
   * scratch ceiling in equal shares and refuses a transaction no admitted
   * concurrency fits before any proof begins; a proof that outgrows its
   * share while it runs fails; both throw `PnpScratchLimitError` (code -30,
   * not the memory budget's refusal), the proof's scratch released and
   * the instance whole. The key index slots and the SRS are not scratch and
   * are not counted.
   */
  proveTransaction(opts) {
    try {
      return this.#proveTransaction(opts);
    } finally {
      this.#endHooks();
    }
  }

  #proveTransaction({ tx, keys = {}, signal, deadlineMs = null, onProgress, onEvent, seed = null, totalBytes = null, scratchLimitBytes = null } = {}) {
    this.#tx("pnpw_prove_tx");
    if (seed != null) this.#tx("pnpw_prove_tx_seeded", "seeded proving is for tests only: a seed fixes the randomness of a proof, and only a stand module takes one");
    if (!(tx instanceof Uint8Array) || tx.length === 0) throw new TypeError("pnp: proveTransaction: tx must be a non-empty Uint8Array");
    if (totalBytes != null && typeof this.e.pnpw_tx_host === "function") {
      if (!Number.isFinite(totalBytes) || totalBytes < 0) throw new RangeError("pnp: proveTransaction: invalid totalBytes");
      const rc = this.e.pnpw_tx_host(0, 0, totalBytes);
      if (rc < 0) throw this.#txFail("proveTransaction(host)", rc);
    }
    this.#txScratchLimit(scratchLimitBytes, "proveTransaction");
    const proofs = { done: 0, total: null };
    if (this.progressChannel) {
      this.progressChannel.hooks = {
        onProgress: onProgress ? (p) => onProgress({ ...p, proofs: { ...proofs } }) : null,
        onEvent: (e) => {
          if (e.kind === 9) { proofs.done = e.a; proofs.total = e.b; if (onProgress) onProgress({ ...(this.progress() ?? {}), proofs: { ...proofs } }); }
          if (onEvent) onEvent(e);
        },
      };
    }
    const n = this.#txInput(tx, keys);
    const t0 = Date.now();
    const ledger = this.txLedgerVersion;
    const len = this.#cancellable("proveTransaction", signal, () => (seed == null ? this.e.pnpw_prove_tx(ledger, n, t0) : this.e.pnpw_prove_tx_seeded(ledger, n, seed, t0)), deadlineMs);
    if (len < 0) throw this.#txFail("proveTransaction", len);
    const bytes = this.bytes(this.e.pnpw_proof_ptr(), len).slice();
    return { bytes, len, digest: this.text(this.e.pnpw_digest_hex_ptr(), 64), ms: Date.now() - t0, proofs: { ...proofs } };
  }

  /**
   * The last transaction's proofs, one row each (`pnpw_tx_proof_stats`,
   * detected by name: `null` on an older
   * module): `{location, k, proverKind: "paged" | "resident", proveMs, msPaused,
   * scratchHighWater, scratchReserved, scratchRead, scratchWritten,
   * diskRead, diskWritten, ramTierUsed, keyIndexRead, srsRead, reused}`,
   * the scratch fields as `storeStats` names them for a context. `diskRead
   * === diskWritten === 0` on every row: the transaction stayed in-core
   * (what `tx-measure.mjs --max-pages` reads). Empty before the first
   * transaction; a failed one leaves the previous.
   */
  txProofStats() {
    if (!this.e.pnpw_tx_proof_stats) return null;
    const n = this.e.pnpw_tx_proof_stats();
    if (n < 0) throw this.#txFail("txProofStats", n);
    const s = JSON.parse(this.text(this.e.pnpw_result_ptr(), n));
    return (s.proofs ?? []).map((p) => ({
      location: p.location, k: p.k, proverKind: p.prover_kind, proveMs: p.prove_ms, msPaused: p.ms_paused,
      scratchHighWater: p.scratch_high_water, scratchReserved: p.scratch_reserved,
      scratchRead: p.scratch_read, scratchWritten: p.scratch_written,
      diskRead: p.disk_read, diskWritten: p.disk_written, ramTierUsed: p.ram_tier_used,
      keyIndexRead: p.key_index_read, srsRead: p.srs_read, reused: p.reused,
    }));
  }

  /**
   * The walk without proving: every preimage through its circuit's
   * witness check. Returns `{proofs, kMax, kMin, external, bytesIn, walk:
   * [{location, k, external}]}` in walk order, or throws with the location
   * and reason (a missing key, a witness its circuit rejects).
   */
  checkTransaction({ tx, keys = {} } = {}) {
    this.#tx("pnpw_check_tx");
    if (!(tx instanceof Uint8Array) || tx.length === 0) throw new TypeError("pnp: checkTransaction: tx must be a non-empty Uint8Array");
    const n = this.#txInput(tx, keys);
    const rc = this.e.pnpw_check_tx(this.txLedgerVersion, n);
    if (rc < 0) throw this.#txFail("checkTransaction", rc);
    return JSON.parse(this.text(this.e.pnpw_result_ptr(), rc));
  }

  /**
   * The estimate: the walk as `checkTransaction`, each proof on the paged
   * model at its share of `totalBytes` (`autoBudget(...).totalBytes` for
   * this instance's maximum memory), summed, with the band (as for a single proof, the wasm
   * calibration). Returns `{proofs, kMax, threads, gpu, totalBytes,
   * peakBytes, concurrency, ioBytes, diskIoBytes, wallMs, wallMsLo,
   * wallMsHi, bandLo, bandHi, bandAssumed, fits, scratchBytes,
   * scratchLimitBytes}`: `scratchBytes` is what the admitted proofs are
   * predicted to hold on the pool's scratch slot at once (0 when every
   * proof's scratch stays in its RAM tier), `scratchLimitBytes` the scratch ceiling
   * the plan was made under (0 = none). With `scratchLimitBytes` (as
   * `proveTransaction`'s) a transaction the scratch ceiling does not fit throws
   * `PnpScratchLimitError`.
   */
  estimateTransaction({ tx, keys = {}, totalBytes, threads = 0, gpu = false, maxPages, profile, scratchLimitBytes = null } = {}) {
    this.#tx("pnpw_estimate_tx");
    if (!(tx instanceof Uint8Array) || tx.length === 0) throw new TypeError("pnp: estimateTransaction: tx must be a non-empty Uint8Array");
    if (totalBytes == null) totalBytes = autoBudget({ maxPages: maxPages ?? DEFAULT_MAX_PAGES, threads: Math.max(1, threads), profile: profile ?? null }).totalBytes;
    this.#txScratchLimit(scratchLimitBytes, "estimateTransaction");
    const n = this.#txInput(tx, keys);
    const rc = this.e.pnpw_estimate_tx(this.txLedgerVersion, n, totalBytes, threads, gpu ? 1 : 0);
    if (rc < 0) throw this.#txFail("estimateTransaction", rc);
    return JSON.parse(this.text(this.e.pnpw_result_ptr(), rc));
  }

  // -- measurement ---------------------------------------------------------

  /** Every memory signal the module can honestly produce. `null` means the
   *  host genuinely cannot answer, and is never replaced by a plausible
   *  number. */
  metrics() {
    const none = (x) => (x < 0 ? null : x);
    return {
      linearMemoryBytes: this.e.pnp_metrics_linear_memory_bytes(),
      liveBytes: none(this.e.pnp_metrics_live_bytes()),
      peakLiveBytes: none(this.e.pnp_metrics_peak_live_bytes()),
      retainedBytes: none(this.e.pnp_metrics_retained_bytes()),
      availableMemory: none(this.e.pnp_metrics_available_memory()),
    };
  }

  selfTest() {
    return this.e.pnp_metrics_selftest();
  }

  /// The scratch cipher of this module, checked against the reference
  /// implementation on `rounds` messages: `null` when the module seals with
  /// the reference itself (no simd128 cipher built in), 0 when every
  /// message agrees, otherwise 1 + the failing round.
  sealSelfTest(rounds = 600) {
    const f = this.e.pnpw_seal_selftest;
    if (typeof f !== "function") return null;
    const rc = f(rounds);
    return rc < 0 ? null : rc;
  }

  threadCap(n) {
    return this.e.pnpw_thread_cap(n) === 1;
  }

  builtWithAtomics() {
    return this.e.pnpw_built_with_atomics() === 1;
  }
}

// -- progress and events (ABI 6) ----------------------------------------------

/**
 * The phase marks of the paged prover, in order — the module's
 * `pnp_accel::progress::PHASES`. A progress message's `phase` indexes it.
 * The two `advice.*` marks recur once per advice phase of a multi-phase
 * circuit; `phase` is monotone (the largest reached), a `phase` EVENT
 * carries the mark as recorded.
 */
export const PHASE_NAMES = Object.freeze([
  "proof.start", "advice.start", "advice.synthesized", "advice.fractions.done", "advice.done",
  "lookups.permute.done", "products.done", "lookups.products.done", "vanishing.done", "cosets.done",
  "quotient.numerator.done", "quotient.done", "multi_open.start", "proof.done",
]);

/**
 * The sub-stage marks (`pnp_accel::progress::SUB_MARKS`, event kind 10): what
 * the paged prover closes inside a phase — the split the native trace prints,
 * on the wire. `a` is the index here, `b` the class or the lookup the mark
 * closes (the sort's mark carries 0). A sub-stage's time is the stretch
 * from the previous mark or phase boundary to its mark; a host sums them
 * by name.
 */
export const MARK_NAMES = Object.freeze([
  "lookups.permute.sorted", "lookups.permute.paired", "lookups.permute.committed",
  "numerator.class_cols", "numerator.windows",
  // A blocked four-step transform's passes; `b` = the transform's ordinal in the proof.
  "transform.columns", "transform.blocks", "transform.transpose",
  // The transform's start: the stretch to `transform.columns` is the column pass alone.
  "transform.start",
  // The multi-open's pieces: the q combinations, the divisions into f, its
  // commitment, the q evaluations; the last division before π's commitment.
  "multi_open.q_polys", "multi_open.f_poly", "multi_open.f_commit", "multi_open.q_evals", "multi_open.pi_division",
]);

/** `pnpw_event`'s kinds, by wire value. */
export const EVENT_KINDS = Object.freeze({
  1: "route", 2: "tier_spilled", 3: "gpu_refused", 4: "gpu_fallback",
  5: "phase", 6: "paused", 7: "resumed", 8: "resumed_from_phase",
  // A proof of the transaction completed — `a` = done, `b` = total; `(0, total)` before the first.
  9: "tx_proof",
  // A sub-stage mark inside a phase — `a` = the index in `MARK_NAMES`, `b` = the unit it closes.
  10: "mark",
});

/** `route` events' `a`: the `PNP_ROUTE_*` codes. */
export const ROUTE_NAMES = Object.freeze({ 1: "in-core (tiered)", 2: "paged", 3: "resident" });

/**
 * Where the module's two progress imports land (`load` makes one per
 * instance and hangs it on `pnp.progressChannel`). Every message is
 * delivered three ways, each optional: to the `{onProgress, onEvent}` the
 * current `provePaged` call passed (`hooks`); to the subscriptions
 * `Pnp.onProgress` / `Pnp.onEvent` hold; and — inside a dedicated worker —
 * `postMessage`d out as `{pnpProgress: p}` / `{pnpEvent: e}`, because a
 * message SENT from a worker blocked inside the proof is delivered even
 * though none can be received. `opts.postProgress` overrides the last:
 * `false` for none, a function to post through (what Node uses).
 *
 * A progress message is `{phase, phaseName, phases, bytesDone,
 * bytesPlanned, blocksDone, ms}`, `ms` on this side's clock since the
 * proof's `route` event (or its first message). An event is `{kind, name,
 * a, b, ms}` plus `phaseName` for a `phase` event and `route` for a
 * `route` one. `bytesDone / bytesPlanned` is the fraction: the scratch's
 * traffic against the split's model, monotone and the same for a given
 * proof on every host.
 *
 * Nothing here may throw: an exception out of a host import unwinds the
 * proof. A listener's exception is kept in `error` and the proof goes on.
 */
export function progressChannel(opts = {}) {
  const inWorker = typeof WorkerGlobalScope !== "undefined" && typeof self !== "undefined" && typeof self.postMessage === "function";
  const post = opts.postProgress === false ? null
    : typeof opts.postProgress === "function" ? opts.postProgress
    : inWorker ? (m) => self.postMessage(m) : null;
  const now = () => (typeof performance !== "undefined" ? performance.now() : Date.now());
  const ch = {
    t0: 0,
    last: null,
    lastEvent: null,
    count: 0,
    eventCount: 0,
    error: null,
    hooks: { onProgress: null, onEvent: null },
    listeners: { progress: new Set(), event: new Set() },
    subscribe(what, fn) {
      const set = ch.listeners[what];
      set.add(fn);
      return () => set.delete(fn);
    },
    deliver(what, payload, message) {
      try { ch.hooks[what === "progress" ? "onProgress" : "onEvent"]?.(payload); } catch (e) { ch.error = e; }
      for (const l of ch.listeners[what]) { try { l(payload); } catch (e) { ch.error = e; } }
      if (post) { try { post(message); } catch (e) { ch.error = e; } }
    },
    onProgress(phase, bytesDone, bytesPlanned, blocksDone) {
      const t = now();
      // A proof's first message — the host's "starting" one, nothing done
      // yet, before its route event — starts its clock.
      if (!ch.t0 || (phase === 0 && bytesDone === 0 && blocksDone === 0)) ch.t0 = t;
      const p = {
        phase, phaseName: PHASE_NAMES[phase] ?? String(phase), phases: PHASE_NAMES.length,
        bytesDone, bytesPlanned, blocksDone, ms: Math.round(t - ch.t0),
      };
      ch.last = p;
      ch.count++;
      ch.deliver("progress", p, { pnpProgress: p });
      return t;
    },
    onEvent(kind, a, b) {
      const t = now();
      // A proof's clock starts at its `route` event, which every host
      // sends before the prover's first mark (or at `proof.start`, for a host
      // that plans nothing); the host's final snapshot after `proof.done`
      // is still on the old clock.
      if (kind === 1 || (kind === 5 && a === 0 && !ch.t0)) ch.t0 = t;
      const e = { kind, name: EVENT_KINDS[kind] ?? String(kind), a, b, ms: Math.round(t - ch.t0) };
      if (kind === 5) e.phaseName = PHASE_NAMES[a] ?? String(a);
      if (kind === 10) e.markName = MARK_NAMES[a] ?? String(a);
      if (kind === 1) e.route = ROUTE_NAMES[a] ?? String(a);
      ch.lastEvent = e;
      ch.eventCount++;
      ch.deliver("event", e, { pnpEvent: e });
    },
  };
  return ch;
}

// -- the paged prover's host side --------------------------------------------

/**
 * The blob ids the hosts in this repository agree on. A store is a map from
 * small integers to open synchronous handles, and these are the integers:
 * the journal (as it always was), the key file, the key index, a published
 * SRS, and the scratch. A host is free to use others; the module takes ids.
 */
export const POOL = Object.freeze({ journal: 1, key: 2, keyIndex: 3, srs: 4, scratch: 5, checkpoint: 6 });

// ---------------------------------------------------------------------------
// The transaction's blobs and framing
// ---------------------------------------------------------------------------

/** The first blob id the transaction's artefacts take: every id below is
 *  `POOL`'s or an app's. */
export const TX_POOL_BASE = 16;

/**
 * Blob ids for a network's deployed artefacts, in `deployedSet` order from
 * `base`: `ids[path]` for `fetchArtefacts({ids})`, `keys[location] =
 * {prover, verifier, ir}` and `srs[k]` for `attachTxKeys`, then one
 * `indexes[location]` per proving location — the key index slot the
 * module installs into and reopens across loads — and `next`,
 * the first id after all of them. One id per file, stable for a manifest,
 * so a store the artefacts were fetched into once is attached the same
 * way on every load. A host opens every id here before the first call.
 */
export function txBlobIds(manifest, base = TX_POOL_BASE) {
  const ids = {};
  let next = base;
  for (const path of deployedSet(manifest)) ids[path] = next++;
  const keys = {};
  for (const key of manifest.keys) {
    if (!Number.isInteger(key.k)) continue;
    keys[key.location] = { prover: ids[key.files.prover.path], verifier: ids[key.files.verifier.path], ir: ids[key.files.bzkir.path], k: key.k };
  }
  const srs = {};
  for (const s of manifest.srs) if (ids[s.path] != null) srs[s.k] = ids[s.path];
  const indexes = {};
  for (const location of Object.keys(keys)) indexes[location] = next++;
  return { ids, keys, srs, indexes, next };
}

/**
 * The keys blob the module reads (`pnp_tx_host::decode_keys`, the same
 * bytes `pnp_prove_tx` takes natively): `u32 count`, then per key `u32
 * len + location` (UTF-8), `u32 len + irSource`, `u32 len + proverKey`,
 * `u32 len + verifierKey`, little-endian. `keys` is `{[location]:
 * {proverKey, verifierKey, irSource}}` of `Uint8Array`s (the connector's
 * zkConfig, the ledger's `ProvingKeyMaterial` fields).
 */
export function frameTxKeys(keys = {}) {
  const entries = Object.entries(keys);
  const enc = new TextEncoder();
  const parts = [];
  let total = 4;
  for (const [location, m] of entries) {
    const loc = enc.encode(location);
    const ir = m.irSource ?? m.ir_source, pk = m.proverKey ?? m.prover_key, vk = m.verifierKey ?? m.verifier_key;
    for (const [name, v] of [["irSource", ir], ["proverKey", pk], ["verifierKey", vk]]) {
      if (!(v instanceof Uint8Array) || v.length === 0) throw new TypeError(`pnp: keys[${location}].${name} must be a non-empty Uint8Array`);
    }
    if (loc.length === 0) throw new TypeError("pnp: an empty key location");
    parts.push(loc, ir, pk, vk);
    total += 16 + loc.length + ir.length + pk.length + vk.length;
  }
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, entries.length, true);
  let at = 4;
  for (const p of parts) {
    dv.setUint32(at, p.length, true);
    out.set(p, at + 4);
    at += 4 + p.length;
  }
  return out;
}

/** `[u32 tx_len][tx][keys blob]`: the input of `pnpw_prove_tx`, `pnpw_check_tx`, `pnpw_estimate_tx`. */
export function frameTxInput(tx, keys = {}) {
  const k = frameTxKeys(keys);
  const out = new Uint8Array(4 + tx.length + k.length);
  new DataView(out.buffer).setUint32(0, tx.length, true);
  out.set(tx, 4);
  out.set(k, 4 + tx.length);
  return out;
}

/**
 * The session key of a resumable proof, kept where a killed page can find
 * it and the module never can: a
 * **non-extractable** AES-KW `CryptoKey` generated once per origin and
 * kept in IndexedDB wraps each 32-byte session key; the wrapped bytes sit
 * beside it. `load(name)` gives the raw 32 bytes back (or `null`),
 * `save(name, key)` wraps and stores them, `remove(name)` deletes the
 * wrapped copy — what the page does when the proof completes, is cancelled
 * or is abandoned. `fresh()` draws 32 bytes from `crypto.getRandomValues`.
 * Throws where there is no IndexedDB (Node): a host without one keeps the
 * key its own way (the tests pass the bytes).
 */
export function sessionKeys({ dbName = "pnp-session-keys", wrapName = "wrap" } = {}) {
  const idb = globalThis.indexedDB;
  const subtle = globalThis.crypto?.subtle;
  if (!idb || !subtle) throw new Error("pnp: sessionKeys needs IndexedDB and WebCrypto (a page, not Node)");
  const open = () => new Promise((resolve, reject) => {
    const req = idb.open(dbName, 1);
    req.onupgradeneeded = () => req.result.createObjectStore("keys");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  const tx = async (mode, f) => {
    const db = await open();
    try {
      return await new Promise((resolve, reject) => {
        const t = db.transaction("keys", mode);
        const r = f(t.objectStore("keys"));
        r.onsuccess = () => resolve(r.result);
        r.onerror = () => reject(r.error);
      });
    } finally {
      db.close();
    }
  };
  const wrapKey = async () => {
    const have = await tx("readonly", (st) => st.get(wrapName));
    if (have) return have;
    const k = await subtle.generateKey({ name: "AES-KW", length: 256 }, false, ["wrapKey", "unwrapKey"]);
    await tx("readwrite", (st) => st.put(k, wrapName));
    return k;
  };
  return {
    fresh() {
      const k = new Uint8Array(32);
      globalThis.crypto.getRandomValues(k);
      return k;
    },
    async save(name, key) {
      if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error("pnp: a session key is 32 bytes");
      const raw = await subtle.importKey("raw", key, { name: "AES-GCM" }, true, ["encrypt"]);
      const wrapped = await subtle.wrapKey("raw", raw, await wrapKey(), "AES-KW");
      await tx("readwrite", (st) => st.put(new Uint8Array(wrapped), `key:${name}`));
    },
    async load(name) {
      const wrapped = await tx("readonly", (st) => st.get(`key:${name}`));
      if (!wrapped) return null;
      const raw = await subtle.unwrapKey("raw", wrapped, await wrapKey(), "AES-KW", { name: "AES-GCM" }, true, ["encrypt"]);
      return new Uint8Array(await subtle.exportKey("raw", raw));
    },
    async remove(name) {
      await tx("readwrite", (st) => st.delete(`key:${name}`));
    },
  };
}

/**
 * What linear memory holds beside the prover's budget, in bytes — the fixed
 * overheads the module's maximum memory (`maxPages`) has to leave room for. Measured, not
 * chosen.
 *
 * `staticBytes`: the module's data segments plus its 1 MiB shadow stack and
 * the allocator's first arena (~1.4 MiB at load). `threadBytes`: a
 * worker's 2 MiB stack and its TLS block, `pnpw_alloc`'d on the main
 * instance per spawned thread. `fixedBytes`: what the paged path holds that
 * the budget does not count — the key head, the three stores' 1 MiB staging
 * each, the SRS reader's 2 MiB stage, the proof and result buffers.
 * `slack`: dlmalloc's fragmentation over the budget's live set, as a
 * fraction; a 2.9 GiB live set has failed in 4 GiB.
 */
//
// Measured on a paged k=15 proof:
// linear memory 12.2 MiB under a 2 MiB budget on one thread and 18.3 MiB on
// four, i.e. a residual of ~9.7 MiB beside the budget and the stacks; 37.7 /
// 44.9 MiB under 96 MiB (1 / 4 threads); 73.5 / 78.4 MiB under 256 MiB. The
// residual is the advice page cache (2 pages of min(2^15, n) rows per
// advice column, saturated from k=15 on) plus the stores' staging and the
// head; `fixedBytes` covers it with a third to spare. The slack over the
// budget is not reached at these sizes — the prover's phases hold their
// fraction of the budget one at a time, not summed — and stays at a quarter
// until a k ≥ 20 run says otherwise.
export const PAGED_OVERHEADS = Object.freeze({
  staticBytes: 3 << 20,
  threadBytes: THREAD_STACK_BYTES + (64 << 10),
  fixedBytes: 10 << 20,
  slack: 0.25,
});

/**
 * The module's maximum memory (`maxPages`) for a paged proof at `budgetBytes` on `threads`:
 *
 *     pages = ceil((static + fixed + threadBytes·(T−1) + budget·(1 + slack)) / 64 KiB)
 *
 * One function, so every host computes the same number from the same
 * constants and a measurement under it is a measurement under a hard
 * maximum memory — `capOwnedMemory` rewrites the module's memory maximum to it and
 * `memory.grow` fails against it. Override an overhead to re-measure.
 */
export function pagedMaxPages({ budgetBytes, threads = 1, overheads = {} } = {}) {
  if (!Number.isFinite(budgetBytes) || budgetBytes < 0) throw new RangeError("pnp: invalid budgetBytes");
  const o = { ...PAGED_OVERHEADS, ...overheads };
  const bytes = o.staticBytes + o.fixedBytes + o.threadBytes * Math.max(0, threads - 1) + budgetBytes * (1 + o.slack);
  return Math.max(1, Math.min(65536, Math.ceil(bytes / PAGE)));
}

/**
 * The total a paged proof may hold in linear memory before the split:
 * ONE function, so every host derives the same
 * number from the same facts:
 *
 *     maxMemory = maxPages · 64 KiB                          the module's hard memory maximum
 *     room    = (maxMemory − static − fixed − threadBytes·(T−1)) / (1 + slack)
 *                                                          `pagedMaxPages` inverted: the budget that
 *                                                          maximum memory was (or would be) computed for
 *     profile = executionProfile.maxPages · 64 KiB         the profile's prover share
 *                                                          (memoryBudget − reserve − GPU − caches − ring)
 *     device  = navigator.deviceMemory · GiB / 4            a tab's share of the device-class hint
 *     total   = min(room, profile, device)                 the ones that are known; never below 16 MiB
 *
 * The module then splits `total` between the prover's blocks and the scratch's
 * RAM tier (`Pnp.budgetSplit`, `pnp_store::Budget::split`): the prover first,
 * up to the budget its blocks stop growing at, the tier up to the scratch
 * estimate, the spare to the key index. Both halves live under `maxPages`:
 * `floor + tier ≤ total ≤ room`, which is what makes the maximum memory a maximum.
 * `{totalBytes, source, maxMemoryBytes, roomBytes, profileBytes, deviceBytes,
 * gpuReservedBytes}`.
 *
 * `gpuReservedBytes`: what an accelerator holds *inside* this
 * total that the split must leave alone — carried through to
 * `Pnp.budgetSplit`, which takes it off the total before dividing it and
 * reports it. 0 by default: the WebGPU ring and the agent copy are outside
 * linear memory and already out of the profile's prover share
 * (`executionProfile`: `memoryBudget − reserve − GPU − caches − ring`), so
 * a browser host has nothing more to reserve; a host that puts accelerator
 * buffers inside the maximum memory names them here.
 */
export function autoBudget({ maxPages = DEFAULT_MAX_PAGES, threads = 1, profile = null, deviceMemoryGiB, overheads = {}, gpuReservedBytes = 0 } = {}) {
  if (!Number.isFinite(gpuReservedBytes) || gpuReservedBytes < 0) throw new RangeError("pnp: invalid gpuReservedBytes");
  const o = { ...PAGED_OVERHEADS, ...overheads };
  const maxMemoryBytes = maxPages * PAGE;
  const roomBytes = Math.floor((maxMemoryBytes - o.staticBytes - o.fixedBytes - o.threadBytes * Math.max(0, threads - 1)) / (1 + o.slack));
  const profileBytes = profile && Number.isFinite(profile.maxPages) ? profile.maxPages * PAGE : null;
  const gib = deviceMemoryGiB ?? (typeof navigator !== "undefined" && Number.isFinite(navigator.deviceMemory) ? navigator.deviceMemory : null);
  const deviceBytes = gib != null ? Math.floor((gib * 1073741824) / 4) : null;
  let totalBytes = roomBytes;
  let source = "maxMemory";
  if (profileBytes != null && profileBytes < totalBytes) { totalBytes = profileBytes; source = "profile"; }
  if (deviceBytes != null && deviceBytes < totalBytes) { totalBytes = deviceBytes; source = "device"; }
  totalBytes = Math.max(16 << 20, totalBytes);
  return Object.freeze({ totalBytes, source, maxMemoryBytes, roomBytes, profileBytes, deviceBytes, gpuReservedBytes });
}

/**
 * The `resources` of an admission on a paged host, from what the page
 * can see and what it has decided:
 *
 *   memory_bytes        the whole memory budget the host will split (`autoBudget`'s
 *                       total, or a caller's) — the admission splits it as the
 *                       module does (`tiered_store`, on by default) and derives
 *                       the paged floor from the prover's half
 *   tiered_store        whether the scratch runs tiered (RAM first, OPFS after);
 *                       `false` reads memory_bytes
 *                       as the prover's budget alone
 *   scratch_dir         where the OPFS store lives; named in the verdict
 *   storage_free_bytes  `navigator.storage.estimate()`'s quota minus usage —
 *                       ADVISORY (40 GiB of sync-handle writes have
 *                       gone through against a 10 GiB quota); omitted when
 *                       the API is absent, and the module then says "free
 *                       space unknown" rather than inventing a figure
 *   have_key_index      whether `installKey` has already left this key's
 *                       index in the store (`keyInfo().installed`)
 *
 * `estimate` is an argument so a test, a worker without `navigator.storage`
 * or a host that measured its disk itself can supply the figure; the default
 * is the page's own API.
 */
export async function pagedResources({
  budgetBytes,
  scratchDir = "opfs:/pnp",
  tieredStore = true,
  haveKeyIndex = false,
  haveProvingKey = false,
  haveSrsK = null,
  deadlineMs = null,
  estimate = globalThis.navigator?.storage?.estimate?.bind(globalThis.navigator.storage),
} = {}) {
  if (!Number.isFinite(budgetBytes) || budgetBytes <= 0) throw new RangeError("pnp: invalid budgetBytes");
  const resources = {
    memory_bytes: Math.floor(budgetBytes),
    scratch_dir: scratchDir,
    have_key_index: !!haveKeyIndex,
    have_proving_key: !!haveProvingKey,
    // Every host runs the scratch tiered: the
    // budget is the whole memory budget and the module's verdict says whether
    // the RAM tier covers the scratch ("in core (tiered)") or the OPFS blob
    // takes the rest ("needs paging").
    tiered_store: tieredStore,
  };
  if (haveSrsK != null) resources.have_srs_k = haveSrsK;
  if (deadlineMs != null) resources.deadline_ms = deadlineMs;
  if (typeof estimate === "function") {
    try {
      const e = await estimate();
      if (e && Number.isFinite(e.quota)) resources.storage_free_bytes = Math.max(0, Math.floor(e.quota - (e.usage ?? 0)));
    } catch {
      // No figure is better than a wrong one; the verdict says "unknown".
    }
  }
  return resources;
}

/**
 * Stream `source` — a `ReadableStream` (a `fetch` body), a `Blob`, or an
 * async iterable of `Uint8Array`s — into blob `id` of `store`, chunk by
 * chunk, and return the byte count. Never holds the file: a key at k=25 is
 * 94 GiB and an SRS 6 GiB, and an `ArrayBuffer` of either is exactly the
 * allocation a browser must not make. Works wherever the
 * store's `writeFrom` does — a dedicated worker with sync access handles, or
 * Node over a file — which is where the proof runs anyway.
 */
export async function streamToBlob(source, store, id, { truncate = true, onProgress, signal } = {}) {
  // `signal`. Already aborted: nothing is touched. Aborted
  // mid-stream: the source is cancelled, the bytes written so far are
  // flushed and the blob is truncated to exactly them, and the rejection is
  // a `PnpStreamAbortedError` (`name: "AbortError"`, `bytes`, `blobId`).
  if (signal?.aborted) throw new PnpStreamAbortedError(id, 0, signal.reason);
  const stream = source instanceof ReadableStream ? source
    : typeof source?.stream === "function" ? source.stream()
    : null;
  const reader = stream ? stream.getReader() : null;
  const iter = reader ? null : (source[Symbol.asyncIterator]?.() ?? source[Symbol.iterator]());
  const next = reader ? () => reader.read() : () => iter.next();
  // The abort interrupts a pending read (a Blob's stream never rejects on
  // its own; a fetch body whose fetch got the signal does, and lands in the
  // same catch).
  let onAbort = null;
  const aborted = new Promise((_, reject) => {
    if (!signal) return;
    onAbort = () => reject(new PnpStreamAbortedError(id, -1, signal.reason));
    signal.addEventListener("abort", onAbort, { once: true });
  });
  aborted.catch(() => {});
  if (truncate) store.truncate(id, 0);
  let off = 0;
  try {
    for (;;) {
      const { value, done } = signal ? await Promise.race([next(), aborted]) : await next();
      if (done) break;
      const view = value instanceof Uint8Array ? value : new Uint8Array(value);
      let at = 0;
      while (at < view.length) {
        const n = store.writeFrom ? store.writeFrom(id, off, view.subarray(at)) : store.write(id, off, view.subarray(at));
        if (!(n > 0)) throw new Error(`pnp: store wrote ${n} bytes into blob ${id} at ${off}`);
        at += n;
        off += n;
      }
      if (onProgress) onProgress(off);
      if (signal?.aborted) throw new PnpStreamAbortedError(id, off, signal.reason);
    }
    store.flush(id);
    return off;
  } catch (e) {
    if (!signal?.aborted) throw e;
    // Stop the source, keep what was flushed, and say how much.
    try { await (reader ? reader.cancel(signal.reason) : iter?.return?.()); } catch { /* the source is gone either way */ }
    const err = new PnpStreamAbortedError(id, off, signal.reason);
    try {
      store.flush(id);
      store.truncate(id, off);
    } catch (e2) {
      err.storeError = e2;
    }
    throw err;
  } finally {
    if (onAbort) signal.removeEventListener("abort", onAbort);
  }
}

/** A stream into a blob that `signal` aborted: `bytes` were
 *  written and flushed and the blob is truncated to them; `name` is
 *  "AbortError" as the platform spells it. */
export class PnpStreamAbortedError extends Error {
  constructor(blobId, bytes, reason) {
    super(`pnp: the stream into blob ${blobId} was aborted after ${Math.max(0, bytes)} bytes; the blob holds exactly those`);
    this.name = "AbortError";
    this.blobId = blobId;
    this.bytes = Math.max(0, bytes);
    this.cause = reason;
  }
}

/**
 * Fetch `url` straight into blob `id` of `store` — the key or the SRS into
 * OPFS, never into an `ArrayBuffer`. `fetchImpl` is an argument for the
 * same reason `fetchKeyRanges` takes one.
 */
export async function fetchToBlob(url, store, id, { fetchImpl = globalThis.fetch, onProgress, signal } = {}) {
  if (typeof fetchImpl !== "function") throw new TypeError("pnp: no fetch available");
  // The signal goes to the fetch (the connection is dropped)
  // and to the stream (the blob is truncated to what was flushed).
  if (signal?.aborted) throw new PnpStreamAbortedError(id, 0, signal.reason);
  let r;
  try {
    r = await fetchImpl(url, signal ? { signal } : undefined);
  } catch (e) {
    if (signal?.aborted) throw new PnpStreamAbortedError(id, 0, signal.reason);
    throw e;
  }
  if (!r.ok || !r.body) throw new Error(`pnp: ${url} answered ${r.status}`);
  return streamToBlob(r.body, store, id, { onProgress, signal });
}

// ---------------------------------------------------------------------------
// Which module this engine can run.
//
// The prover is built in variants — `pnp_wasm.wasm` and
// `pnp_wasm_threads.wasm`, and beside each a `_simd` build whose sealed
// scratch cipher runs on WebAssembly SIMD (the same bytes at 2.8x the rate;
// 11-14 % of a k=22-25 proof). A module
// that uses a feature the engine lacks does not validate, so the feature is
// never a build's baseline: the host asks here and loads the best variant
// the engine supports, and the plain one everywhere else. The rule for
// every such capability — detect, load what works, fall back.

// `(func (result v128) i32.const 0 i8x16.splat i8x16.popcnt)`: validates
// only where fixed-width SIMD does (Chrome 91, Firefox 89, Safari 16.4).
const SIMD_PROBE = new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11,
]);
let simdAnswer = null;

/** Whether this engine validates WebAssembly SIMD (asked once). */
export function wasmSimd() {
  if (simdAnswer === null) {
    try {
      simdAnswer = typeof WebAssembly === "object" && WebAssembly.validate(SIMD_PROBE);
    } catch {
      simdAnswer = false;
    }
  }
  return simdAnswer;
}

/** Whether this context can run the threads module: shared memory and workers. */
export function wasmThreads() {
  if (typeof SharedArrayBuffer !== "function" || typeof Atomics !== "object") return false;
  if (typeof crossOriginIsolated === "boolean" && !crossOriginIsolated) return false;
  return true;
}

/**
 * The module file names this engine can run for a proof on `threads`
 * threads, best first; the last is always one every engine loads for that
 * thread count. `simd: false` leaves the SIMD variants out (an A/B, or a
 * bundle built without them).
 */
export function moduleVariants({ threads = 1, simd = wasmSimd() } = {}) {
  const base = threads > 1 && wasmThreads() ? "pnp_wasm_threads" : "pnp_wasm";
  return simd ? [`${base}_simd.wasm`, `${base}.wasm`] : [`${base}.wasm`];
}

/**
 * The best module this engine can run that the host actually serves:
 * `resolve(name)` gives a variant's URL (a directory string ending in "/"
 * works too), and each candidate of `moduleVariants` is asked for with a
 * HEAD until one answers — a bundle without the SIMD builds loads the plain
 * module, not an error. Returns `{ url, name, simd, threads }`.
 */
export async function pickModule(resolve, { threads = 1, simd = wasmSimd(), fetchImpl = globalThis.fetch } = {}) {
  const at = typeof resolve === "function" ? resolve : (name) => `${resolve}${name}`;
  const names = moduleVariants({ threads, simd });
  const describe = (name) => ({ url: at(name), name, simd: name.endsWith("_simd.wasm"), threads: name.startsWith("pnp_wasm_threads") });
  for (const name of names.slice(0, -1)) {
    try {
      const r = await fetchImpl(at(name), { method: "HEAD" });
      if (r.ok) return describe(name);
    } catch {
      // Not served: the next variant.
    }
  }
  return describe(names[names.length - 1]);
}

/**
 * Everything about this host that a wasm module cannot see for itself.
 *
 * The Rust side is explicit that it cannot: `probe/wasm.rs` records
 * `GpuClass::Unknown` with the note "WebGPU adapter presence must be injected
 * (navigator.gpu is JS-side)". Until recently `BrowserCaps` had no field to
 * inject it through, so a browser could never report a GPU and the planner
 * never selected one — which made the wasm CPU path look like the only one it
 * had. It is not: the same context that runs this code was measured at 438 ms
 * for a k=13 MSM on the CPU and 9.3 ms on its own WebGPU.
 *
 * Returns the `browser` object of an `Overrides` document, ready to hand to
 * `caps_from_json` / `plan_from_json`.
 *
 * ASYNC because `requestAdapter` is. A synchronous caller that skips this gets
 * `webgpu_adapter: null`, which the planner reads as "unmeasured" rather than
 * "absent" — a distinction worth 47x and the reason the field is tri-state.
 */
export async function probeBrowser(context) {
  const out = {
    context,
    cross_origin_isolated: typeof crossOriginIsolated === "boolean" ? crossOriginIsolated : null,
    shared_array_buffer: typeof SharedArrayBuffer !== "undefined",
    worker_constructor: typeof Worker !== "undefined",
    hardware_concurrency:
      typeof navigator !== "undefined" && navigator.hardwareConcurrency
        ? navigator.hardwareConcurrency
        : null,
    device_memory_gib:
      typeof navigator !== "undefined" && navigator.deviceMemory ? navigator.deviceMemory : null,
    webgpu_adapter: null,
    webgpu_limits: null,
    webgpu_adapter_note: null,
  };

  if (typeof navigator === "undefined" || !navigator.gpu) {
    // No `navigator.gpu` at all is a MEASUREMENT of absence, not a failure to
    // look — this browser or this context does not have the API.
    out.webgpu_adapter = false;
    out.webgpu_adapter_note = "navigator.gpu is undefined in this context";
    return out;
  }
  try {
    const adapter = await navigator.gpu.requestAdapter();
    out.webgpu_adapter = !!adapter;
    if (adapter) {
      const l = adapter.limits ?? {};
      out.webgpu_limits = {
        max_buffer_bytes: l.maxBufferSize ?? null,
        max_storage_binding_bytes: l.maxStorageBufferBindingSize ?? null,
        max_workgroup_storage_bytes: l.maxComputeWorkgroupStorageSize ?? null,
        max_invocations_per_workgroup: l.maxComputeInvocationsPerWorkgroup ?? null,
      };
      const info = adapter.info ?? null;
      out.webgpu_adapter_note = info
        ? `${info.vendor ?? "?"} / ${info.architecture ?? "?"}`
        : "adapter present, no info exposed";
    } else {
      out.webgpu_adapter_note = "navigator.gpu present but requestAdapter returned null";
    }
  } catch (e) {
    // An exception is not an absence. Leaving the field null keeps it
    // "unmeasured", which is the honest state and the one the planner
    // distinguishes.
    out.webgpu_adapter_note = `requestAdapter threw: ${e}`;
  }
  return out;
}


/**
 * The largest MSM block the paged prover issues at `budgetBytes` for a
 * `2^k` domain: `pnp_store::Budget::msm_block_rows_for(n, columns)`,
 * transcribed — the largest power of two `M` with
 * `(32·columns + 96)·M ≤ 0.4·budget`, at most `min(B, 2^20)` where `B` is
 * the transform block (`80·B ≤ 0.5·budget`, `B ≤ n`). `columns = 1` is a
 * single column's commitment and the widest request any commit makes (K
 * columns share one base block and get fewer rows each), so it is the
 * number a GPU ring is sized on. A transcription and not the source, so it
 * is pinned to the module's own `pnpw_budget_plan().msm_ring_rows` by
 * `e2e/node/tests/paged-ring.test.mjs` over a grid of budgets and k — the
 * ring is made before any module is loaded, in the agent that owns
 * neither, which is why a JS twin exists at all. `budgetBytes = 0` is the
 * unbounded budget (block `n`, MSM block `min(n, 2^20)`).
 *
 * Why the ring must hold a whole block: the bridge (`pnp-wasm/src/gpu.rs`)
 * routes a streamed commitment to the agent once, at its start, and a
 * block the ring cannot carry is refused (`GPU_FAILED`), after which the
 * rest of that stream is blst's. A ring sized for k=15 — `maxN = 2^15` —
 * answered 8 of 150 MSMs at k=22 in the extension, because every paged
 * block was 2^18..2^21 rows.
 */
export function pagedMsmBlockRows({ k, budgetBytes = 0, columns = 1 }) {
  if (!Number.isInteger(k) || k < 1 || k > 40) throw new RangeError("pnp: invalid k");
  if (!Number.isSafeInteger(budgetBytes) || budgetBytes < 0) throw new RangeError("pnp: invalid budgetBytes");
  if (!Number.isInteger(columns) || columns < 0) throw new RangeError("pnp: invalid columns");
  const n = 2 ** k;
  // Largest power of two ≤ x, and 1 for x < 1 — `floor_pow2` in budget.rs;
  // by doubling, not `Math.log2`, which rounds near a power of two.
  const floorPow2 = (x) => { let p = 1; while (p * 2 <= x) p *= 2; return p; };
  if (budgetBytes === 0) return Math.min(n, 1 << 20);
  const B = Math.min(floorPow2(Math.floor(Math.floor(budgetBytes / 2) / 80)), Math.max(n, 1));
  const msm = Math.min(B, 1 << 20);
  const perRow = 32 * Math.max(columns, 1) + 96;
  return Math.min(floorPow2(Math.floor(Math.floor(budgetBytes * 4 / 10) / perRow)), msm);
}

/** A host allocation policy, not a measurement of free RAM. deviceMemory is
 * deliberately not converted into a process memory limit. Choose before creating
 * the pool; a lifecycle change applies to CPU threads in the next session.
 * GPU time/batch/budget changes may be applied between completed requests.
 *
 * `msmBlockRows`: the paged prover's MSM block — `pagedMsmBlockRows`
 * or the module's `budgetPlan().msmRingRows` — raises `maxN` to it, so the
 * ring and the agent's input copy hold one whole block with `maxBatch`
 * jobs. It is charged like any other `maxN`: at 2^20 rows and `maxBatch: 2`
 * that is 160 MiB of ring and 160 MiB of agent copy, and the default 512
 * MiB `memoryBudgetBytes` leaves the prover 26 MiB; a paged host at a 1 GiB
 * prover budget passes a `memoryBudgetBytes` that covers the prover's own
 * `pagedMaxPages` plus these two, or a smaller `maxBatch`. The profile
 * throws rather than shipping a ring the prover cannot live beside.
 */
export function executionProfile(browser, options = {}) {
  const MiB = 1048576;
  const integer = (name, fallback, min, max) => {
    const value = options[name] ?? fallback;
    if (!Number.isSafeInteger(value) || value < min || value > max)
      throw new RangeError(`pnp: invalid profile ${name}`);
    return value;
  };
  const mode = options.mode ?? "interactive";
  if (!["interactive", "sustained"].includes(mode)) throw new RangeError("pnp: invalid profile mode");
  const parallel = browser.cross_origin_isolated === true && browser.shared_array_buffer === true && browser.worker_constructor === true;
  const hardware = Math.max(1, Math.floor(browser.hardware_concurrency || 1));
  // An explicit `threads` wins (clamped to the hardware); the default is the
  // policy cap above, never more than `hardwareConcurrency`.
  const threads = parallel ? integer("threads", mode === "sustained" ? Math.min(hardware, THREADS_CAP_SUSTAINED) : interactiveThreads(hardware), 1, hardware) : 1;
  const memoryBudgetBytes = integer("memoryBudgetBytes", 512 * MiB, 64 * MiB, 0xffffffff);
  const reserveBytes = integer("reserveBytes", 64 * MiB, 0, memoryBudgetBytes);
  const gpuMemoryBytes = integer("gpuMemoryBytes", Math.min(96 * MiB, Math.floor(memoryBudgetBytes / 5)), 0, memoryBudgetBytes);
  const maxBatch = integer("maxBatch", mode === "sustained" ? 1 : 2, 1, 4);
  // The paged prover's block wins over the resident default of 2^15 (the
  // largest MSM a k=15 proof issues); a caller's explicit `maxN` above it
  // still stands.
  const msmBlockRows = options.msmBlockRows === undefined ? 0 : integer("msmBlockRows", 0, 1, 1 << 22);
  const maxN = Math.max(integer("maxN", 1 << 15, 1, 1 << 22), msmBlockRows);
  // Header + largest scalar batch + shared bases + projective results.
  const agentInputBytes = maxN * (8 * maxBatch + 24) * 4;
  // The ring's own size (`pnp-ring.mjs`): its header, the largest request,
  // the results.
  const ringBytes = ringBytesFor(maxN, maxBatch);
  const baseCacheBytes = integer("baseCacheBytes", Math.min(6 * MiB, Math.floor(gpuMemoryBytes / 8)), 0, gpuMemoryBytes);
  const srsCacheBytes = integer("srsCacheBytes", 32 * MiB, 0, memoryBudgetBytes);
  // Agent retains a CPU snapshot of each resident base table in addition to
  // its GPU allocation. Prover snapshots/cache are inside its linear memory.
  const proverBytes = memoryBudgetBytes - reserveBytes - gpuMemoryBytes - baseCacheBytes - ringBytes - agentInputBytes;
  if (proverBytes < 16 * MiB) throw new RangeError("pnp: profile leaves insufficient prover memory");
  return Object.freeze({ mode, threads, minPoints: integer("minPoints", 8192, 1, 0x7fffffff),
    // One MSM submission's budget. At 32 ms a 2^20-row block went as ~20
    // submissions, each paying the bucket reduction and the host's combine
    // again; 100 ms measured −8.7 % of a k=22 proof and −8.6 % of k=25 at
    // 300 ms (Chrome, Metal), with no change at k ≤ 15 (one submission a
    // request already).
    submissionMs: integer("submissionMs", mode === "sustained" ? 16 : 100, 1, 1000),
    gpuMemoryBytes, maxBatch, baseCacheBytes, srsCacheBytes, memoryBudgetBytes, reserveBytes,
    maxN, msmBlockRows, ringBytes, agentInputBytes, maxPages: Math.floor(proverBytes / PAGE),
    browser, budgetSource: "application policy; not measured free memory" });
}


/**
 * The two cheap reads that describe a proving key, over HTTP.
 *
 * One `Range: bytes=0-<n-1>` for the head and one `Range: bytes=-8` for the
 * gzip trailer. Both are conditional on the server honouring ranges: a 200
 * where a 206 was asked for means it sent the whole file, and this throws
 * rather than quietly downloading eleven megabytes to read two bytes — which
 * is the entire point of the exercise and exactly the failure that would
 * otherwise go unnoticed.
 *
 * `fetchImpl` is an argument so this works in a page, a worker, an MV3
 * offscreen document, Node and React Native without any of them being special.
 */
export async function fetchKeyRanges(url, headBytes, fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== "function") throw new TypeError("pnp: no fetch available");
  const range = async (spec) => {
    const r = await fetchImpl(url, { headers: { Range: `bytes=${spec}` } });
    if (r.status !== 206) {
      throw new Error(
        `pnp: ${url} answered ${r.status} for Range ${spec}; ranges are required — ` +
          `without them describing a key costs the whole key`
      );
    }
    return { body: new Uint8Array(await r.arrayBuffer()), cr: r.headers.get("content-range") };
  };
  const head = await range(`0-${headBytes - 1}`);
  const tail = await range("-8");
  if (tail.body.length < 8) throw new Error("pnp: short gzip trailer");
  // "bytes 11019993-11020000/11020001" — the total after the slash is the file
  // length, so the second request also answers the question a HEAD would.
  const total = /\/(\d+)\s*$/.exec(tail.cr ?? "");
  if (!total) throw new Error("pnp: no Content-Range total; cannot size the key");
  const dv = new DataView(tail.body.buffer, tail.body.byteOffset, tail.body.byteLength);
  return {
    head: head.body,
    fileLen: Number(total[1]),
    gzipIsize: dv.getUint32(tail.body.length - 4, true),
  };
}

// -- artefacts: where the keys come from ------------------------------------
//
// The browser twin of `pnp-artefacts` (rust/crates/tx/pnp-artefacts): the
// same manifest — bucket paths, exact lengths, the SHA-256 pinned per file —
// generated below from the crate's JSON; `fetchArtefacts` over `fetchToBlob`
// into the store (OPFS in a worker, a file in Node — never an ArrayBuffer of
// the file), the digest taken on the bytes as they stream, a resume with
// `Range` from the bytes the blob already holds, a mismatch refused by name
// and never silently refetched; `resolveKeys` for the built-in locations
// and the material a dApp supplies. The two `Pnp` methods are attached to
// the prototype here rather than inside the class body, so this section
// stands apart from the class and from the transaction section.

/**
 * SHA-256 of blob `id`'s first `bytes` bytes as they sit in the store,
 * read in 1 MiB pieces through `readInto` (into a scratch view, not the
 * module's memory): what a resume hashes before the new bytes, and what
 * verifies a blob that is already the right length.
 */
export function sha256Blob(store, id, bytes, { chunk = 1 << 20, onProgress } = {}) {
  const h = new Sha256();
  const buf = new Uint8Array(Math.min(chunk, Math.max(1, bytes)));
  let off = 0;
  while (off < bytes) {
    const want = Math.min(buf.length, bytes - off);
    const view = buf.subarray(0, want);
    const n = store.readInto ? store.readInto(id, off, view) : store.read(id, off, view);
    if (!(n > 0)) throw new PnpArtefactError("short", `blob ${id}`, { bytes: off, expected: bytes });
    h.update(view.subarray(0, n));
    off += n;
    if (onProgress) onProgress(off);
  }
  return h.hex();
}

/** A store view whose blob offsets start `base` bytes in: what lets
 *  `streamToBlob` append a resumed transfer without a new code path. */
function offsetStore(store, base) {
  const write = store.writeFrom ? "writeFrom" : "write";
  return {
    [write]: (id, off, view) => store[write](id, base + off, view),
    flush: (id) => store.flush(id),
    truncate: (id, len) => store.truncate(id, base + len),
  };
}

/** `source`'s chunks, fed to `hasher` as they pass. */
async function* hashing(stream, hasher) {
  const reader = stream.getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      const v = value instanceof Uint8Array ? value : new Uint8Array(value);
      hasher.update(v);
      yield v;
    }
  } finally {
    reader.releaseLock();
  }
}

/**
 * Fetch a network's artefacts into the store and verify each against its
 * pin. `network` names the manifest: `"ledger-9"` by default,
 * `"testnet-02"` for ledger 8 (legacy, for local networks).
 *
 * `store` is the loader's store contract (`packages/core/test/support/blob-store.mjs`, the
 * worker's OPFS pool); `ids` maps each manifest path to the blob id the
 * host opened for it — an object or a function — and is required for every
 * path fetched. `paths` defaults to `deployedSet(manifest)`: the three
 * proving locations' files and their SRS. `source` is the base URL
 * (`manifest.bucket` by default; a CDN, a mirror, the fixture server) and
 * `fetchImpl` the fetch (an argument for the reason `fetchToBlob` takes
 * one). `ledger` is an optional durable record `{get(path), set(path,
 * {bytes, sha256})}` (IndexedDB, a JSON file) that lets a verified blob be
 * trusted across sessions without re-hashing it; without one a blob of the
 * right length is re-hashed on every call — 11 MB keys in milliseconds,
 * the k=25 SRS in ~40 s of JS SHA-256. `install(entry, id, record)` is
 * called after each verified `.prover` — `(e, id) => pnp.installKey({keyId:
 * id, indexId, block})` — and its result rides on the record as `install`;
 * the module's `pnpw_key_install` reads its own key-file format, so
 * the deployed `.prover` is installed through `installDeployedKey` and this
 * hook is where it plugs in.
 *
 * Per path, in order: a blob whose length is the manifest's is hashed
 * (`state: "present"`, or a `PnpArtefactError` of kind "mismatch" — the
 * blob is left as it is and NOT refetched; the app truncates it if it
 * decides to); a shorter blob is resumed with `Range: bytes=<len>-`
 * (`state: "resumed"`, `resumedFrom`), a longer or empty one fetched from
 * 0 (`state: "fetched"`); the digest is taken over the streamed bytes (the
 * kept prefix re-hashed first) and a mismatch at the end truncates the
 * blob to 0 and throws by name. A dropped connection throws kind
 * "transport" with the blob holding exactly the bytes that were flushed —
 * the next call resumes them; `signal` aborts the same way
 * (`PnpStreamAbortedError`). Returns one record per path: `{path, id,
 * bytes, sha256, state, resumedFrom, transferred, ms, install?}`.
 */
export async function fetchArtefacts({
  network = "ledger-9", source, store, ids, paths, fetchImpl = globalThis.fetch, signal, onProgress, ledger = null, install = null,
} = {}) {
  if (!store) throw new TypeError("pnp: fetchArtefacts needs a store");
  if (typeof fetchImpl !== "function") throw new TypeError("pnp: no fetch available");
  const manifest = manifestFor(network);
  const base = String(source ?? manifest.bucket).replace(/\/+$/, "");
  const idOf = typeof ids === "function" ? ids : (p) => ids?.[p];
  const out = [];
  for (const path of paths ?? deployedSet(manifest)) {
    const entry = manifestEntry(manifest, path);
    if (!entry) throw new PnpArtefactError("unknown", path, { network });
    if (!/^[0-9a-f]{64}$/.test(entry.sha256 ?? "")) throw new PnpArtefactError("unpinned", path);
    const id = idOf(path);
    if (!Number.isInteger(id)) throw new TypeError(`pnp: fetchArtefacts: no blob id for ${path}`);
    const t0 = Date.now();
    const url = `${base}/${path}`;
    const progress = onProgress ? (done) => onProgress({ path, id, done, total: entry.bytes }) : null;
    const record = { path, id, bytes: entry.bytes, sha256: entry.sha256, state: "present", resumedFrom: 0, transferred: 0, ms: 0 };
    const finish = async () => {
      record.ms = Date.now() - t0;
      // The record a later call trusts in place of the hash — only beside a
      // blob of exactly `bytes` in the store (checked below), never alone.
      if (ledger) await ledger.set(path, { bytes: entry.bytes, sha256: entry.sha256, storedAt: Date.now() });
      if (install && path.endsWith(".prover")) record.install = await install(entry, id, record);
      out.push(record);
    };
    let have = store.size(id);
    const kept = ledger ? await ledger.get(path) : null;
    if (have === entry.bytes && kept && kept.bytes === entry.bytes && kept.sha256 === entry.sha256) {
      await finish();
      continue;
    }
    if (have === entry.bytes) {
      const actual = sha256Blob(store, id, have, { onProgress: progress });
      if (actual !== entry.sha256) throw new PnpArtefactError("mismatch", path, { id, expected: entry.sha256, actual, bytes: have, url });
      await finish();
      continue;
    }
    if (have > entry.bytes) { store.truncate(id, 0); have = 0; }
    // A resume hashes the prefix it keeps before the new bytes.
    let hasher = new Sha256();
    if (have > 0) {
      const h = new Sha256();
      const buf = new Uint8Array(Math.min(1 << 20, have));
      for (let off = 0; off < have;) {
        const view = buf.subarray(0, Math.min(buf.length, have - off));
        const n = store.readInto ? store.readInto(id, off, view) : store.read(id, off, view);
        if (!(n > 0)) { have = off; break; }
        h.update(view.subarray(0, n));
        off += n;
      }
      hasher = h;
    }
    if (signal?.aborted) throw new PnpStreamAbortedError(id, have, signal.reason);
    let res;
    try {
      res = await fetchImpl(url, { ...(have > 0 ? { headers: { Range: `bytes=${have}-` } } : {}), ...(signal ? { signal } : {}) });
    } catch (e) {
      if (signal?.aborted) throw new PnpStreamAbortedError(id, have, signal.reason);
      throw new PnpArtefactError("transport", path, { id, url, bytes: have, cause: e });
    }
    let from = have;
    if (res.status === 206) {
      const cr = /bytes\s+(\d+)-/.exec(res.headers.get("content-range") ?? "");
      const start = cr ? Number(cr[1]) : have;
      if (start !== have) {
        if (start !== 0) throw new PnpArtefactError("http", path, { id, url, status: `206 from byte ${start} for a Range from ${have}` });
        from = 0;
      }
    } else if (res.status === 200) {
      from = 0;
    } else if (res.status === 416) {
      // Nothing past `have` at the source: the blob is short and the
      // source has no more — a wrong file at the source.
      throw new PnpArtefactError("short", path, { id, url, bytes: have, expected: entry.bytes });
    } else {
      throw new PnpArtefactError("http", path, { id, url, status: res.status });
    }
    if (!res.body) throw new PnpArtefactError("http", path, { id, url, status: `${res.status} without a body` });
    const total = res.headers.get("content-length");
    if (total != null && from + Number(total) !== entry.bytes && res.status !== 206) {
      throw new PnpArtefactError("mismatch", path, { id, url, expected: `${entry.bytes} bytes`, actual: `${Number(total)} bytes at the source`, bytes: Number(total) });
    }
    if (from === 0) { hasher = new Sha256(); store.truncate(id, 0); }
    record.state = from > 0 ? "resumed" : "fetched";
    record.resumedFrom = from;
    let written = 0;
    try {
      written = await streamToBlob(hashing(res.body, hasher), offsetStore(store, from), id, {
        truncate: false, signal, onProgress: progress ? (n) => progress(from + n) : undefined,
      });
    } catch (e) {
      if (e instanceof PnpStreamAbortedError) throw new PnpStreamAbortedError(id, from + e.bytes, e.cause);
      // The connection dropped: what `streamToBlob` flushed is on the blob.
      // It flushes per chunk, so the blob's size is the truth.
      throw new PnpArtefactError("transport", path, { id, url, bytes: store.size(id), cause: e });
    }
    record.transferred = written;
    const landed = from + written;
    if (landed !== entry.bytes) throw new PnpArtefactError("short", path, { id, url, bytes: landed, expected: entry.bytes });
    const actual = hasher.hex();
    if (actual !== entry.sha256) {
      store.truncate(id, 0);
      throw new PnpArtefactError("mismatch", path, { id, url, expected: entry.sha256, actual, bytes: landed });
    }
    await finish();
  }
  return out;
}

/**
 * Key material by location, the browser twin of `pnp_artefacts::Artefacts`
 * (`network` as `fetchArtefacts` takes it, `"ledger-9"` by default):
 * the built-in locations from the records `fetchArtefacts` returned, and
 * the app's own circuits from `supplied` — `{[location]: {proverKey,
 * verifierKey, irSource}}`, each a `Uint8Array`, `ArrayBuffer`, `Blob`,
 * `ReadableStream` or URL string — streamed into the blob ids
 * `ids(location, part)` names (`part` is "prover" | "verifier" | "ir") and
 * digested on the way (their digest is the app's statement, not a pin).
 *
 * Returns `{resolve(location), builtin(location), external(location),
 * locations(), records}`: `resolve` gives `{prover, verifier, ir}` as
 * `{path?, id, bytes, sha256, supplied?}` — a built-in first, then the
 * supplied material (the order `midnight_ledger::prove::Resolver` asks in),
 * or null; `external` answers for supplied material only, the
 * `external_resolver` shape. Nothing here fetches: a built-in whose files
 * the records lack resolves to null, and the fetch is `fetchArtefacts`'s.
 */
export async function resolveKeys({ network = "ledger-9", artefacts = [], supplied = {}, store, ids, fetchImpl = globalThis.fetch, signal, onProgress } = {}) {
  const manifest = manifestFor(network);
  const byPath = new Map();
  for (const r of artefacts) byPath.set(r.path, r);
  const records = {};
  const idOf = typeof ids === "function" ? ids : (loc, part) => ids?.[loc]?.[part];
  for (const [location, material] of Object.entries(supplied)) {
    if (!store) throw new TypeError("pnp: resolveKeys needs a store for supplied material");
    const parts = { prover: material.proverKey, verifier: material.verifierKey, ir: material.irSource };
    const rec = {};
    for (const [part, src] of Object.entries(parts)) {
      if (src == null) throw new TypeError(`pnp: resolveKeys: ${location} lacks ${part}`);
      const id = idOf(location, part);
      if (!Number.isInteger(id)) throw new TypeError(`pnp: resolveKeys: no blob id for ${location} ${part}`);
      const hasher = new Sha256();
      let source = src;
      if (typeof src === "string") {
        const r = await fetchImpl(src, signal ? { signal } : undefined);
        if (!r.ok || !r.body) throw new PnpArtefactError("http", `${location} ${part}`, { id, url: src, status: r.status });
        source = r.body;
      } else if (src instanceof ArrayBuffer || ArrayBuffer.isView(src)) {
        source = new Blob([src instanceof Uint8Array ? src : new Uint8Array(src.buffer ?? src, src.byteOffset ?? 0, src.byteLength)]);
      }
      const stream = source instanceof ReadableStream ? source : source.stream();
      const bytes = await streamToBlob(hashing(stream, hasher), store, id, { truncate: true, signal, onProgress: onProgress ? (n) => onProgress({ location, part, id, done: n }) : undefined });
      rec[part] = { id, bytes, sha256: hasher.hex(), supplied: true };
    }
    records[location] = rec;
  }
  const builtin = (location) => {
    const key = manifestKey(manifest, location);
    if (!key) return null;
    const got = { prover: byPath.get(key.files.prover.path), verifier: byPath.get(key.files.verifier.path), ir: byPath.get(key.files.bzkir.path) };
    if (!got.prover || !got.verifier || !got.ir) return null;
    return { prover: { ...got.prover }, verifier: { ...got.verifier }, ir: { ...got.ir }, k: key.k ?? null };
  };
  const external = (location) => records[location] ?? null;
  return Object.freeze({
    manifest,
    records: Object.freeze(records),
    builtin,
    external,
    resolve: (location) => builtin(location) ?? external(location),
    locations: () => [...new Set([...manifest.keys.map((k) => k.location).filter((l) => builtin(l)), ...Object.keys(records)])],
  });
}

/** `fetchArtefacts` with this instance's store, and `install` defaulting to
 *  `installKey` when `installTo` names the index blob (`{indexId, block,
 *  reopen}`). */
Pnp.prototype.fetchArtefacts = function fetchArtefactsOnPnp({ installTo = null, ...opts } = {}) {
  if (!this.store) throw new Error("pnp: fetchArtefacts needs the store the module was loaded with");
  const install = opts.install ?? (installTo
    ? (entry, id) => this.installKey({ keyId: id, indexId: installTo.indexId, block: installTo.block, reopen: installTo.reopen })
    : null);
  return fetchArtefacts({ ...opts, store: this.store, install });
};

/** `resolveKeys` with this instance's store. */
Pnp.prototype.resolveKeys = function resolveKeysOnPnp(opts = {}) {
  if (!this.store && opts.supplied && Object.keys(opts.supplied).length) throw new Error("pnp: resolveKeys needs the store the module was loaded with");
  return resolveKeys({ ...opts, store: this.store });
};
