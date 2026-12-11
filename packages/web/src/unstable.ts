// `@cardananium/prover-web/unstable`: the tuning options and the test stand's
// switches of `Prover`, outside the package's semantic versioning.
//
// They are passed as `Prover.create({ unstable: {...} })` and
// `prover.proveTransaction(tx, { unstable: {...} })`. Everything in
// `UnstableProverOptions` changes how a proof is computed and nothing about
// what it computes: the proof's bytes are the same at every setting. They
// are for an application that measures (an A/B on one device, a floor pinned
// from a probe's result), not for one that only proves. They may be renamed,
// changed or removed in any release. The supported options are
// `ProverOptions` of the main entry. The defaults here are the settings the
// package was measured at. Where a value is `"auto"`, a probe on the user's
// GPU sets it.
//
// The same functions on a bare module are in `@cardananium/prover-core/unstable`.
/** Options of `Prover.create` that tune how the GPU and the paged prover are used. */
export interface UnstableProverOptions {
  /** MSMs below this many points stay on the CPU (blst) even with a GPU ring. The execution profile's `minPoints` is the supported way to set it, and this option wins when both are given. Default: the profile's value, else 8192 (2^13). */
  gpuMinPoints?: number;
  /**
   * The transform floor. With the GPU in use, the paged prover's in-memory
   * transforms of `2^gpuNttMinLogN` elements and up run on the GPU too
   * (`gpuInstallNtt`).
   *
   * - `"auto"` (the default) probes the GPU at create (`gpuNttFloor` of
   *   `@cardananium/prover-core/unstable`). The probe takes the `k` of each
   *   circuit the worker proves, from the largest down. At each size it
   *   runs the paged prover's transform on the GPU and on the thread pool.
   *   Each side runs in blocks of runs back to back, as a proof's
   *   transforms reach it. The first run of every block is set apart, the
   *   means of the other runs are compared, and the two results must be
   *   equal.
   * - A size the GPU does not win by more than the spread of the runs is
   *   probed once more, and that second round alone settles it. The first
   *   round met the GPU as the size above left it. The second meets it in
   *   use at this size, as a proof keeps it. A second round within its
   *   spread goes to the GPU.
   * - The floor is the smallest size the GPU won, having won at every
   *   probed size above. `caps.gpu.nttFloor` reports the floor, the reason
   *   and every run.
   * - Where the GPU won no size, the floor is 16. A transform whose result
   *   was not the thread pool's gives 0.
   * - A number is used as given, without a probe. 0 keeps every transform
   *   on the CPU.
   *
   * A block the GPU ring cannot hold stays on the CPU. The proof's bytes
   * are the same either way.
   */
  gpuNttMinLogN?: number | "auto";
  /**
   * Settings of the transform probe under `gpuNttMinLogN: "auto"`, for a
   * measurement. `kept` is the number of runs kept from each block. Absent
   * or 0 takes the module's default. `tie` is the side a size goes to when
   * its second round is within its spread: `"device"` (the default) or
   * `"pool"`.
   */
  gpuNttProbe?: { kept?: number; tie?: "pool" | "device" };
  /**
   * The list floor. It applies where lists of transforms go several to a
   * request (`gpuNttMany`). It is the size from which a class's list of
   * transforms goes to the GPU in batches, below the transform floor of
   * `gpuNttMinLogN`, although one transform of that size stays on the
   * thread pool. There a single transform loses to the fixed cost of a
   * request, and a batch shares that cost.
   *
   * - `"auto"` (the default) probes the GPU at create (`gpuNttListFloor`).
   *   It takes the circuits' sizes under the transform floor, from the
   *   largest down. At each size it runs the batch such a list goes in on
   *   this ring, against the same transforms on the thread pool one at a
   *   time, by the transform probe's rule. `caps.gpu.nttListFloor` reports
   *   the result, the reason and every run.
   * - No probe runs where the transform floor is already the size of the
   *   smallest circuit.
   * - A number is used as given, without a probe.
   * - `null` keeps lists at the transforms' sizes.
   *
   * Only lists go below the transform floor, and only in batches: a
   * transform that no batch carries stays on the thread pool. The proof's
   * bytes and the memory are the same at any floor. `caps.gpu.nttListMin`
   * reports the floor in force.
   */
  gpuNttListMinLogN?: number | "auto" | null;
  /**
   * Applies where transforms run on the GPU (`gpuNttMinLogN`). With `true`
   * (the default), a class's list of transforms and the blocks of a
   * four-step transform go to the GPU one in flight, while their
   * neighbours are read and written (`gpuInstallNttFlight`).
   * `caps.gpu.nttFlight` reports whether it is in effect. `false` sends
   * each transform in one request. The proof's bytes and the memory are the
   * same either way.
   */
  gpuNttFlight?: boolean;
  /**
   * Applies where a class's list of transforms goes in flight
   * (`gpuNttFlight`). With `true` (the default), its transforms go to the
   * GPU several to one request: as many as the ring carries at that size,
   * with the list cut evenly. It needs a GPU agent that reports it serves
   * such requests. `caps.gpu.nttMany` reports whether it is in effect.
   * `false` sends each transform in a separate request. The proof's bytes
   * and the module's memory are the same either way. The batch shares the
   * fixed cost of a request.
   */
  gpuNttMany?: boolean;
  /**
   * The GPU agent and the thread pool work on every MSM at once. The agent
   * takes the first points of each MSM and batch, and blst takes the rest.
   * The share follows the speed of each side at that size. The result is
   * the same element, so a proof's bytes are unchanged. Off by default.
   * `caps.gpu.split` reports whether it is in effect. It is asked for only
   * where the GPU was kept.
   */
  gpuSplit?: boolean;
  /**
   * With the GPU in use, the paged prover's numerator windows run on the
   * GPU too (`gpuInstallWindows`). This is the default. `false` keeps the
   * row loop on the CPU. The resident prover has no window loop and is
   * unchanged.
   */
  gpuWindows?: boolean;
  /**
   * The prover a transaction's proofs run on.
   *
   * - `"paged"` (the default): the paged prover. The GPU agent serves it
   *   beyond the commitments (see `gpuWindows`). It reads the key's class
   *   forms from the key index instead of transforming the key's columns
   *   for each proof. It is the only one that checkpoints.
   * - `"resident"`: the resident prover, which holds every column in
   *   memory.
   * - `"auto"`: the module's rule. It takes the resident prover where its
   *   forecast fits the slot, up to k=15.
   */
  txProverKind?: "auto" | "resident" | "paged";
  /**
   * The forms the key indexes are installed with.
   *
   * - `"auto"` (the default): the module's rule by `k`. The class forms up
   *   to k=15, both forms above.
   * - `"both"`: both forms.
   * - `"lagrange"`: halves the index.
   * - `"classes"`: the class forms at every `k`.
   *
   * An index already in the pool keeps the forms it was installed with. The
   * resident prover (k ≤ 15, when its forecast fits the share) reads no
   * index and is unchanged.
   */
  keyIndexForms?: "auto" | "both" | "lagrange" | "classes";
  /**
   * What happens to the GPU ring when a circuit larger than the built-in
   * circuits comes. The GPU ring is the shared-memory request queue between
   * the prover's worker and the GPU agent.
   *
   * - `"grow"` (the default) makes a ring that holds the paged block of
   *   that circuit at the memory budget (`pagedMsmBlockRows`). It restarts
   *   the agent and the worker on that ring once, and keeps it.
   * - At k=20 and a 1 GiB memory budget the block is 2^20 rows. That takes
   *   160 MiB of ring, 160 MiB for the agent's copy and a GPU memory budget
   *   of 256 MiB for the agent, all outside linear memory.
   * - Where the device cannot hold that ring, a smaller plan is tried. For
   *   k ≤ 19 the page looks for the largest smaller memory budget that
   *   holds the same block. For k ≥ 20 it goes straight to half the block:
   *   2^19 rows at 319 MiB.
   * - `"fixed"` keeps the ring made at create, which is sized for k ≤ 15.
   *   The blocks it cannot hold run on the CPU.
   *
   * The proof's bytes are the same either way. `caps.gpu.ringMaxN`,
   * `ringBytes` and `ringReason` report what is in force.
   */
  gpuRing?: "grow" | "fixed";
  /**
   * Test hooks for the GPU ring's remembered limits (`caps.gpu.ringLimit`).
   * `ringLimitNowMs` is the clock a limit is held against at create and at
   * growth. A time past the limit's period expires it. `gpuAgentProbeBytes`
   * is the GPU memory that a grown ring's agent requests from the GPU
   * before it reports ready. The default is the ring's GPU memory budget. A
   * size past the GPU's memory provokes the refusal.
   */
  ringLimitNowMs?: number;
  /**
   * The canary before the GPU ring grows to a size not yet tried in this
   * session. The canary is a throwaway worker that holds a plan's extra
   * memory before the ring grows.
   *
   * - `false` grows the ring without a canary.
   * - `holdMs` is how long the canary holds the memory (default 1000).
   * - `timeoutMs` is how long its answer is waited for (default 20000). No
   *   answer is a session limit at that size.
   * - `refuseRows` and `refuseBytes` are test hooks. A canary for a ring of
   *   that many rows or more, or one holding that many bytes or more, holds
   *   its memory like any other and is then taken as refused (a
   *   `RangeError`). The plans below the full one can then be measured on a
   *   device that would hold the full plan.
   * - `refuseBytes` also reaches the same block at a smaller memory budget,
   *   which keeps its rows. The search then lands on the largest memory
   *   budget whose canary holds less.
   */
  ringCanary?: false | { holdMs?: number; timeoutMs?: number; refuseRows?: number; refuseBytes?: number };
  gpuAgentProbeBytes?: number;
  /**
   * Supplied keys whose proving key has at least this many bytes are
   * attached from the pool (OPFS) instead of being framed into the call. In
   * the pool a key's parts are written once, as blobs named by their
   * SHA-256, and its key index has a separate slot. Framed into the call,
   * the key and its index would sit in linear memory. Default 16 MiB. 0
   * puts every supplied key in the pool, and `Infinity` none.
   */
  suppliedKeyBlobMinBytes?: number;
}

/** The option names that moved from `ProverOptions` into `UnstableProverOptions`. `Prover.create` refuses one passed at the top level with a `TypeError` that names it. */
export const UNSTABLE_PROVER_OPTIONS = [
  "gpuMinPoints", "gpuNttMinLogN", "gpuNttProbe", "gpuNttListMinLogN", "gpuNttFlight", "gpuNttMany", "gpuSplit", "gpuWindows", "txProverKind", "keyIndexForms",
] as const satisfies ReadonlyArray<keyof UnstableProverOptions>;

/**
 * Options of a single `proveTransaction` call that only the test stand uses.
 */
export interface UnstableProveTransactionOptions {
  /**
   * Seeded proving is for tests only: the test stand's option. It is the
   * root of the conformance fixture's randomness
   * (`StdRng::seed_from_u64(seed)`). The transaction is proven at a fixed
   * seed so that its bytes can be compared with the goldens. The blinding
   * is then predictable, so never use a seed with a real witness. Only a
   * stand module (`scripts/build-wasm.sh stand`) has the entry point behind
   * it, and no seeded code at all. The module a wallet loads refuses a seed
   * with an error that names the missing entry point.
   */
  seed?: number | null;
}

/** The size of a supplied circuit from its key's first bytes, and the ring a circuit's paged block needs: what `Prover` sizes the GPU ring by (`gpuRing`). */
export { proverKeyK, compactLength, suppliedSizes, ringFor, ringHolds } from "./supplied.js";
export type { RingChoice } from "./supplied.js";
/** The ring's markers and remembered limits (`caps.gpu.ringLimit`), and the browser tag a limit is held to. */
export { RingMarks, browserVersion, RING_LIMIT_DAYS } from "./ring-marks.js";
export type { RingMark, RingLimit, RingLeftover, RingRefusal, RingPlanMemo } from "./ring-marks.js";
