//! A WGSL backend for BLS12-381 G1 multi-scalar multiplication on the browser's
//! WebGPU, on 16-bit Montgomery limbs and shared sorted buckets, with the device
//! transform and numerator window for the paged prover. One source compiles
//! natively and to wasm32.
//!
//! # Why this crate exists at all, when an earlier evaluation rejected it
//!
//! An earlier evaluation rejected a WebGPU backend for two stated reasons and
//! one implied one. **Both stated reasons are wrong, and the implied one was
//! computed against the wrong baseline.** They are corrected here, next to the
//! code that contradicts them.
//!
//! ## "WGSL forces 13-bit limbs"
//!
//! It does not. WGSL has no 64-bit integer and no way to reach the high half of
//! a 32x32 multiply, so a CIOS accumulator must fit in one u32 — and 16-bit
//! limbs do, by an identity rather than an inequality:
//!
//! ```text
//! (2^16-1)^2 + 2*(2^16-1) == 2^32-1     exactly, margin zero
//! ```
//!
//! A verifier watched the peak on real vectors and saw 4294967295 with margin 0.
//! `shaders.rs` asserts the identity on a machine with no GPU, and
//! `selftest.rs` counts how many of its 512 fixed vectors actually reach it.
//!
//! 16-bit measured **1.44x faster than the best 13-bit kernel and 2.39x faster
//! than a naive one** — wgpu-native over Metal on an Apple-silicon laptop, so a
//! Metal number and not a browser one. That measurement is **inherited from the prototype
//! work that preceded this crate and has not been re-taken here**: this crate
//! carries no 13-bit variant to re-measure against, because the question it
//! answers ("is 13 forced?") is settled by the identity above and re-litigating
//! it would cost a second field module to maintain. Stated as inherited rather
//! than re-asserted, because a number quoted from a harness that no longer
//! exists is a quotation, not a measurement.
//!
//! ## "A 6.25x multiply-count penalty"
//!
//! At 16-bit limbs it is **3.92x**: 24x24 = 576 u32 multiplies per CIOS pass,
//! against 12x12 = 144 mul/mulhi *pairs* in MSL, and a mul/mulhi pair is not one
//! multiply. **That half is arithmetic and needs no harness.**
//!
//! In time it costs **2.10x** against this repo's own Metal kernel re-measured
//! on the same machine, and the carry-flag leg of the same argument is soft —
//! deleting every mask and shift bought 1.08x, against the 1.09x the Metal work
//! found. Both of those are **inherited from the prototype work**, like the
//! 13-bit comparison above, and for the same reason.
//!
//! ## The Amdahl argument, and the baseline it used
//!
//! The earlier verdict was still "no", on the grounds that the MSM seam is 41 % of
//! prove wall and so caps end-to-end speed-up at 1.70x. That number was computed
//! against **native blst with assembly**, on a circuit no transaction reaches.
//! Both halves are the wrong comparison for this backend:
//!
//! * **The browser's baseline is not native blst.** A k=13 proof runs in a real
//!   MV3 Chrome extension in **~9.0 s** single-threaded, bytes identical to
//!   native. Decomposed: 40x the native 226 ms = 6.7x (blst has no assembly on
//!   wasm) x 6.0x (no threads) x ~1.00 (WebAssembly itself is free — the same
//!   portable C is 9 197 cpu-ms on arm64 and 9 180 in wasm). So in the browser
//!   the CPU side of the seam is ~9 s, not 226 ms.
//! * **The circuit was wrong.** `zswap/sign` (k=13) is what the repo's
//!   `ShaPreImage` benchmark matches, and it is dead: Midnight's ledger
//!   lists `BUILTIN_KEYS = [zswap/spend, zswap/output, dust/spend]`, measured
//!   with `cost_model` on the deployed `.zkir` at k=15, k=14 and k=13. A typical
//!   shielded transfer is 1 spend + 2 outputs + 1 dust.
//!
//! This crate does not restate a new end-to-end ceiling, because that is a
//! measurement of the *prover*, not of this backend. What this crate is responsible for is the MSM
//! itself, measured against all three baselines and labelled — see the tables
//! below.
//!
//! **And in a browser extension WebGPU is not one accelerator among several. It
//! is the only GPU there is.** Metal is unreachable, Vulkan is unreachable, and
//! the extension is a named product target. So the question this crate answers
//! is not "is WebGPU the fastest way to do an MSM" but "is there a GPU path at
//! all where the product must ship" — and there is exactly one.
//!
//! # The defect it does not repeat
//!
//! `pnp-metal` gives every thread a **private bucket array**. That ties the
//! window width to the thread count — pinned at 4 bits, where blst uses 10 to
//! 13 — and makes the bucket reduction a *fixed* cost of `nthreads x nbuckets`
//! slots regardless of `n`: 6.77 ms at n = 2^13, more than its own 6.14 ms
//! accumulation and more than blst's entire MSM at that size. `pnp-vulkan`'s
//! shared sorted buckets fixed it, at 1.64 ms against that 6.77 ms and flat from
//! 2^10 to 2^17.
//!
//! This crate is built that way **from the start**, translated from
//! `pnp-vulkan`'s GLSL rather than reinvented: histogram, prefix scan, scatter,
//! sub-task accumulate, combine, chunked reduction. See `shaders/msm.wgsl`.
//!
//! # Where the numbers in this crate come from
//!
//! Every timing taken here natively on a Mac is **wgpu-native over Metal**. It
//! is a Metal number wearing a WebGPU costume: it establishes correctness and
//! the relative shape of the phase split, and it says **nothing** about mobile
//! GPUs, and nothing about Dawn's own translation. Dawn inside Chrome on the
//! same Mac would also be Metal underneath and would also not be an Android
//! number. Every table carries its implementation.
//!
//! Timings are taken on a quiet machine. Every timing block prints `top(1)`'s
//! idle percentage before and after — not the load average, which read 22.6 on
//! one machine while `top` reported 83.7 % idle — and a comparison is refused
//! below `PNP_MIN_IDLE` (default 70 %).
//!
//! # The one thing that decided this kernel's speed, and it was not arithmetic
//!
//! **A WGSL local array indexed by a runtime value cannot live in registers.**
//! It goes to the `thread` address space, which on this hardware is device
//! memory, so `mont_mul`'s 1 152 accesses to `t[j]` are 1 152 memory round
//! trips. Unrolling every fixed-count loop, so each limb is a named binding
//! instead of an array slot, is worth **3.11x on `mont_mul` and 12.19x on
//! `p1_add`** — one process, both columns, 87–93 % idle. See [`unroll`], which
//! also records the three plausible fixes that were built first and were worth
//! nothing: `const` tables instead of `var<private>`, halving `Fp` from 24 limbs
//! to 12 words, and deleting `mont_mul`'s scratch arrays.
//!
//! `shaders/fp.wgsl` stays as the readable implementation and
//! `tests/differential.rs` holds the two to bit-identical output, so the
//! generated one is a measured choice rather than an unreviewable one.
//!
//! # There is a floor of about 8 ms per submission
//!
//! Measured with a submit-floor probe: an empty submission plus
//! `poll(Wait)` costs 0.023 ms, and the same submission with a 256-byte
//! `clear_buffer` in it costs 8.0 ms. Spinning on `poll(Poll)` instead gives the
//! same number, so it is not the wait mechanism. At 64 MSMs per k=13 proof that
//! is half a second of pure latency — nothing against a 9 s browser baseline and
//! fatal against a 226 ms native one. **Whether Dawn has the same floor is
//! unmeasured**, and it is the first thing to check in a browser, because it
//! decides whether the browser path wants one MSM per submission or a batch.
//!
//! # It is off by default
//!
//! Nothing installs this. [`WebgpuBackend::install`] exists and must be called
//! deliberately, and [`WebgpuBackend::new`] runs the launch [`selftest`] first
//! and refuses to construct on a device that fails it.
//!
//! # Where this compiles, and why the predicate is neither of the others'
//!
//! `pnp-metal` opens with `#![cfg(target_vendor = "apple")]`, which is right for
//! it: Metal is one vendor's API, so "is this Apple" and "is Metal reachable"
//! are the same question. `pnp-vulkan` uses an OS allowlist, because "a Vulkan
//! loader exists here" is an OS-by-OS fact. Neither shape fits WebGPU, and
//! copying one would be copying the answer without the reasoning.
//!
//! The rule here is **"a WebGPU implementation is reachable in this target's
//! runtime"**, and it has exactly two mechanisms:
//!
//! ```text
//! #![cfg(any(
//!     // wgpu translates WGSL and drives Metal / Vulkan / DX12 itself
//!     target_os = "macos", target_os = "ios", target_os = "linux",
//!     target_os = "android", target_os = "windows",
//!     // the host page's own navigator.gpu
//!     all(target_arch = "wasm32", target_os = "unknown"),
//! ))]
//! ```
//!
//! The second line is the whole point of the crate and is why the predicate is
//! wider than either sibling's: this is the only backend in the workspace that
//! compiles for `wasm32-unknown-unknown` at all. `wasm32-wasip1` is deliberately
//! excluded — WASI has no `navigator`, so a WASI build would link a backend that
//! can never find an adapter.
//!
//! The native half is not there for speed. It is there because it is the only
//! way to *test* these kernels: `cargo test` cannot run in a browser, and a
//! backend whose gate can only run where it does not ship has no gate. The
//! native path runs the identical WGSL through the identical host code.
//!
//! # The asynchrony problem, stated plainly
//!
//! `MsmBackend::msm_g1` is synchronous. WebGPU is not: `requestAdapter`,
//! `requestDevice` and `GPUBuffer.mapAsync` are all promises, and `mapAsync`'s
//! resolves **on the calling agent's event loop**. So:
//!
//! * **Natively** this is a non-problem. `wgpu::Device::poll(PollType::Wait)`
//!   blocks the calling thread and runs the map callback from inside itself, so
//!   `msm_g1` is an ordinary blocking call and this crate implements
//!   [`pnp_accel::MsmBackend`] directly. Cost: one thread parked per in-flight
//!   MSM, which is what the CPU backend costs too.
//!
//! * **On `wasm32` `WebgpuBackend` deliberately does not implement
//!   `MsmBackend`.** It cannot: a thread that blocks waiting for `mapAsync`
//!   never returns to the event loop that would resolve it, so the blocking
//!   implementation is not slow, it is a deadlock. The API there is
//!   [`WebgpuBackend::msm_g1_async`], and the crate refuses to offer a
//!   synchronous shape it cannot honour rather than offering one that hangs.
//!
//! What that costs, concretely: **the seam has to be crossed on a different
//! thread from the one that owns the device.** The prover runs in a Web Worker
//! and blocks on `Atomics.wait` against a `SharedArrayBuffer`; a second agent
//! owns the `GPUDevice`, awaits `mapAsync`, writes the 144-byte result and
//! `Atomics.notify`s. See [`bridge`] for the protocol and `web/` for the worker.
//! **That path is specified and not run** — see "What is missing", below.
//!
//! It also has a consequence for where a proof can run. An MV3 **service
//! worker** can use WebGPU — verified: adapter, device and a dispatch returning
//! a known value from `ServiceWorkerGlobalScope` — but a service worker cannot
//! create a dedicated worker, so the two-agent bridge cannot be built inside
//! one. A proof that wants the GPU under MV3 belongs in an **offscreen
//! document**, which can. That is a packaging constraint, discovered here, and
//! it is the kind of thing that is much cheaper to find in a crate doc than in
//! an app store review.
//!
//! # Cancellation, and what this layer can honestly offer
//!
//! `pnp-ffi` and the embedding work treat cancellation and progress as
//! first-class, so this backend must not be a thing that cannot be stopped. It
//! is not, and the mechanism is the chunker: [`Config::budget_ms`] bounds a
//! single submission, and [`CancelToken`] is read **between** chunks. A
//! request keeps its next chunk queued behind the running one, so the GPU is
//! released within two budgets of a cancel request — the chunk running and
//! the one submitted before the token was read — and lowering the budget
//! lowers that latency directly.
//!
//! What it does *not* do is abandon the call. `MsmBackend::msm_g1` has no error
//! channel and a proof always completes; a cancelled MSM
//! therefore finishes the remaining points on the CPU and records itself in
//! [`WebgpuBackend::call_counts`]. That is a **yield**, not an abort: it hands
//! the GPU back promptly and keeps the answer correct. A real abort has to be an
//! unwind at the seam above this one, and this crate's contribution to it is the
//! bounded release latency. [`WebgpuBackend::try_msm`] does report
//! `Err(Cancelled)` for callers that can act on it.
//!
//! # The window curve, which is the point of shared buckets
//!
//! `pnp-metal`'s private per-thread buckets pin the window at 4 bits.
//! `examples/window_sweep.rs`, signed digits, machine 94 % idle throughout, one
//! MSM per row, verified against blst before timing — **wgpu over Metal**:
//!
//! | w | M | n=1024 | n=8192 | n=65536 |
//! |---|---|---|---|---|
//! | 2 | 256 | 62.9 | 160.1 | 960.7 |
//! | 4 | 512 | 88.0 | 142.2 | 583.1 |
//! | 6 | 1 376 | 96.0 | 143.9 | 671.9 |
//! | **8** | **4 096** | **56.9** | 134.1 | **552.1** |
//! | 9 | 7 424 | 72.1 | **120.0** | 553.9 |
//! | 10 | 13 312 | 79.9 | 127.0 | 556.9 |
//! | 12 | 45 056 | 102.1 | 151.0 | 575.8 |
//! | 13 | 81 920 | 99.5 | 184.9 | 575.2 |
//!
//! **The curve is flat from about 7 to 13 and falls off sharply below 6.** That
//! flatness is what shared buckets buy and it is the whole argument: the width
//! is no longer pinned by occupancy, so it can sit anywhere in a broad optimum
//! instead of at whatever the thread count allows. At the width `pnp-metal` is
//! stuck with — 4 bits — this kernel is 1.55x slower at n=1024 and 1.06x slower
//! at the two larger sizes; at 2 bits it is 1.74x slower at n=65536.
//!
//! The run-to-run spread on this machine is wide: the same n=65536, w=8 cell
//! read 552 ms in one run and 293 ms in another twenty minutes later. Treat the
//! *shape* as the result and the absolute values as an upper bound.
//!
//! [`DEFAULT_WINDOW`] is 8, which is at or within noise of the best cell at all
//! three sizes, and the optimum does not move with `n` — which is not what the
//! Pippenger folklore predicts and not what blst does.
//!
//! # Against all three baselines, each labelled
//!
//! Apple-silicon laptop, **wgpu over Metal**, machine 87.8 %
//! idle before and 70.9 % after — so the larger rows are contaminated and, since
//! contention costs the CPU columns more than the GPU one, contaminated in the
//! direction that *flatters* this backend. Every result verified against blst
//! before timing.
//!
//! | n | blst asm x12 | blst asm x1 | browser x1 (derived) | webgpu | vs browser |
//! |---|---|---|---|---|---|
//! | 1 024 | 1.06 | 10.10 | 67.6 | 72.0 | 0.94x |
//! | 8 192 | 6.04 | 59.77 | 400.5 | 118.0 | **3.39x** |
//! | 32 768 | 19.16 | 199.25 | 1 335 | 183.9 | 7.26x |
//! | 65 536 | 37.76 | 364.91 | 2 445 | 292.7 | 8.35x |
//! | 131 072 | 78.32 | 698.90 | 4 683 | 503.9 | 9.29x |
//!
//! Three readings, and they are different answers to different questions:
//!
//! * **Against a desktop proof server** — twelve cores of blst assembly — this
//!   backend loses at every size, by 6x to 100x. It is not close and no dispatch
//!   threshold helps.
//! * **Against one core of blst assembly** it crosses over at about n = 32 768
//!   and reaches 1.39x at 131 072.
//! * **Against the browser's actual baseline** it crosses over just above
//!   n = 1 024 and is **3.4x at 8 192**, which is the largest MSM the production
//!   circuit issues, rising to 9.3x at 131 072.
//!
//! The browser column is **derived, not measured**: it is the single-threaded
//! assembly column times the repo's own measured 6.7x penalty for losing blst's
//! assembly on wasm32. It could not be measured directly, and the reason is a
//! finding in itself — `blst`'s `portable` cargo feature is a **no-op on
//! aarch64**, because its `build.rs` assembles unconditionally for `x86_64` and
//! `aarch64` alike and only defines `__BLST_NO_ASM__` for other architectures.
//! The `portable-blst` feature is kept, doing nothing, with that written next to
//! it, because the next person wanting a no-assembly baseline will reach for
//! exactly it.
//!
//! # Where the time actually goes, and what to attack next
//!
//! The MSM is **entirely bound by point-addition throughput**, and the arithmetic
//! is bound by nothing subtle: at n = 65 536, w = 8 there are about 2.1 M
//! mixed additions (then `p1_add_affine`), and 2.1 M divided by the measured 3.59 M point-adds/s
//! is 585 ms against a measured 552 ms. There is no scheduling mystery left in
//! the phase split.
//!
//! And 3.59 M point-adds/s is **about one blst core**. The field layer runs at
//! 1.9 x 10^7 `mont_mul`/s, which is roughly 1 % of what this GPU's integer ALUs
//! can issue. The remaining gap is register pressure and therefore occupancy —
//! `mont_mul` alone needs 26 accumulator words plus 24 operand limbs, and a
//! `p1_add` holds ten `Fp` on top of that, against an Apple GPU's 128 registers
//! before occupancy falls. **That is a hypothesis with an obvious experiment
//! attached** (report the occupancy, or split `mont_mul` so fewer values are
//! live) and it is the next work, not a conclusion.
//!
//! # What is missing, plainly
//!
//! * ~~**Nothing here has been run in a browser.**~~ **CLOSED.** A browser
//!   bench runs this crate's MSM in Chrome against blst-in-wasm on the same
//!   page. Chrome 151, verified against
//!   blst before timing: 9.3 ms at k=13 against the CPU's 438, 23.8 against
//!   1 468 at k=15 — **47-62x**. The different-translator warning was right and
//!   is now quantified: Tint costs **2.13x** against naga, multiplicatively
//!   (fitting `browser = a + b x native` gives a = -4.3 ms, so there is no
//!   fixed overhead), and the same modmul kernel measures 0.592 G ops/s in
//!   Chrome against 1.380 natively — 2.33x, which accounts for the pipeline's
//!   penalty entirely. It is the browser's compiler, not this crate's shader.
//! * **The bridge in [`bridge`] has never been executed.** Its layout arithmetic
//!   and state machine are unit-tested; the worker in `web/` has not been
//!   loaded. **This is now the only thing between a browser and the measured
//!   47x**, because everything on either side of it has been run: the kernels
//!   in Chrome, and the capability channel that tells the planner a GPU is
//!   there (`pnp_caps::BrowserCaps::webgpu_adapter`, filled by
//!   `probeBrowser()` in `packages/core/src`). Note the packaging constraint above —
//!   the bridge needs two agents, so under MV3 it belongs in an offscreen
//!   document, not the service worker that measurably has the adapter.
//! * ~~**There is no mutation measurement of the self-test.**~~ **CLOSED.**
//!   [`mutants`] carries sixteen injected faults across carries, the
//!   Montgomery reduction, the final conditional subtraction and the two
//!   folds (of a bucket's partial sums, of a window's reduce partials), and
//!   `tests/selftest_strength.rs` reports **15 of 15 real faults rejected,
//!   with one equivalent escape** — scored with the window fold on, as a
//!   browser runs. The four partial-sum faults are rejected by the
//!   self-test's second MSM leg alone (`selftest::FOLD_LEG_CAP`).
//!   The escape is `mul-top-carry-lost` and it is
//!   equivalent for a reason with two pieces of evidence: p is 381 bits against
//!   the twenty-four 16-bit limbs' 384, so a canonical operand pair leaves the
//!   CIOS accumulator three bits of headroom, and `examples/find_witness`
//!   searched 33 124 canonical pairs without finding one that distinguishes it —
//!   while the same search over unrestricted 384-bit patterns finds 310
//!   immediately. Measured against `Kernels::Rolled`, since the shipping default
//!   generates its field layer from [`unroll`] and the anchors are the rolled
//!   source's.
//! * **Device-loss recovery is not implemented**, only observed. Same as
//!   `pnp-vulkan`, and for the same reason: an untested recovery path in front of
//!   a working fallback trades a certain, observable degradation for an uncertain
//!   one.
//! * ~~**The 8 ms submission floor is not attacked.**~~ **ANSWERED, and there is
//!   no floor to attack.** Dawn's penalty is multiplicative in the work, not
//!   fixed per submission — the fit's intercept is negative — so one MSM per
//!   submission is the right shape and batching submissions gains nothing.
//!   Measured directly as well: the batched multi-MSM path this crate now has
//!   reports "= (noise)" at every size and width in Chrome's sibling backend.
//!
//! # What to run
//!
//! ```text
//! # the gate. Refuses to skip: no device is an error unless PNP_ALLOW_NO_GPU=1.
//! cargo test -p pnp-webgpu --release
//!
//! # it compiles for the target it exists for
//! cargo check -p pnp-webgpu --target wasm32-unknown-unknown
//!
//! # the device, the self-test's cost, the window sweep
//! cargo run --release -p pnp-webgpu --example gate_report
//! cargo run --release -p pnp-webgpu --example window_sweep
//!
//! # against all three baselines, labelled
//! cargo run --release -p pnp-webgpu --example webgpu_vs_blst
//! ```

#![cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
    all(target_arch = "wasm32", target_os = "unknown"),
))]

pub mod bridge;
pub mod chunk;
pub mod gpu;
#[cfg(feature = "fault-variants")]
pub mod mutants;
pub mod ntt;
pub mod selftest;
pub mod shaders;
pub mod unroll;
pub mod unroll_fr;
pub mod window;

/// The write-only staging view a transform's `fill` writes into
/// (`wgpu::QueueWriteBufferView`), named here so a host need not depend on
/// wgpu for it.
pub use wgpu::QueueWriteBufferView as StagingView;

mod canonical;
pub use canonical::CanonicalMsm;
use canonical::MsmInput;

use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};

use group::Group;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::CpuBackend;
#[cfg(not(target_arch = "wasm32"))]
use pnp_accel::MsmBackend;

use crate::gpu::{Buffers, DeviceInfo, Gpu, GpuError, K};
use crate::selftest::{SelfTestReport, Vectors};

/// Scalars are 255 bits; the seam tells blst so explicitly and so does this.
const NBITS: u32 = 255;

/// Twiddle tables the transform keeps on the device by default: one, the
/// table of the transform before, as it always was. A proof alone turns
/// between `omega` and its inverse about twice (13 tables built over six
/// proofs at k=15, 24 ms in all: nothing to gain), so more tables are a
/// host's to ask for (`ntt_set_twiddle_tables`) where requests of two
/// roots or two sizes alternate — two proofs sharing the agent: the pair
/// k=15 beside k=14 built about fifty tables a pair with one kept (70 ms of
/// this thread, under the ring's lock) and none with four, 1079-1092 ->
/// 1023-1034 ms a pair (Chrome 156 on an Apple-silicon laptop).
pub const NTT_TWIDDLE_TABLES: u32 = 1;

// --------------------------------------------------------------------- timing
//
// The browser clock belongs to the worker that owns the GPU. A host without
// Performance reports NaN explicitly; it does not invent a clock sample.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(
    inline_js = "export function pnp_gpu_now() { return globalThis.performance?.now?.() ?? NaN; }"
)]
extern "C" {
    fn pnp_gpu_now() -> f64;
}

/// Where one window request's time went on the device side
/// ([`Gpu::window_with_async`]): `encode_ms` is the staging fills (the
/// caller's closures — on the web the copies out of the ring), the uploads
/// (`write_buffer_with`'s views going to the queue) and the encoder;
/// `submit_read_ms` the submission, the readback's `mapAsync` and the
/// caller's `take`. NaN where the target has no clock.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WindowPhases {
    /// Fills + uploads + encoding, ms.
    pub encode_ms: f64,
    /// Submit + readback + the caller's take, ms.
    pub submit_read_ms: f64,
    /// Of `submit_read_ms`, the time from the submit to the readback's
    /// mapping — the device at work, the host's thread free
    /// (`gpu::ReadPhases`), overlapped by the next piece's copies when one
    /// is in flight. In the browser the rest of `submit_read_ms` is Dawn's
    /// upload at `submit` and the `take` copy.
    pub wait_ms: f64,
}

/// A window piece submitted and not yet finished
/// ([`WebgpuBackend::window_submit_async`]). Owns its output slot until
/// [`WebgpuBackend::window_finish_async`]; dropped unfinished, the slot
/// stays busy and the device is not retired — the caller's bug, which the
/// next submit reports as a refusal.
pub struct WindowTicket {
    slot: usize,
    readback: gpu::Readback,
    encode_ms: f64,
}

#[derive(Debug, Clone, Copy)]
pub struct Timer {
    #[cfg(not(target_arch = "wasm32"))]
    t: std::time::Instant,
    #[cfg(target_arch = "wasm32")]
    t: f64,
}

impl Timer {
    pub fn start() -> Timer {
        Timer {
            #[cfg(not(target_arch = "wasm32"))]
            t: std::time::Instant::now(),
            #[cfg(target_arch = "wasm32")]
            t: pnp_gpu_now(),
        }
    }
    /// Milliseconds since [`Timer::start`], or `f64::NAN` where this target has
    /// no clock this crate is willing to use.
    pub fn ms(&self) -> f64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.t.elapsed().as_secs_f64() * 1e3
        }
        #[cfg(target_arch = "wasm32")]
        {
            let elapsed = pnp_gpu_now() - self.t;
            if elapsed.is_finite() && elapsed >= 0.0 {
                elapsed
            } else {
                f64::NAN
            }
        }
    }
}

// ---------------------------------------------------------------------- errors

/// The last uncaptured wgpu error, from either target.
///
/// wgpu reports validation and out-of-memory errors through a callback rather
/// than a return value. Natively that lands on stderr; in a browser it lands in
/// a console nobody is reading during a proof. Keeping the last one where a test
/// can assert on it is what turns "it produced the wrong bytes" into "it
/// produced the wrong bytes and here is the validation error that says why".
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

pub fn log_error(s: &str) {
    #[cfg(not(target_arch = "wasm32"))]
    eprintln!("{s}");
    if let Ok(mut g) = LAST_ERROR.lock() {
        *g = Some(s.to_string());
    }
}

/// One turn of the host's event loop (a zero `setTimeout`) on the web, so an
/// event already queued runs before what follows; nothing natively.
async fn next_task() {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::{JsCast, JsValue};
        let promise = js_sys::Promise::new(&mut |resolve, _| {
            let set_timeout =
                js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("setTimeout"))
                    .ok()
                    .and_then(|f| f.dyn_into::<js_sys::Function>().ok());
            match set_timeout {
                Some(f) => {
                    let _ = f.call2(&JsValue::NULL, &resolve, &JsValue::from(0));
                }
                None => {
                    let _ = resolve.call0(&JsValue::NULL);
                }
            }
        });
        let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
    }
}

/// The out-of-memory errors the device reported uncaptured in this process:
/// what tells a request that failed for the device's memory from one that
/// failed because the device went away.
pub fn out_of_memory_errors() -> usize {
    gpu::OUT_OF_MEMORY.load(std::sync::atomic::Ordering::Acquire)
}

/// The last uncaptured wgpu error seen in this process, if any.
pub fn last_uncaptured_error() -> Option<String> {
    LAST_ERROR.lock().ok().and_then(|g| g.clone())
}

// ---------------------------------------------------------------- cancellation

/// A cooperative cancel flag, read at chunk boundaries.
///
/// See the crate docs for what cancelling can and cannot mean at this layer.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> CancelToken {
        CancelToken::default()
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
    pub fn reset(&self) {
        self.0.store(false, Ordering::Relaxed);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

// -------------------------------------------------------------------- config

/// How the window decomposition is set up.
///
/// Everything here is a *uniform* rather than a compile-time constant, which is
/// the one structural gift WebGPU gives this crate over Vulkan: `pnp-vulkan`
/// makes the window a specialization constant and pays one pipeline rebuild per
/// width, and `pnp-metal` cannot vary it at all. Here a sweep over widths costs
/// nothing — no pipeline, no shader compile, one uniform write. That is why
/// `examples/window_sweep.rs` sweeps 2..=13 at four sizes in one process and
/// `tests/differential.rs` can afford to check *every* width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub window_bits: u32,
    /// Booth (signed-digit) recoding: halves the bucket count.
    pub signed: bool,
    pub reduce_chunk: u32,
    /// Milliseconds any single submission may occupy the GPU. See [`chunk`].
    pub budget_ms: u64,
    /// Groups the device folds a window's reduce partials into before the
    /// read-back; 0 reads every partial back. See [`DEFAULT_WINDOW_GROUPS`].
    pub window_groups: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            window_bits: DEFAULT_WINDOW,
            signed: true,
            reduce_chunk: DEFAULT_REDUCE_CHUNK,
            budget_ms: chunk::DEFAULT_BUDGET_MS,
            window_groups: DEFAULT_WINDOW_GROUPS,
        }
    }
}

impl Config {
    pub fn nwindows(&self) -> u32 {
        if self.signed {
            // The recoding needs the top window's sign bit above bit 254, i.e.
            // nwindows*w >= 256. Scalars are < 2^255, so it is then exact.
            (NBITS + 1).div_ceil(self.window_bits)
        } else {
            NBITS.div_ceil(self.window_bits)
        }
    }
    pub fn nbuckets(&self) -> u32 {
        if self.signed {
            1 << (self.window_bits - 1)
        } else {
            (1 << self.window_bits) - 1
        }
    }
    /// Total shared buckets. **This**, and not the thread count, is what the
    /// reduction costs — which is the entire point of the design.
    pub fn m(&self) -> u32 {
        self.nwindows() * self.nbuckets()
    }
}

/// The window width. Measured; see `examples/window_sweep.rs` and the table in
/// [`window_for`].
pub const DEFAULT_WINDOW: u32 = 8;

/// Buckets a single reduce thread sweeps.
///
/// Four, taken from `pnp-vulkan`'s measured sweep rather than re-derived, and
/// re-checked here by `examples/window_sweep.rs`. The `clo * running` fold each
/// thread performs costs about `2w` point operations on top of `2 x chunk`, so a
/// narrow chunk looks like it buys threads at a growing overhead; occupancy wins
/// anyway until about 6 000 threads.
pub const DEFAULT_REDUCE_CHUNK: u32 = 4;

/// Groups `k_wfold` folds a window's reduce partials into ([`Config::window_groups`]).
///
/// The reduce leaves `nbuckets / reduce_chunk` partials a window — 32 at the
/// defaults — and somebody adds them: the host, one after another, or a
/// device thread per group, `32 / groups` in a row, with the host adding the
/// groups. A device thread is slow and the host is one thread, so the cost a
/// submission is about `(32 / g) · t_thread + 32 · g · t_host` and the best
/// `g` is near `sqrt(t_thread / t_host)`: the ratio of two rates, one the
/// device's and one the host's.
///
/// * wasm, which this crate is built for: a projective addition is about
///   2.3 µs in V8 (the 1 024 a submission were 2.4 ms in Chrome on an
///   Apple-silicon laptop,
///   `msmCombineMs`: 6 % of a k=13 proof) against 86 µs on a thread of that
///   machine's GPU — a ratio of 37, a best `g` of 6. Eight, the power of two
///   next to it and the better side to err on: a phone's GPU thread is slower
///   against its CPU than a desktop's.
/// * native: blst's assembly adds in a third of a microsecond, so the 768
///   additions the host is spared are worth what the device's four in a row
///   cost. Measured on the same machine, the whole call, medians of 15
///   (`WFOLD=0|4|8 SIZES=13,15 … --example stages`): 2^13 5.56 / 5.82 / 5.52
///   ms, 2^15 12.27 / 12.53 / 12.25 ms — eight is neutral, four loses.
///
/// One default on every target, then: neutral where the host is fast, and
/// the native suite runs the pipeline a browser runs.
pub const DEFAULT_WINDOW_GROUPS: u32 = 8;

/// Sub-task run cap: a bucket holding `c` points becomes `ceil(c / cap)`
/// sub-tasks, so the accumulate depth is `cap` and the combine depth is `c/cap`.
///
/// Thirty-two, flat, and **measured here** rather than inherited.
///
/// It was 64, carried across from `pnp-vulkan`'s sweep. That inheritance was
/// unsafe and is now demonstrably so: the three backends disagree with each
/// other on the same silicon. Metal wants 64 below 2^17 and 1024 above — a
/// table, not a constant. Vulkan wants a flat 32. Swept here, on WebGPU, seven
/// timed runs per cell after three warm-ups, wall clock, medians:
///
/// | cap | 2^13 | 2^16 |
/// |---|---|---|
/// | 16 | 5.76 | 23.76 |
/// | **32** | **5.98** | **23.37** |
/// | 64 | 8.14 | 25.04 |
/// | 256 | 8.68 | 30.54 |
///
/// 16 and 32 tie at both sizes and both beat the inherited 64 by about 1.4x at
/// 2^13; 32 is taken because it is the one that also wins at 2^16 and matches
/// what Vulkan measured, which makes one fewer number to keep apart.
///
/// The general lesson, which cost this project a 2.9x regression on the Metal
/// side before it was learned: a constant is a property of a backend AND a size
/// range, and carrying one across either boundary is a guess wearing a
/// citation. Re-derive it by a sweep on any device that matters.
pub const DEFAULT_CAP: u32 = 32;

/// The measured window width for `n` points.
///
/// Constant, and the constancy is the interesting part — it is not what the
/// Pippenger folklore predicts and not what blst does. The measured curve is in
/// the crate docs; the summary is that it is **flat from about 7 to 13 bits at
/// every size swept** and falls off sharply below 6.
///
/// That flatness is the whole argument for shared buckets. `pnp-metal`'s private
/// per-thread buckets pin the width at 4, where this kernel is 1.55x slower at
/// n=1024; the width here is not pinned by occupancy at all, so it can sit
/// anywhere in a broad optimum. It also means the exact value matters little,
/// which is a comfortable place to be on hardware nobody has measured yet: a
/// phone that moves the optimum by a bit or two costs almost nothing.
///
/// **Re-swept on WebGPU itself** rather than argued from the Vulkan curve, and
/// the flatness holds while the fall-off is sharper than the prose above
/// suggests. Medians, wall clock, seven runs per cell:
///
/// | w | 2^13 | 2^16 | 2^20 |
/// |---|---|---|---|
/// | 6 | 9.10 | 50.81 | 797.36 |
/// | **8** | **6.00** | **23.18** | **318.19** |
/// | 10 | 8.88 | 27.74 | 364.73 |
/// | 12 | 16.54 | 53.06 | 730.56 |
///
/// 8 wins outright at every size — this is not a broad optimum, it is a peak,
/// and 12 costs 2.3x. `reduce_chunk` was re-checked at the same time and stands
/// at 4.
///
/// **THE AXES INTERACT, AND THE w=12 CATASTROPHE IS MOSTLY A CAP ARTEFACT.**
/// That sweep froze `cap` at 32 while the cap sweep froze the window at 8, so
/// the joint cells were never measured. At 2^20:
///
/// | cap \ w | 8 | 10 | 12 |
/// |---|---|---|---|
/// | 32 | 329.7 | 367.7 | **726.4** |
/// | 64 | **319.7** | 323.7 | 523.0 |
/// | 128 | 330.0 | **318.6** | 421.3 |
/// | 256 | 351.7 | 373.9 | 363.6 |
/// | 512 | 419.7 | 414.5 | 446.3 |
///
/// w=12 goes from 726 ms to 421 by moving `cap` alone. A wide window makes more
/// buckets, a small cap makes more sub-tasks per bucket, and the product is what
/// the machine has to carry — freezing either axis while sweeping the other
/// measures a diagonal through the surface, not the surface.
///
/// **And it does not close the gap to Metal.** The best joint cell is 318.6 ms
/// against the shipped 329.7 — about 3 %, and it would cost a size-dependent
/// cap rule, since 64 loses by 1.4x at 2^13. Metal is at 185.6 ms on the same
/// silicon. So the 1.7x is NOT a mis-tuned window, which was the cheap
/// explanation and is now ruled out; what remains points at the field
/// arithmetic, and pricing that ceiling is the next measurement rather than the
/// next build.
///
/// `n` is taken so the signature can carry a size-dependent rule later without
/// churning call sites; the sweep says it does not need one.
pub fn window_for(n: usize) -> u32 {
    let _ = n;
    DEFAULT_WINDOW
}

/// Wall-clock breakdown of one MSM, in milliseconds. `NaN` on `wasm32`; see
/// [`Timer`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Phases {
    pub convert: f64,
    pub encode: f64,
    pub submit_and_read: f64,
    /// Inside `submit_and_read`: the `submit` and `map_async` calls (in the
    /// browser Dawn's upload of the staged writes and the command buffer),
    /// and the time from the submit to the readback's mapping — the device
    /// at work, the host's thread free ([`gpu::ReadPhases`]). Natively, with
    /// the chunks one after another, the two are one blocking call: all of
    /// it is `submit`, `wait` is 0. A pipelined chunk's `wait` is its own
    /// time on the device, from the later of its submit and the previous
    /// chunk's mapping to its own, and its `submit_and_read` is `submit` +
    /// `wait` + the copy out: the chunk's own time, as a window piece's is.
    pub submit: f64,
    pub wait: f64,
    pub host_combine: f64,
    pub total: f64,
    pub submissions: u32,
    pub dispatches: u32,
    pub device_bytes: u64,
}

// ------------------------------------------------------------------- backend

/// A WebGPU implementation of [`pnp_accel::MsmBackend`].
///
/// On `wasm32` the trait is deliberately not implemented; see the crate docs.
pub struct WebgpuBackend {
    gpu: Gpu,
    bufs: Mutex<Buffers>,
    // Own shared inputs, uniforms and staging until readback finishes. An async
    // mutex lets another browser task wait without blocking the GPU event loop.
    submission: futures_intrusive::sync::Mutex<()>,
    /// Behind a lock because [`WebgpuBackend::set_config`] exists, and it exists
    /// because on this backend a window width is a *uniform*: changing it costs
    /// one buffer write, with no pipeline and no shader compile. `pnp-vulkan`
    /// makes the same parameter a specialization constant and pays a pipeline
    /// rebuild; `pnp-metal` cannot change it at all.
    cfg: Mutex<Config>,
    min_points: usize,
    fallback: CpuBackend,
    gpu_calls: AtomicUsize,
    submissions: AtomicUsize,
    fused_submissions: AtomicUsize,
    submitted_points: AtomicUsize,
    /// Pipelined chunks submitted while another of their request was on the
    /// device ([`WebgpuBackend::overlapped_submissions`]).
    overlapped_submissions: AtomicUsize,
    cpu_calls: AtomicUsize,
    recovered_calls: AtomicUsize,
    cancelled_calls: AtomicUsize,
    dead: AtomicBool,
    cancel: Mutex<Option<CancelToken>>,
    last: Mutex<Phases>,
    /// The sum of every submission's [`Phases`] since the backend was made
    /// ([`WebgpuBackend::phase_totals`]): `last` is one submission, and a
    /// request the chunker splits is several.
    totals: Mutex<Phases>,
    chunker: Mutex<chunk::Chunker>,
    selftest: Option<SelfTestReport>,
    /// A sub-task cap the launch self-test forces for its second MSM leg
    /// (`selftest::FOLD_LEG_CAP`); 0 at every other time.
    selftest_cap: std::sync::atomic::AtomicU32,
    device: DeviceInfo,
    /// The transform's pipelines and buffers, built on the first transform.
    ntt: Mutex<Option<ntt::Ntt>>,
    /// The spelling the transform's multiplier is built in (`NttMul` as its
    /// discriminant); `ntt_set_mul` changes it and drops the built one.
    ntt_mul: std::sync::atomic::AtomicU8,
    /// Twiddle tables the transform keeps ([`NTT_TWIDDLE_TABLES`];
    /// `ntt_set_twiddle_tables`).
    ntt_tw_tables: std::sync::atomic::AtomicU32,
    /// The numerator window's pipeline and buffers, built on the first window.
    window: Mutex<Option<window::Window>>,
    /// Chunk sizes a request takes in turn instead of the chunker's, empty
    /// for the chunker ([`WebgpuBackend::force_chunks`]).
    forced_chunks: Mutex<Vec<usize>>,
}

// Dropping a future after submit is not cooperative cancellation: completion
// is unknown. Retire this backend instead of reusing its resource budget.
struct PendingReadback<'a> {
    dead: &'a AtomicBool,
    complete: bool,
}

/// The transform's multiplier at construction: the shipping one (the
/// tests' cross-check switches it with `ntt_set_mul`).
fn ntt_mul_default() -> shaders::NttMul {
    shaders::NttMul::default()
}

/// One chunk of a pipelined MSM request, submitted and not yet completed
/// ([`WebgpuBackend::msm_submit`], [`WebgpuBackend::msm_land`]). Dropped
/// uncompleted, its guard retires the backend: the device may still write the
/// staging slot it maps.
struct MsmFlight<'a> {
    readback: gpu::Readback,
    guard: PendingReadback<'a>,
    cfg: Config,
    plan: gpu::Plan,
    points: usize,
    /// Submitted while the chunk before it was in flight.
    overlapped: bool,
    /// When the submit returned, ms on the request's clock.
    submitted_at: f64,
    ph: Phases,
}

/// One Horner walk per job over that job's read-back partials: `nch` points
/// a window, the windows in order, the top one first.
fn horner(cfg: &Config, partials: &[G1Projective], njobs: usize, nch: usize) -> Vec<G1Projective> {
    let nw = cfg.nwindows() as usize;
    let per_job = nw * nch;
    (0..njobs)
        .map(|e| {
            let base = e * per_job;
            let mut acc = G1Projective::identity();
            for w in (0..nw).rev() {
                for _ in 0..cfg.window_bits {
                    acc = acc.double();
                }
                let mut win = G1Projective::identity();
                for c in &partials[base + w * nch..base + (w + 1) * nch] {
                    win += c;
                }
                acc += win;
            }
            acc
        })
        .collect()
}
impl Drop for PendingReadback<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.dead.store(true, Ordering::Release);
        }
    }
}

impl WebgpuBackend {
    /// Build the backend and run the launch-time self-test. Native only.
    ///
    /// `pollster::block_on` around [`Self::with_config_async`], which is legal
    /// natively and a deadlock in a browser — hence the `cfg`. The browser path
    /// must await.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new() -> Result<Self, GpuError> {
        pollster::block_on(Self::with_config_async(Config::default()))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_config(cfg: Config) -> Result<Self, GpuError> {
        pollster::block_on(Self::with_config_async(cfg))
    }

    /// Build with a named field-layer spelling. See [`shaders::Kernels`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_kernels(cfg: Config, k: shaders::Kernels) -> Result<Self, GpuError> {
        let me = pollster::block_on(Self::build_with(cfg, k))?;
        let report = pollster::block_on(me.run_selftest_async())?;
        if !report.passed {
            return Err(GpuError::Unsupported(format!(
                "this device failed the launch self-test: {}",
                report.summary()
            )));
        }
        let mut me = me;
        me.selftest = Some(report);
        me.reset_counts();
        Ok(me)
    }

    /// Build without running the self-test. Native only.
    ///
    /// Exists for `examples/gate_report.rs`, which times the self-test
    /// separately. Not for production: a backend that skipped its own gate is a
    /// backend nobody checked.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn without_selftest(cfg: Config) -> Result<Self, GpuError> {
        pollster::block_on(Self::build_async(cfg))
    }

    pub async fn new_async() -> Result<Self, GpuError> {
        Self::with_config_async(Config::default()).await
    }

    /// Build and gate. Returns `Err` if the device fails the self-test, which is
    /// the point: a device that computes `mont_mul` wrongly must not be allowed
    /// to compute a proof.
    pub async fn with_config_async(cfg: Config) -> Result<Self, GpuError> {
        let me = Self::build_async(cfg).await?;
        let report = me.run_selftest_async().await?;
        if !report.passed {
            return Err(GpuError::Unsupported(format!(
                "this device failed the launch self-test: {}",
                report.summary()
            )));
        }
        let mut me = me;
        me.selftest = Some(report);
        me.reset_counts();
        Ok(me)
    }

    pub async fn build_async(cfg: Config) -> Result<Self, GpuError> {
        Self::build_with(cfg, shaders::Kernels::default()).await
    }

    /// Apply the application budget before warmup and the launch self-test.
    pub async fn with_memory_budget_async(cfg: Config, bytes: u64) -> Result<Self, GpuError> {
        let mut me = Self::build_bounded(cfg, shaders::Kernels::default(), bytes).await?;
        let report = me.run_selftest_async().await?;
        if !report.passed {
            return Err(GpuError::Unsupported(report.summary()));
        }
        me.selftest = Some(report);
        me.reset_counts();
        Ok(me)
    }

    pub async fn build_with(cfg: Config, kernels: shaders::Kernels) -> Result<Self, GpuError> {
        Self::build_bounded(cfg, kernels, u64::MAX).await
    }

    async fn build_bounded(
        cfg: Config,
        kernels: shaders::Kernels,
        memory_bytes: u64,
    ) -> Result<Self, GpuError> {
        assert!(
            (2..=16).contains(&cfg.window_bits),
            "window width must be 2..=16 bits, got {}",
            cfg.window_bits
        );
        let gpu = Gpu::new(kernels).await?;
        let device = gpu.info().clone();

        // What one submission may touch, in points. Two per-point arrays
        // dominate: bases at 96 bytes and the sorted index array at 4 bytes per
        // (point, window) pair.
        let per_point = 96u64 + 4 * cfg.nwindows() as u64;
        let limit = (device.max_storage_buffer_binding_size / per_point) as usize;

        let mut buffers = Buffers::default();
        buffers.memory_budget = memory_bytes;
        let me = WebgpuBackend {
            gpu,
            submission: futures_intrusive::sync::Mutex::new((), true),
            bufs: Mutex::new(buffers),
            cfg: Mutex::new(cfg),
            min_points: 0,
            fallback: CpuBackend::default(),
            gpu_calls: AtomicUsize::new(0),
            submissions: AtomicUsize::new(0),
            fused_submissions: AtomicUsize::new(0),
            submitted_points: AtomicUsize::new(0),
            overlapped_submissions: AtomicUsize::new(0),
            cpu_calls: AtomicUsize::new(0),
            recovered_calls: AtomicUsize::new(0),
            cancelled_calls: AtomicUsize::new(0),
            dead: AtomicBool::new(false),
            cancel: Mutex::new(None),
            last: Mutex::new(Phases::default()),
            totals: Mutex::new(Phases::default()),
            chunker: Mutex::new(chunk::Chunker::new(cfg.budget_ms, limit)),
            selftest: None,
            selftest_cap: std::sync::atomic::AtomicU32::new(0),
            device,
            ntt: Mutex::new(None),
            ntt_mul: std::sync::atomic::AtomicU8::new(ntt_mul_default() as u8),
            ntt_tw_tables: std::sync::atomic::AtomicU32::new(NTT_TWIDDLE_TABLES),
            window: Mutex::new(None),
            forced_chunks: Mutex::new(Vec::new()),
        };
        // Pay first-dispatch and allocation costs now, not inside the first
        // proof.
        me.warm_up_async().await;
        me.reset_counts();
        Ok(me)
    }

    pub fn config(&self) -> Config {
        *self.cfg.lock().unwrap()
    }

    /// Change the window, the recoding, the reduction chunk or the budget, on a
    /// live backend.
    ///
    /// Free, and that is the interesting part rather than the convenience.
    /// Everything in [`Config`] reaches the shaders as a uniform, so a sweep
    /// over widths is one buffer write per step — no pipeline, no shader
    /// compile, no second device. It is what lets `tests/differential.rs` check
    /// *every* width in one process and `examples/window_sweep.rs` sweep 2..=13
    /// at four sizes.
    ///
    /// The chunker is rebuilt because its ceiling depends on `nwindows` (the
    /// sorted index array is 4 bytes per (point, window) pair) and its budget is
    /// [`Config::budget_ms`]; keeping a stale one would silently plan the wrong
    /// split.
    pub fn set_config(&self, cfg: Config) {
        assert!(
            (2..=16).contains(&cfg.window_bits),
            "window width must be 2..=16 bits, got {}",
            cfg.window_bits
        );
        *self.cfg.lock().unwrap() = cfg;
        let per_point = 96u64 + 4 * cfg.nwindows() as u64;
        let limit = (self.device.max_storage_buffer_binding_size / per_point) as usize;
        *self.chunker.lock().unwrap() = chunk::Chunker::new(cfg.budget_ms, limit);
    }

    pub fn device_info(&self) -> &DeviceInfo {
        &self.device
    }

    pub fn device_name(&self) -> &str {
        &self.device.name
    }

    /// Which spelling of the field layer these pipelines were built from.
    pub fn kernels(&self) -> shaders::Kernels {
        self.gpu.kernels()
    }

    pub fn selftest_report(&self) -> Option<&SelfTestReport> {
        self.selftest.as_ref()
    }

    /// Below this many points, hand the call to the CPU.
    ///
    /// Zero by default, which is what the conformance gate wants: a threshold
    /// would silently turn a GPU-vs-CPU comparison into CPU-vs-CPU. There is
    /// deliberately no production value baked in.
    pub fn with_min_points(mut self, n: usize) -> Self {
        self.min_points = n;
        self
    }

    /// `(gpu, cpu, recovered, cancelled)` call counts.
    ///
    /// Worth having because a test that installs this backend and then compares
    /// proof bytes will pass whether or not the GPU ever ran.
    pub fn call_counts(&self) -> (usize, usize, usize, usize) {
        (
            self.gpu_calls.load(Ordering::Relaxed),
            self.cpu_calls.load(Ordering::Relaxed),
            self.recovered_calls.load(Ordering::Relaxed),
            self.cancelled_calls.load(Ordering::Relaxed),
        )
    }

    pub fn reset_counts(&self) {
        self.submissions.store(0, Ordering::Relaxed);
        self.fused_submissions.store(0, Ordering::Relaxed);
        self.submitted_points.store(0, Ordering::Relaxed);
        self.gpu_calls.store(0, Ordering::Relaxed);
        self.cpu_calls.store(0, Ordering::Relaxed);
        self.recovered_calls.store(0, Ordering::Relaxed);
        self.cancelled_calls.store(0, Ordering::Relaxed);
    }

    /// The device was lost and this backend has permanently fallen back to the
    /// CPU.
    ///
    /// Stated rather than hidden, because it is the difference between "the GPU
    /// backend is installed" and "the GPU is being used", and a benchmark that
    /// confuses the two is measuring blst.
    ///
    /// **Recovery is not implemented.** The correct behaviour after a device
    /// loss is to request a new device, rebuild the pipelines and re-run the
    /// self-test — every piece of which exists here except the wiring, and none
    /// of which can be *tested* without a device that actually loses. Shipping
    /// an untested recovery path in front of a working fallback would trade a
    /// certain, observable degradation for an uncertain one.
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    /// Install a cancel token, read between chunks.
    pub fn set_cancel(&self, tok: CancelToken) {
        *self.cancel.lock().unwrap() = Some(tok);
    }

    fn cancelled(&self) -> bool {
        self.cancel
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|t| t.is_cancelled()))
            .unwrap_or(false)
    }

    pub fn last_phases(&self) -> Phases {
        *self.last.lock().unwrap()
    }

    /// Every MSM submission's phases summed since the backend was made, ms
    /// (a phase the clock could not time adds nothing). A host differences
    /// two readings around what it measures.
    pub fn phase_totals(&self) -> Phases {
        *self.totals.lock().unwrap()
    }

    /// How the chunker would split `n` points right now.
    pub fn plan_splits(&self, n: usize) -> Vec<usize> {
        self.chunker.lock().unwrap().plan_splits(n)
    }

    /// Split every single-job MSM request into `sizes` in turn, cycled,
    /// instead of by the chunker; empty gives the chunker back. The tests'
    /// and the bench's lever for many chunks and for chunks that grow.
    pub fn force_chunks(&self, sizes: &[usize]) {
        *self.forced_chunks.lock().unwrap() = sizes.to_vec();
    }

    /// The size of a request's chunk `index` with `remaining` points left.
    fn chunk_size(&self, index: usize, remaining: usize) -> usize {
        let forced = self.forced_chunks.lock().unwrap();
        if forced.is_empty() {
            drop(forced);
            return self.chunker.lock().unwrap().next_chunk(remaining);
        }
        forced[index % forced.len()].clamp(1, remaining)
    }

    /// Pretend `maxComputeWorkgroupsPerDimension` is `n`. See `tests/grid.rs`.
    pub fn force_max_groups(&self, n: u32) {
        self.gpu.force_max_groups(n);
    }

    pub fn max_groups(&self) -> u32 {
        self.gpu.max_groups()
    }

    pub fn device_bytes(&self) -> u64 {
        self.bufs.lock().unwrap().footprint()
    }

    /// The application's GPU working-set ceiling, separate from per-buffer
    /// device limits. Zero refuses allocations, rather than meaning unlimited.
    pub fn set_memory_budget(&self, bytes: u64) {
        self.bufs.lock().unwrap().memory_budget = bytes;
    }

    /// Waits for outstanding readback before destroying scratch: the MSM's
    /// buffers, the transform's, and the window's unless a piece of one is
    /// in flight (its slot's buffers are the device's until it is finished;
    /// the next trim takes them). Pipelines and the device remain available.
    /// It never shrinks wasm linear memory.
    pub async fn trim_async(&self) {
        let _submission = self.submission.lock().await;
        self.bufs.lock().unwrap().trim();
        self.ntt_trim();
        if let Some(w) = self.window.lock().expect("webgpu window poisoned").as_mut() {
            if w.idle() {
                w.trim();
            }
        }
    }

    pub fn mark_lost(&self) {
        self.dead.store(true, Ordering::Relaxed);
    }

    /// Whether the device itself is gone (its lost callback ran), beside
    /// [`Self::is_dead`], which also covers a backend that gave up on it.
    pub fn device_lost(&self) -> bool {
        self.gpu.device_lost()
    }

    /// Whether the device holds `bytes` of storage buffers now: buffers of
    /// at most its largest size, created, cleared (so the memory is
    /// committed, not only reserved), drained and destroyed. `Err` when the
    /// device reported an error meanwhile — "out of memory: …" for an
    /// out-of-memory, "refused: …" for another — or was lost: what a host
    /// asks before it relies on a larger budget, so a device without the
    /// room says so before the first request instead of failing it.
    ///
    /// The errors are the device's uncaptured ones, counted (this wgpu's
    /// error scopes panic when they caught nothing). They come back from the
    /// device's process as events, so they are read only after the queue
    /// drained, a buffer mapping made a round trip behind it (a reply comes
    /// after every message the device sent before it) and one more task turn
    /// let a queued event run; the error says after which of the three it
    /// was first seen. `provoke_invalid` adds a buffer the device must
    /// refuse (a mappable storage buffer): the test of that order.
    pub async fn probe_memory_async(
        &self,
        bytes: u64,
        provoke_invalid: bool,
    ) -> Result<(), GpuError> {
        use std::sync::atomic::Ordering::Acquire;
        if self.is_dead() || self.device_lost() {
            return Err(GpuError::Lost("device retired".into()));
        }
        let _submission = self.submission.lock().await;
        let device = &self.gpu.device;
        let largest = (device.limits().max_buffer_size & !3).max(4);
        // Past sixteen of the device's largest buffers is past anything this
        // backend asks for: refused without allocating it (and without
        // pushing a machine with that much memory into swap to find out).
        if bytes > largest.saturating_mul(16) {
            return Err(GpuError::Device(format!(
                "out of memory: {bytes} bytes is past sixteen of the device's largest buffers ({largest} bytes)"
            )));
        }
        let counts = || {
            (
                gpu::UNCAPTURED.load(Acquire),
                gpu::OUT_OF_MEMORY.load(Acquire),
            )
        };
        let before = counts();
        let mut made = Vec::new();
        let mut left = (bytes + 3) & !3;
        while left > 0 {
            let size = left.min(largest);
            made.push(device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("pnp-webgpu memory probe"),
                size,
                usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            }));
            left -= size;
        }
        if provoke_invalid {
            made.push(device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("pnp-webgpu memory probe: invalid on purpose"),
                size: 4,
                usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::MAP_READ,
                mapped_at_creation: false,
            }));
        }
        let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("pnp-webgpu memory probe"),
        });
        for b in made.iter().take(made.len() - usize::from(provoke_invalid)) {
            encoder.clear_buffer(b, 0, None);
        }
        self.gpu.queue.submit(Some(encoder.finish()));
        let (tx, rx) = futures_intrusive::channel::shared::oneshot_channel();
        self.gpu.queue.on_submitted_work_done(move || {
            let _ = tx.send(());
        });
        #[cfg(not(target_arch = "wasm32"))]
        let _ = device.poll(wgpu::PollType::wait_indefinitely());
        let drained = rx.receive().await.is_some();
        let after_drain = counts();
        // A mapping's reply comes back behind every message the device sent before it.
        let marker = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("pnp-webgpu memory probe: round trip"),
            size: 4,
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let (mtx, mrx) = futures_intrusive::channel::shared::oneshot_channel();
        marker.slice(..).map_async(wgpu::MapMode::Read, move |r| {
            let _ = mtx.send(r.is_ok());
        });
        #[cfg(not(target_arch = "wasm32"))]
        let _ = device.poll(wgpu::PollType::wait_indefinitely());
        let _ = mrx.receive().await;
        let after_round_trip = counts();
        next_task().await;
        let after_turn = counts();
        marker.destroy();
        for b in &made {
            b.destroy();
        }
        if self.device_lost() || !drained {
            return Err(GpuError::Lost("lost during the memory probe".into()));
        }
        let seen = |f: fn(&(usize, usize)) -> usize| {
            [
                ("the queue drained", after_drain),
                ("a mapping's round trip", after_round_trip),
                ("one more task turn", after_turn),
            ]
            .into_iter()
            .find(|(_, c)| f(c) > f(&before))
            .map(|(stage, _)| stage)
        };
        if let Some(stage) = seen(|c| c.1) {
            return Err(GpuError::Device(format!(
                "out of memory: {} (seen after {stage})",
                last_uncaptured_error().unwrap_or_default()
            )));
        }
        if let Some(stage) = seen(|c| c.0) {
            return Err(GpuError::Device(format!(
                "refused: {} (seen after {stage})",
                last_uncaptured_error().unwrap_or_default()
            )));
        }
        Ok(())
    }

    pub fn set_base_cache_budget(&self, bytes: u64) {
        self.bufs.lock().unwrap().base_cache_budget = bytes;
    }

    /// Completed submissions, fused submissions, and point-job pairs; unlike
    /// last_phases these counters cover the whole backend lifetime.
    pub fn submission_stats(&self) -> (usize, usize, usize) {
        (
            self.submissions.load(Ordering::Relaxed),
            self.fused_submissions.load(Ordering::Relaxed),
            self.submitted_points.load(Ordering::Relaxed),
        )
    }

    /// Of the completed submissions, the pipelined chunks that were submitted
    /// while the chunk before them was still on the device: whether a
    /// request overlapped at all, which its answer and its count of
    /// submissions do not show.
    pub fn overlapped_submissions(&self) -> usize {
        self.overlapped_submissions.load(Ordering::Relaxed)
    }

    pub fn base_cache_stats(&self) -> (u64, u64) {
        let buffers = self.bufs.lock().unwrap();
        (buffers.resident_bytes(), buffers.uploaded_base_bytes)
    }

    pub async fn register_bases_async(&self, words: &[u32]) -> Result<u32, GpuError> {
        if self.is_dead() {
            return Err(GpuError::Lost("device retired".into()));
        }
        let _submission = self.submission.lock().await;
        if self.is_dead() {
            return Err(GpuError::Lost("device retired".into()));
        }
        let (id, lease) = {
            let mut buffers = self.bufs.lock().unwrap();
            let id = buffers.register_bases(&self.gpu, words)?;
            (
                id,
                buffers.resident(id).expect("just registered base storage"),
            )
        };
        if let Err(error) = gpu::complete_base_upload(&self.gpu, lease).await {
            self.mark_lost();
            self.bufs.lock().unwrap().release_bases(id);
            return Err(error);
        }
        let mut buffers = self.bufs.lock().unwrap();
        buffers.finish_uploads();
        buffers.uploaded_base_bytes = buffers
            .uploaded_base_bytes
            .saturating_add(std::mem::size_of_val(words) as u64);
        Ok(id)
    }

    pub async fn release_bases_async(&self, id: u32) -> bool {
        let _submission = self.submission.lock().await;
        self.bufs.lock().unwrap().release_bases(id)
    }

    pub async fn execute_registered_words_async(
        &self,
        scalars: &[u32],
        id: u32,
        offset: usize,
        n: usize,
        jobs: usize,
    ) -> Result<Vec<G1Projective>, GpuError> {
        if self.is_dead() {
            return Err(GpuError::Lost("device retired".into()));
        }
        let entry = self
            .bufs
            .lock()
            .unwrap()
            .resident(id)
            .ok_or_else(|| GpuError::Unsupported("stale base handle".into()))?;
        let end = offset
            .checked_add(n)
            .filter(|end| *end <= entry.words.len() / 24)
            .ok_or_else(|| GpuError::Unsupported("base range out of bounds".into()))?;
        let input = CanonicalMsm::new_batch(scalars, &entry.words[offset * 24..end * 24], jobs)
            .ok_or_else(|| GpuError::Unsupported("invalid registered scalar batch".into()))?;
        let result = self
            .try_words_many(input, jobs, Some((&entry, offset)))
            .await;
        match &result {
            Ok(_) => {
                self.gpu_calls.fetch_add(jobs, Ordering::Relaxed);
            }
            // A submission that did not finish in time (a busy or throttled
            // device, a backgrounded page) is not a lost device: this request
            // goes to the CPU, the next is offered again.
            Err(GpuError::Unsupported(_))
            | Err(GpuError::Cancelled { .. })
            | Err(GpuError::Timeout { .. }) => {}
            Err(_) => {
                self.mark_lost();
                self.recovered_calls.fetch_add(jobs, Ordering::Relaxed);
            }
        }
        result
    }

    /// Install this backend for the whole process. Native only, because the
    /// trait is only implemented there.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn install(self) -> Result<(), Box<dyn MsmBackend>> {
        pnp_accel::set_backend(Box::new(self))
    }

    /// The accumulate depth for `n`.
    ///
    /// Flat, inherited from `pnp-vulkan`'s sweep and NEVER MEASURED ON WEBGPU.
    /// That inheritance has now been shown to be unsafe: the two backends this
    /// crate borrows from disagree with each other on identical silicon — Metal
    /// wants 64 below 2^17 and 1024 above, Vulkan wants a flat 32 — so a number
    /// carried across from a third is a guess wearing a citation.
    pub fn cap_for(n: usize) -> u32 {
        let _ = n;
        DEFAULT_CAP
    }

    /// [`Self::cap_for`], floored by what this device's grid limit allows.
    ///
    /// Returns the smallest cap at or above the measured one whose sub-task
    /// grid fits, or the measured one when the device is generous enough that
    /// the question does not arise — which is every desktop.
    pub fn cap_for_device(n: usize, window_bits: u32, signed: bool, max_groups: u32) -> u32 {
        let want = Self::cap_for(n);
        let nwindows = if signed {
            256u32.div_ceil(window_bits)
        } else {
            255u32.div_ceil(window_bits)
        };
        let nbuckets = if signed {
            1u32 << (window_bits - 1)
        } else {
            (1u32 << window_bits) - 1
        };
        let m = (nwindows as u64) * (nbuckets as u64);
        let pairs = n as u64 * nwindows as u64;
        // smax = m + pairs/cap + 1, and smax.div_ceil(WG) <= max_groups, so
        //   cap >= pairs / (max_groups*WG - m - 1)
        // The +1 is not decoration: leaving it out lands exactly one workgroup
        // over on a device whose limit the grid only just clears.
        let room = (max_groups as u64)
            .saturating_mul(crate::gpu::WG as u64)
            .saturating_sub(m)
            .saturating_sub(1);
        if room == 0 {
            // No cap helps: even an empty sub-task list overflows the grid. Let
            // the existing bound report it with its own, better message.
            return want;
        }
        let floor = pairs.div_ceil(room).max(1);
        want.max(floor.min(u32::MAX as u64) as u32)
    }

    // --------------------------------------------------------------- the MSM

    /// `njobs` independent MSMs over a SHARED base set, in one submission.
    ///
    /// Fused rather than queued: the bucket index gains a job stride, so the
    /// jobs share one sort, one prefix scan and one accumulate pass. `njobs = 1`
    /// is the single-MSM path unchanged, which is what every existing caller
    /// gets.
    ///
    /// `scalars` is the concatenation of the jobs, each of length `bases.len()`.
    // Its callers block on it with `pollster`, which only the native target does.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    async fn one_submission_async(
        &self,
        scalars: &[Fq],
        bases: &[G1Affine],
        njobs: usize,
    ) -> Result<Vec<G1Projective>, GpuError> {
        self.one_submission_input_async(MsmInput::Typed(scalars, bases), njobs)
            .await
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    async fn one_submission_input_async(
        &self,
        input: MsmInput<'_>,
        njobs: usize,
    ) -> Result<Vec<G1Projective>, GpuError> {
        self.one_submission_with_bases(input, njobs, None).await
    }

    /// The sub-task cap for an MSM of `n` points.
    fn msm_cap(&self, cfg: Config, n: usize) -> u32 {
        // The cap the sweep chose, RAISED if this device's workgroup ceiling
        // cannot carry the sub-task grid it implies.
        //
        // `smax = M + pairs/cap` sub-tasks become `smax/WG` workgroups, and that
        // dispatch is indirect — its grid comes from the GPU, so it cannot be
        // folded on the host the way the others are. A small cap makes more
        // sub-tasks; on a device with a low `maxComputeWorkgroupsPerDimension`
        // the measured-best 32 overflows where the old 64 did not.
        //
        // Refusing would be the wrong answer to that. This library's constraint
        // is that it WORKS on a constrained device, so the cap gives way — the
        // call gets slower rather than impossible, and the error that remains is
        // for a device that cannot run it at any cap.
        match self.selftest_cap.load(Ordering::Relaxed) {
            0 => Self::cap_for_device(n, cfg.window_bits, cfg.signed, self.gpu.max_groups()),
            // The launch self-test's second MSM leg (`selftest::FOLD_LEG_CAP`).
            forced => forced,
        }
    }

    async fn one_submission_with_bases(
        &self,
        input: MsmInput<'_>,
        njobs: usize,
        resident: Option<(&gpu::ResidentBases, usize)>,
    ) -> Result<Vec<G1Projective>, GpuError> {
        let njobs = njobs.max(1);
        let n = input.len();
        if n == 0 {
            return Ok(vec![G1Projective::identity(); njobs]);
        }
        let t_all = Timer::start();
        let mut ph = Phases::default();

        let t = Timer::start();
        let (sc, pts) = input.words();
        ph.convert = t.ms();

        let cfg = self.config();
        let cap = self.msm_cap(cfg, n);
        let t = Timer::start();
        let submission = self.submission.lock().await;
        if self.is_dead() {
            return Err(GpuError::Lost("device retired".into()));
        }
        let (enc, plan, staging) = {
            let mut b = self.bufs.lock().expect("webgpu buffers poisoned");
            let (enc, plan) = b.encode_msm(
                &self.gpu,
                cfg,
                n,
                &sc,
                pts,
                cap,
                njobs,
                resident.map(|(r, offset)| (&r.buffer, offset as u32)),
                0,
                0,
            )?;
            let staging = b.staging().clone();
            (enc, plan, staging)
        };
        ph.encode = t.ms();
        ph.dispatches = plan.dispatches;
        ph.device_bytes = plan.bytes;

        let t = Timer::start();
        let mut pending = PendingReadback {
            dead: &self.dead,
            complete: false,
        };
        let mut raw = Vec::new();
        let read = self
            .read_with(enc, &staging, |bytes| raw = gpu::u32_of_bytes(bytes))
            .await?;
        pending.complete = true;
        self.submissions.fetch_add(1, Ordering::Relaxed);
        if njobs > 1 {
            self.fused_submissions.fetch_add(1, Ordering::Relaxed);
        }
        self.submitted_points
            .fetch_add(n * njobs, Ordering::Relaxed);
        drop(submission);
        ph.submit_and_read = t.ms();
        ph.submit = read.submit_ms;
        ph.wait = read.wait_ms;

        let t = Timer::start();
        // Points a window in the read-back: the reduce's partials, or the
        // groups `k_wfold` left of them.
        let nch = plan.reduce_chunks as usize;
        // SAFETY: the kernel writes whole `blst_p1`-shaped points.
        let partials = unsafe { u32_to_proj(&raw) };
        // One Horner walk per job, over that job's slice of the output.
        let out = horner(&cfg, &partials, njobs, nch);
        ph.host_combine = t.ms();
        ph.total = t_all.ms();
        ph.submissions = 1;
        self.record_phases(ph);
        Ok(out)
    }

    /// One submission's phases: the last, and into the totals.
    fn record_phases(&self, ph: Phases) {
        *self.last.lock().unwrap() = ph;
        let fin = |x: f64| if x.is_finite() { x } else { 0.0 };
        let mut sum = self.totals.lock().unwrap();
        sum.convert += fin(ph.convert);
        sum.encode += fin(ph.encode);
        sum.submit_and_read += fin(ph.submit_and_read);
        sum.submit += fin(ph.submit);
        sum.wait += fin(ph.wait);
        sum.host_combine += fin(ph.host_combine);
        sum.total += fin(ph.total);
        sum.submissions += 1;
        sum.dispatches += ph.dispatches;
        sum.device_bytes += ph.device_bytes;
    }

    /// The first half of one pipelined chunk: convert, encode into staging
    /// slot `slot`, submit, and ask for the read-back. The caller holds the
    /// submission lock; `in_flight_upload` is the running chunk's staged
    /// writes ([`gpu::Plan::upload_bytes`]), 0 when none.
    fn msm_submit<'a>(
        &'a self,
        input: MsmInput<'_>,
        resident: Option<(&gpu::ResidentBases, usize)>,
        slot: usize,
        in_flight_upload: u64,
        clock: &Timer,
    ) -> Result<MsmFlight<'a>, GpuError> {
        if self.is_dead() {
            return Err(GpuError::Lost("device retired".into()));
        }
        let n = input.len();
        let mut ph = Phases::default();
        let t = Timer::start();
        let (sc, pts) = input.words();
        ph.convert = t.ms();
        let cfg = self.config();
        let cap = self.msm_cap(cfg, n);
        let t = Timer::start();
        let (enc, plan, staging) = {
            let mut b = self.bufs.lock().expect("webgpu buffers poisoned");
            let (enc, plan) = b.encode_msm(
                &self.gpu,
                cfg,
                n,
                &sc,
                pts,
                cap,
                1,
                resident.map(|(r, offset)| (&r.buffer, offset as u32)),
                slot,
                in_flight_upload,
            )?;
            let staging = b.staging_slot(slot).clone();
            (enc, plan, staging)
        };
        ph.encode = t.ms();
        ph.dispatches = plan.dispatches;
        ph.device_bytes = plan.bytes;
        let guard = PendingReadback {
            dead: &self.dead,
            complete: false,
        };
        let readback = gpu::submit_and_map(&self.gpu, enc, &staging);
        ph.submit = readback.submit_ms;
        Ok(MsmFlight {
            readback,
            guard,
            cfg,
            plan,
            points: n,
            overlapped: false,
            submitted_at: clock.ms(),
            ph,
        })
    }

    /// The second half: wait for the chunk's read-back, walk it, and give
    /// the chunker the device's time for it — from the later of its submit
    /// and the previous chunk's mapping (`prev_done`, which this moves on)
    /// to its own, so a chunk queued behind another is not charged the
    /// other's time, and the first chunk is charged from its submit.
    async fn msm_land(
        &self,
        flight: MsmFlight<'_>,
        prev_done: &mut f64,
    ) -> Result<G1Projective, GpuError> {
        let MsmFlight {
            readback,
            mut guard,
            cfg,
            plan,
            points,
            overlapped,
            submitted_at,
            mut ph,
        } = flight;
        let mut raw = Vec::new();
        let take_ms = std::cell::Cell::new(0.0f64);
        let read = readback
            .finish(&self.gpu, |bytes| {
                let t = Timer::start();
                raw = gpu::u32_of_bytes(bytes);
                take_ms.set(t.ms());
            })
            .await?;
        guard.complete = true;
        self.submissions.fetch_add(1, Ordering::Relaxed);
        self.submitted_points.fetch_add(points, Ordering::Relaxed);
        if overlapped {
            self.overlapped_submissions.fetch_add(1, Ordering::Relaxed);
        }
        let done_at = submitted_at + read.wait_ms;
        let device_ms = done_at - submitted_at.max(*prev_done);
        *prev_done = done_at;
        if device_ms.is_finite() && device_ms > 0.0 {
            self.chunker
                .lock()
                .unwrap()
                .observe(points, std::time::Duration::from_secs_f64(device_ms / 1e3));
        }
        ph.wait = device_ms;
        ph.submit_and_read = ph.submit + device_ms + take_ms.get();
        let t = Timer::start();
        // SAFETY: the kernel writes whole `blst_p1`-shaped points.
        let partials = unsafe { u32_to_proj(&raw) };
        let out = horner(&cfg, &partials, 1, plan.reduce_chunks as usize);
        ph.host_combine = t.ms();
        ph.total = ph.convert + ph.encode + ph.submit_and_read + ph.host_combine;
        ph.submissions = 1;
        self.record_phases(ph);
        Ok(out[0])
    }

    /// Submit and read back. The one function with two bodies.
    #[cfg(not(target_arch = "wasm32"))]
    async fn read(&self, enc: gpu::Encoded, staging: &wgpu::Buffer) -> Result<Vec<u32>, GpuError> {
        gpu::submit_and_read(
            &self.gpu,
            enc,
            staging,
            std::time::Duration::from_millis(chunk::DEFAULT_TIMEOUT_MS),
        )
    }

    #[cfg(target_arch = "wasm32")]
    async fn read(&self, enc: gpu::Encoded, staging: &wgpu::Buffer) -> Result<Vec<u32>, GpuError> {
        gpu::submit_and_read_async(&self.gpu, enc, staging).await
    }

    /// Submit and hand the mapped result to `take`. The one function with
    /// two bodies, as [`read`](Self::read) is.
    #[cfg(not(target_arch = "wasm32"))]
    async fn read_with(
        &self,
        enc: gpu::Encoded,
        staging: &wgpu::Buffer,
        take: impl FnOnce(&[u8]),
    ) -> Result<gpu::ReadPhases, GpuError> {
        // Natively the submit and the wait are one blocking call; the split
        // is the browser's instrument.
        let t = Timer::start();
        gpu::submit_and_read_with(
            &self.gpu,
            enc,
            staging,
            std::time::Duration::from_millis(chunk::DEFAULT_TIMEOUT_MS),
            take,
        )?;
        Ok(gpu::ReadPhases {
            submit_ms: t.ms(),
            wait_ms: 0.0,
        })
    }

    #[cfg(target_arch = "wasm32")]
    async fn read_with(
        &self,
        enc: gpu::Encoded,
        staging: &wgpu::Buffer,
        take: impl FnOnce(&[u8]),
    ) -> Result<gpu::ReadPhases, GpuError> {
        gpu::submit_and_read_with_async(&self.gpu, enc, staging, take).await
    }

    /// The chunked MSM, reporting errors instead of panicking.
    ///
    /// Chunking is safe because an MSM over a concatenation is the sum of the
    /// MSMs over the parts — which is not an assumption made here but the
    /// property `pnp_conformance::backend::split_invariance` tests on this very
    /// backend.
    pub async fn try_msm_async(
        &self,
        scalars: &[Fq],
        bases: &[G1Affine],
    ) -> Result<G1Projective, GpuError> {
        assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
        self.try_msm_input_async(MsmInput::Typed(scalars, bases))
            .await
    }

    /// The same chunked GPU path for validated bridge inputs, without a
    /// canonical-to-Montgomery-to-canonical round trip or an affine copy.
    pub async fn try_msm_words_async(
        &self,
        input: CanonicalMsm<'_>,
    ) -> Result<G1Projective, GpuError> {
        self.try_msm_input_async(MsmInput::Canonical(input)).await
    }

    async fn try_msm_input_async(&self, input: MsmInput<'_>) -> Result<G1Projective, GpuError> {
        self.try_msm_input_with_bases(input, None).await
    }

    async fn try_msm_input_with_bases(
        &self,
        input: MsmInput<'_>,
        resident: Option<(&gpu::ResidentBases, usize)>,
    ) -> Result<G1Projective, GpuError> {
        let n = input.len();
        if n == 0 {
            return Ok(G1Projective::identity());
        }
        self.try_msm_pipelined(input, resident).await
    }

    /// The chunks of one request with the next always queued behind the
    /// running one: chunk i + 1 is converted, encoded and submitted before
    /// chunk i is read back, and chunk i is walked while i + 1 runs, so the
    /// device does not wait for the host between them. The sum is taken in
    /// chunk order, as one after another takes it: the same element, the
    /// same coordinates.
    ///
    /// Chunk i + 1's uploads go to the buffers chunk i reads: the queue
    /// orders a write after the submissions before it (wgpu stages it into
    /// the next submit, after a barrier from the buffer's last use; WebGPU's
    /// `writeBuffer` is a queue-timeline step), and a buffer the next chunk
    /// regrows is dropped, not destroyed, so the running submission keeps
    /// it. What the device writes for the host — the read-back — goes to a
    /// staging slot of the chunk's own, alternating (`gpu::MSM_STAGING_SLOTS`).
    ///
    /// The submission lock is held for the whole request, as the staging
    /// slots and the shared inputs belong to it while any chunk is in flight:
    /// an NTT, a window or another MSM waiting behind it waits for the whole
    /// request rather than slipping in between two chunks, and the device is
    /// busy with this one meanwhile.
    ///
    /// A refusal with a chunk in flight lands that chunk first and asks again
    /// at the same size, since the refusal may be its staged writes; only a
    /// refusal with nothing in flight halves the chunk. A chunk admitted only
    /// after halving caps every later chunk of the request at its size, as
    /// the memory budget, not the time budget, sets it: the buffers already
    /// fit it, so the next chunk can be admitted beside the running one
    /// instead of asking at the chunker's size, being refused, landing the
    /// running chunk and halving again, which would run every chunk one after
    /// another. One after another halves the chunker's size at every chunk,
    /// which comes to the same size while the chunker asks the same. Any
    /// other error, and a cancel, land the running chunk before returning, so
    /// the backend is retired only when a read-back fails or the future is
    /// dropped with a chunk in flight (`PendingReadback`, one per chunk).
    async fn try_msm_pipelined(
        &self,
        input: MsmInput<'_>,
        resident: Option<(&gpu::ResidentBases, usize)>,
    ) -> Result<G1Projective, GpuError> {
        let n = input.len();
        let clock = Timer::start();
        let _submission = self.submission.lock().await;
        let mut acc = G1Projective::identity();
        // Points submitted and completed, chunks completed and submitted.
        let (mut sent, mut done, mut subs, mut index) = (0usize, 0usize, 0u32, 0usize);
        let mut slot = 0usize;
        let mut prev_done = f64::NEG_INFINITY;
        // The size of the last chunk admitted after halving.
        let mut cap = usize::MAX;
        let mut flight: Option<MsmFlight<'_>> = None;
        while done < n {
            let mut next = None;
            if sent < n {
                if self.cancelled() {
                    if let Some(f) = flight.take() {
                        done += f.points;
                        self.msm_land(f, &mut prev_done).await?;
                    }
                    return Err(GpuError::Cancelled { done });
                }
                let asked = self.chunk_size(index, n - sent).min(cap);
                let mut want = asked;
                next = Some(loop {
                    let in_flight = flight.as_ref().map_or(0, |f| f.plan.upload_bytes);
                    match self.msm_submit(
                        input.slice(sent..sent + want),
                        resident.map(|(r, offset)| (r, offset + sent)),
                        slot,
                        in_flight,
                        &clock,
                    ) {
                        Ok(mut f) => {
                            if want < asked {
                                cap = want;
                            }
                            f.overlapped = flight.is_some();
                            break f;
                        }
                        Err(error) => {
                            if let Some(f) = flight.take() {
                                let points = f.points;
                                acc += self.msm_land(f, &mut prev_done).await?;
                                done += points;
                                subs += 1;
                                if matches!(error, GpuError::Unsupported(_)) {
                                    continue;
                                }
                            }
                            match error {
                                GpuError::Unsupported(_) if want > 1 => want = (want / 2).max(1),
                                error => return Err(error),
                            }
                        }
                    }
                });
                sent += want;
                index += 1;
                slot = (slot + 1) % gpu::MSM_STAGING_SLOTS;
            }
            if let Some(f) = flight.take() {
                let points = f.points;
                acc += self.msm_land(f, &mut prev_done).await?;
                done += points;
                subs += 1;
            }
            flight = next;
        }
        self.last.lock().unwrap().submissions = subs;
        Ok(acc)
    }

    /// Fallible shipping-agent API. Refusals stay on the prover worker; this
    /// function never hides CPU work inside the GPU agent.
    pub async fn execute_words_async(
        &self,
        scalars: &[u32],
        bases: &[u32],
        jobs: usize,
    ) -> Result<Vec<G1Projective>, GpuError> {
        if self.is_dead() {
            return Err(GpuError::Lost("device retired".into()));
        }
        let input = CanonicalMsm::new_batch(scalars, bases, jobs)
            .ok_or_else(|| GpuError::Unsupported("invalid canonical batch".into()))?;
        let result = self.try_words_many(input, jobs, None).await;
        match &result {
            Ok(_) => {
                self.gpu_calls.fetch_add(jobs, Ordering::Relaxed);
            }
            // As above: a timeout is not a loss.
            Err(GpuError::Unsupported(_))
            | Err(GpuError::Cancelled { .. })
            | Err(GpuError::Timeout { .. }) => {}
            Err(_) => {
                self.dead.store(true, Ordering::Relaxed);
                self.recovered_calls.fetch_add(jobs, Ordering::Relaxed);
            }
        }
        result
    }

    async fn try_words_many(
        &self,
        input: CanonicalMsm<'_>,
        jobs: usize,
        resident: Option<(&gpu::ResidentBases, usize)>,
    ) -> Result<Vec<G1Projective>, GpuError> {
        let n = input.len();
        if n == 0 {
            return Ok(vec![G1Projective::identity(); jobs]);
        }
        let (scalars, bases) = MsmInput::Canonical(input).words();
        let mut out = Vec::with_capacity(jobs);
        let mut index = 0;
        while index < jobs {
            if self.cancelled() {
                return Err(GpuError::Cancelled { done: index * n });
            }
            let allowed = self.chunker.lock().unwrap().next_chunk(n * (jobs - index));
            let mut group = (allowed / n).max(1).min(jobs - index);
            let started = Timer::start();
            loop {
                let sc = &scalars[index * n * 8..(index + group) * n * 8];
                let part =
                    CanonicalMsm::new_batch(sc, bases, group).expect("validated batch slices");
                let result = if group == 1 {
                    self.try_msm_input_with_bases(MsmInput::Canonical(part), resident)
                        .await
                        .map(|p| vec![p])
                } else {
                    self.one_submission_with_bases(MsmInput::Canonical(part), group, resident)
                        .await
                };
                match result {
                    Ok(points) => {
                        let ms = started.ms();
                        if group > 1 && ms.is_finite() && ms > 0.0 {
                            self.chunker
                                .lock()
                                .unwrap()
                                .observe(n * group, std::time::Duration::from_secs_f64(ms / 1e3));
                        }
                        out.extend(points);
                        index += group;
                        break;
                    }
                    Err(GpuError::Unsupported(_)) if group > 1 => group -= 1,
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(out)
    }

    /// The MSM, on the browser path.
    pub async fn msm_g1_async(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
        self.msm_input_async(MsmInput::Typed(scalars, bases)).await
    }

    /// The browser bridge's complete MSM path. CPU decoding is deferred until
    /// a fallback is needed; chunking, cancellation and buffer ownership are
    /// shared with [`Self::msm_g1_async`].
    pub async fn msm_g1_words_async(&self, input: CanonicalMsm<'_>) -> G1Projective {
        self.msm_input_async(MsmInput::Canonical(input)).await
    }

    async fn msm_input_async(&self, input: MsmInput<'_>) -> G1Projective {
        if self.dead.load(Ordering::Relaxed) || input.len() < self.min_points {
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
            return input.on_cpu(&self.fallback);
        }
        match self.try_msm_input_async(input).await {
            Ok(p) => {
                self.gpu_calls.fetch_add(1, Ordering::Relaxed);
                p
            }
            Err(GpuError::Cancelled { .. }) => {
                self.cancelled_calls.fetch_add(1, Ordering::Relaxed);
                input.on_cpu(&self.fallback)
            }
            // A timeout: this MSM on the CPU, the device kept for the next.
            Err(e @ GpuError::Timeout { .. }) => {
                log_error(&format!("webgpu msm timed out, this one on the CPU: {e}"));
                self.recovered_calls.fetch_add(1, Ordering::Relaxed);
                input.on_cpu(&self.fallback)
            }
            Err(e) => {
                log_error(&format!("webgpu msm fell back to the CPU: {e}"));
                self.dead.store(true, Ordering::Relaxed);
                self.recovered_calls.fetch_add(1, Ordering::Relaxed);
                input.on_cpu(&self.fallback)
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn try_msm(&self, scalars: &[Fq], bases: &[G1Affine]) -> Result<G1Projective, GpuError> {
        pollster::block_on(self.try_msm_async(scalars, bases))
    }

    /// The GPU path with no threshold and no fallback. Panics on failure.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn msm_on_gpu(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        self.try_msm(scalars, bases)
            .unwrap_or_else(|e| panic!("webgpu msm: {e}"))
    }

    /// One MSM in one submission, with its phase split. Native only.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn msm_timed(&self, scalars: &[Fq], bases: &[G1Affine]) -> (G1Projective, Phases) {
        let p = pollster::block_on(self.one_submission_async(scalars, bases, 1))
            .map(|mut v| v.pop().unwrap_or_else(G1Projective::identity))
            .unwrap_or_else(|e| panic!("webgpu msm: {e}"));
        (p, self.last_phases())
    }

    pub async fn warm_up_async(&self) {
        use ff::Field;
        let scalars = vec![Fq::ONE; 64];
        let bases = vec![G1Affine::from(G1Projective::generator()); 64];
        let _ = self.try_msm_async(&scalars, &bases).await;
    }

    // ---------------------------------------------------------- the self-test

    pub async fn run_selftest_async(&self) -> Result<SelfTestReport, GpuError> {
        let t_all = Timer::start();
        let t = Timer::start();
        let v = Vectors::cached();
        let vector_build_ms = t.ms();

        let t = Timer::start();
        let words = selftest::NVEC * selftest::VEC_WORDS;
        let submission = self.submission.lock().await;
        let (enc, staging) = {
            let mut b = self.bufs.lock().unwrap();
            let enc = b.encode_harness(
                &self.gpu,
                self.config(),
                K::Selftest,
                0,
                0,
                selftest::NVEC as u64,
                selftest::NVEC as u32,
                &v.field,
                &v.points,
                &v.affine,
                words,
            )?;
            let s = b.staging().clone();
            (enc, s)
        };
        let got = self.read(enc, &staging).await?;
        drop(submission);
        let field_curve_ms = t.ms();

        let (mut failures, mut failed_ops, curve_bit_identical) =
            selftest::compare(&v.expected, &got);

        // The field and curve phase cannot reach digit extraction, bucket
        // indexing or the running-sum reduction. So the self-test ends with an
        // actual MSM through the real kernels.
        let t = Timer::start();
        let (scalars, bases) = selftest::msm_case();
        let want = selftest::msm_expected(&scalars, &bases);
        let got_msm = self.try_msm_async(&scalars, &bases).await?;
        if got_msm != want {
            failures.push(selftest::OpFailure {
                op: "msm",
                vector: usize::MAX,
                word: 0,
                expected: 0,
                got: 0,
            });
            failed_ops.push(("msm", 1));
        }
        // And once more with every point its own sub-task, which makes the
        // case's one-heavy bucket a run of 38 partial sums: `k_fold` folds it
        // and `k_combine` walks it by levels. At the device's own cap that
        // run is two long and neither path is taken, so a device that got
        // them wrong would pass the leg above and fail on the first skewed
        // column of a proof.
        self.selftest_cap
            .store(selftest::FOLD_LEG_CAP, Ordering::Relaxed);
        let got_folded = self.try_msm_async(&scalars, &bases).await;
        self.selftest_cap.store(0, Ordering::Relaxed);
        if got_folded? != want {
            failures.push(selftest::OpFailure {
                op: "msm (folded partial sums)",
                vector: usize::MAX,
                word: 0,
                expected: 0,
                got: 0,
            });
            failed_ops.push(("msm (folded partial sums)", 1));
        }
        let msm_ms = t.ms();

        Ok(SelfTestReport {
            device: self.device.label(),
            backend: self.device.backend.clone(),
            passed: failures.is_empty(),
            failures,
            failed_ops,
            vectors: selftest::NVEC,
            coverage: v.coverage.clone(),
            digest: v.digest.clone(),
            curve_bit_identical,
            elapsed_ms: t_all.ms(),
            vector_build_ms,
            field_curve_ms,
            msm_ms,
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_selftest(&self) -> Result<SelfTestReport, GpuError> {
        pollster::block_on(self.run_selftest_async())
    }

    // --------------------------------------------------- primitive harnesses
    //
    // "The MSM disagrees" is a terrible diagnostic. A field multiply, a point
    // addition and a digit recoding each get differentiated against
    // `midnight-curves` on their own, so a failure names its layer.

    /// Field THROUGHPUT: `iters` rounds of four independent chains per thread.
    ///
    /// The `fp_op_async` harness below does one operation against 24 loads and
    /// 12 stores, so it measures the memory path — it reported 0.068 G modmul/s
    /// where the Metal sibling's chained bench reports 2.918, a 43x ratio that
    /// cannot coexist with the 1.7x gap in the MSMs the two are supposed to
    /// explain. This is the comparable one.
    ///
    /// Returns wall milliseconds; the caller divides by `n * 4 * iters`.
    ///
    /// Native only: it blocks, which in a browser would deadlock the event loop
    /// the GPU work needs in order to finish. The wasm build is what caught the
    /// missing gate.
    /// The same, on both targets, without blocking.
    ///
    /// The browser needs this to answer where Dawn's 2.1x goes: the penalty is
    /// multiplicative in the work rather than fixed per call — fitting
    /// `browser = a + b * native` over five sizes gives b = 2.13 and a = -4.3 ms
    /// — so it is the kernels running slower, and the multiply is where a
    /// kernel's time is. If Dawn's modmul rate is ~2.1x under wgpu's, the
    /// translation from WGSL to MSL is the answer and nothing in our source
    /// will change it.
    pub async fn fp_throughput_async(&self, op: u32, n: usize, iters: u32) -> f64 {
        use ff::Field;
        use rand::SeedableRng;
        let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(0xF1);
        let vals: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
        let words = crate::scalars_as_u32(&vals);
        let t = Timer::start();
        let _submission = self.submission.lock().await;
        let (enc, staging) = {
            let mut bu = self.bufs.lock().unwrap();
            let enc = bu
                .encode_harness(
                    &self.gpu,
                    self.config(),
                    K::Fpbench,
                    op,
                    iters,
                    n as u64,
                    n as u32,
                    &words,
                    &words,
                    &[],
                    n * 12,
                )
                .expect("fpbench encode");
            let s = bu.staging().clone();
            (enc, s)
        };
        let _ = self.read(enc, &staging).await;
        t.ms()
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn fp_throughput(&self, op: u32, n: usize, iters: u32) -> f64 {
        use ff::Field;
        use rand::SeedableRng;
        let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(0xF1);
        let vals: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
        let words = crate::scalars_as_u32(&vals);
        let t = std::time::Instant::now();
        let _ = pollster::block_on(async {
            let _submission = self.submission.lock().await;
            let (enc, staging) = {
                let mut bu = self.bufs.lock().unwrap();
                let enc = bu
                    .encode_harness(
                        &self.gpu,
                        self.config(),
                        K::Fpbench,
                        op,
                        iters,
                        n as u64,
                        n as u32,
                        &words,
                        &words,
                        &[],
                        n * 12,
                    )
                    .expect("fpbench encode");
                let s = bu.staging().clone();
                (enc, s)
            };
            self.read(enc, &staging).await
        });
        t.elapsed().as_secs_f64() * 1e3
    }

    /// `op`: 0 mul, 1 add, 2 sub, 3 neg. Operands are raw 12-limb Montgomery
    /// words.
    pub async fn fp_op_async(&self, op: u32, a: &[u32], b: &[u32]) -> Result<Vec<u32>, GpuError> {
        let n = a.len() / 12;
        assert_eq!(a.len() % 12, 0);
        assert!(op == 3 || b.len() == a.len());
        let _submission = self.submission.lock().await;
        let (enc, staging) = {
            let mut bu = self.bufs.lock().unwrap();
            let enc = bu.encode_harness(
                &self.gpu,
                self.config(),
                K::Fpop,
                op,
                0,
                n as u64,
                n as u32,
                a,
                if op == 3 { a } else { b },
                &[],
                n * 12,
            )?;
            let s = bu.staging().clone();
            (enc, s)
        };
        self.read(enc, &staging).await
    }

    /// `op`: 0 add(P,Q), 1 dbl(P), 2 add_affine(P, A).
    pub async fn p1_op_async(
        &self,
        op: u32,
        p: &[u32],
        q: &[u32],
        a: &[u32],
    ) -> Result<Vec<u32>, GpuError> {
        let n = p.len() / 36;
        assert_eq!(p.len() % 36, 0);
        let _submission = self.submission.lock().await;
        let (enc, staging) = {
            let mut bu = self.bufs.lock().unwrap();
            let enc = bu.encode_harness(
                &self.gpu,
                self.config(),
                K::P1op,
                op,
                0,
                n as u64,
                n as u32,
                &[],
                p,
                if op == 2 { a } else { q },
                n * 36,
            )?;
            let s = bu.staging().clone();
            (enc, s)
        };
        self.read(enc, &staging).await
    }

    /// `(|d| << 1) | sign` for every `(point, window)`, laid out window-major.
    pub async fn digits_async(&self, scalars: &[Fq]) -> Result<Vec<u32>, GpuError> {
        let n = scalars.len();
        let nw = self.config().nwindows() as usize;
        let sc = scalars_as_u32(scalars);
        let _submission = self.submission.lock().await;
        let (enc, staging) = {
            let mut bu = self.bufs.lock().unwrap();
            let enc = bu.encode_harness(
                &self.gpu,
                self.config(),
                K::Digit,
                0,
                0,
                // One invocation per (point, window) pair, and `Params.n` is the
                // POINT count. These are different numbers and used not to be.
                (n * nw) as u64,
                n as u32,
                &sc,
                &[],
                &[],
                n * nw,
            )?;
            let s = bu.staging().clone();
            (enc, s)
        };
        self.read(enc, &staging).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn fp_op(&self, op: u32, a: &[u32], b: &[u32]) -> Result<Vec<u32>, GpuError> {
        pollster::block_on(self.fp_op_async(op, a, b))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn p1_op(&self, op: u32, p: &[u32], q: &[u32], a: &[u32]) -> Result<Vec<u32>, GpuError> {
        pollster::block_on(self.p1_op_async(op, p, q, a))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn digits(&self, scalars: &[Fq]) -> Result<Vec<u32>, GpuError> {
        pollster::block_on(self.digits_async(scalars))
    }

    /// One in-memory transform on the device: `data` is `n` elements of 8
    /// Montgomery words (`midnight_curves::Fq`'s bytes), `omega` one such
    /// element, the result `n` elements in natural order — what
    /// `pnp_domain::fft(data, omega, log_n)` computes, byte for byte
    /// (`tests/ntt.rs`) — of the input multiplied first by its `twist`,
    /// `c · r^i` on element `i` ([`ntt::NttTwist`]), when there is one.
    /// One submission; the twiddle table for (omega, n) is built on the
    /// first call and kept.
    pub async fn ntt_words_async(
        &self,
        data: &[u32],
        omega: &[u32; 8],
        twist: Option<ntt::NttTwist<'_>>,
    ) -> Result<Vec<u32>, GpuError> {
        let mut out = Vec::new();
        self.ntt_with_async(
            data.len(),
            omega,
            twist,
            |view| view.copy_from_slice(gpu::bytes_of_u32(data)),
            |src| out = gpu::u32_of_bytes(src),
        )
        .await?;
        Ok(out)
    }

    /// One transform of `words / 8` elements the host supplies through
    /// `fill` (their bytes, into the device's write-only staging view) and
    /// takes back through `take` (the mapped result's bytes): the browser
    /// agent's door, which copies straight between the ring and the device
    /// with no `Vec` between — [`ntt_words_async`](Self::ntt_words_async) is
    /// this with slices on both ends.
    pub async fn ntt_with_async(
        &self,
        words: usize,
        omega: &[u32; 8],
        twist: Option<ntt::NttTwist<'_>>,
        fill: impl FnOnce(&mut wgpu::QueueWriteBufferView),
        take: impl FnOnce(&[u8]),
    ) -> Result<(), GpuError> {
        let (mut fill, mut take) = (Some(fill), Some(take));
        self.ntt_cols_with_async(
            words,
            1,
            omega,
            twist,
            |_, view| (fill.take().expect("one column, one fill"))(view),
            |_, src| (take.take().expect("one column, one take"))(src),
        )
        .await
    }

    /// `cols` transforms in one request (`OP_NTT_MANY`): `words / 8 / cols`
    /// elements a column, the columns one after the other, every column on
    /// the same root, of the same size and with the same input twist — the
    /// columns of one class list. Each column comes out as
    /// [`ntt_with_async`](Self::ntt_with_async) would give it alone; `cols
    /// = 1` is that call.
    ///
    /// The device's own limits decide how many columns go in one
    /// submission ([`ntt_cols_per_submission`](Self::ntt_cols_per_submission)):
    /// past the binding size, or past the memory budget with what the
    /// device already holds, the request runs as several submissions of
    /// fewer columns, one after the other under the submission lock, and
    /// the caller still sees one request. `fill(cols, view)` writes the
    /// bytes of columns `cols` into a submission's staging view, and
    /// `take(cols, src)` is handed their result, once each per submission
    /// and in column order.
    pub async fn ntt_cols_with_async(
        &self,
        words: usize,
        cols: usize,
        omega: &[u32; 8],
        twist: Option<ntt::NttTwist<'_>>,
        mut fill: impl FnMut(std::ops::Range<usize>, &mut wgpu::QueueWriteBufferView),
        mut take: impl FnMut(std::ops::Range<usize>, &[u8]),
    ) -> Result<(), GpuError> {
        if cols == 0 || !words.is_multiple_of(8 * cols) {
            return Err(GpuError::Unsupported(format!(
                "ntt: {words} words are not {cols} columns of whole elements"
            )));
        }
        let col_words = words / cols;
        let submission = self.submission.lock().await;
        if self.is_dead() {
            return Err(GpuError::Lost("device retired".into()));
        }
        // The kept twiddle tables' room: a sixteenth of the device budget —
        // 6 MiB of the browser profile's 96, every table of a proof at the
        // product's sizes (0.5 MiB at 2^15 rows) and one table, as before,
        // from 2^19 rows up. Read before the transform's own lock is taken.
        let twiddle_room = self.bufs.lock().unwrap().memory_budget / 16;
        // One column is the single transform's request: nothing is
        // reckoned for it, as before.
        let per = if cols == 1 {
            1
        } else {
            self.ntt_cols_per_submission(col_words * 4, cols)
        };
        let mut start = 0;
        while start < cols {
            let end = (start + per).min(cols);
            let (enc, staging) = {
                let mut guard = self.ntt.lock().expect("webgpu ntt poisoned");
                let mul = self.ntt_mul();
                let ntt = guard.get_or_insert_with(|| ntt::Ntt::new(&self.gpu, mul));
                ntt.set_twiddle_room(
                    self.ntt_tw_tables.load(Ordering::Relaxed) as usize,
                    twiddle_room,
                );
                let enc = ntt.encode_with(
                    &self.gpu,
                    (end - start) * col_words,
                    end - start,
                    omega,
                    twist,
                    |view| fill(start..end, view),
                )?;
                (enc, ntt.staging().clone())
            };
            let mut pending = PendingReadback {
                dead: &self.dead,
                complete: false,
            };
            self.read_with(enc, &staging, |src| take(start..end, src))
                .await?;
            pending.complete = true;
            self.submissions.fetch_add(1, Ordering::Relaxed);
            start = end;
        }
        drop(submission);
        Ok(())
    }

    /// How many columns of `col_bytes` one submission of a `cols`-column
    /// transform carries: the most (up to `cols`, at least 1) whose
    /// elements, as the transform's `data` and `staging` buffers allocate
    /// them ([`gpu::grow_to`]), stay within the device's storage binding
    /// and buffer limits, and whose growth of those two buffers and upload
    /// copy (the queue's, until the submission finishes), on top of
    /// everything the device already holds ([`device_bytes_all`](Self::device_bytes_all):
    /// the MSM's buffers, the transform's own, the window's), stay within
    /// the memory budget — not counted: a twiddle table made new for the
    /// request (16 bytes an element of a column) and the twist's tables,
    /// kilobytes. At least one column whatever the budget says: a
    /// single transform is not held to the budget today, and a request of
    /// several must never fail where as many single ones would succeed.
    /// The numbers are the device's own; nothing here is tuned.
    pub fn ntt_cols_per_submission(&self, col_bytes: usize, cols: usize) -> usize {
        let info = self.gpu.info();
        let limit = info
            .max_storage_buffer_binding_size
            .min(info.max_buffer_size);
        let col_bytes = col_bytes as u64;
        let fits_binding =
            |k: usize| gpu::grow_to(k as u64 * col_bytes).is_some_and(|b| b <= limit);
        let budget = self.bufs.lock().unwrap().memory_budget;
        let held = self.device_bytes_all();
        let ntt = self.ntt.lock().expect("webgpu ntt poisoned");
        let fits_budget = |k: usize| {
            let grows = match ntt.as_ref() {
                Some(t) => t.growth_for(k as u64 * col_bytes),
                None => {
                    gpu::grow_to(k as u64 * col_bytes).map_or(u64::MAX, |b| b.saturating_mul(2))
                }
            };
            // The queue's copy of the columns it is handed, held until the
            // submission finishes: charged as the MSM's preflight charges
            // its uploads (`Buffers::preflight`).
            let upload = k as u64 * col_bytes;
            held.checked_add(grows)
                .and_then(|peak| peak.checked_add(upload))
                .is_some_and(|peak| peak <= budget)
        };
        let mut k = cols;
        while k > 1 && !(fits_binding(k) && fits_budget(k)) {
            k -= 1;
        }
        k.max(1)
    }

    /// Every byte this backend holds on the device: the MSM's buffers
    /// ([`device_bytes`](Self::device_bytes), which is those alone), the
    /// transform's ([`ntt_resident_bytes`](Self::ntt_resident_bytes)) and
    /// the window's ([`window_resident_bytes`](Self::window_resident_bytes)).
    /// What a batch of transforms is split against.
    pub fn device_bytes_all(&self) -> u64 {
        self.device_bytes() + self.ntt_resident_bytes() + self.window_resident_bytes()
    }

    /// [`ntt_cols_with_async`](Self::ntt_cols_with_async) over slices:
    /// `data` is `cols` columns one after the other, the result the same.
    pub async fn ntt_cols_words_async(
        &self,
        data: &[u32],
        cols: usize,
        omega: &[u32; 8],
        twist: Option<ntt::NttTwist<'_>>,
    ) -> Result<Vec<u32>, GpuError> {
        let col_words = data.len().checked_div(cols).unwrap_or(0);
        let mut out = vec![0u32; data.len()];
        self.ntt_cols_with_async(
            data.len(),
            cols,
            omega,
            twist,
            |c, view| {
                view.copy_from_slice(gpu::bytes_of_u32(
                    &data[c.start * col_words..c.end * col_words],
                ))
            },
            |c, src| {
                out[c.start * col_words..c.end * col_words].copy_from_slice(&gpu::u32_of_bytes(src))
            },
        )
        .await?;
        Ok(out)
    }

    /// [`ntt_cols_words_async`](Self::ntt_cols_words_async), blocking.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn ntt_cols_words(
        &self,
        data: &[u32],
        cols: usize,
        omega: &[u32; 8],
        twist: Option<ntt::NttTwist<'_>>,
    ) -> Result<Vec<u32>, GpuError> {
        pollster::block_on(self.ntt_cols_words_async(data, cols, omega, twist))
    }

    /// The multiplier the transform is spelled with.
    pub fn ntt_mul(&self) -> shaders::NttMul {
        match self.ntt_mul.load(Ordering::Relaxed) {
            0 => shaders::NttMul::Cios16,
            _ => shaders::NttMul::Comba13,
        }
    }

    /// Spell the transform's multiplier `m` from the next transform on (the
    /// built pipelines and buffers go; the A/B switch of `tests/ntt.rs`).
    pub fn ntt_set_mul(&self, m: shaders::NttMul) {
        self.ntt_mul.store(m as u8, Ordering::Relaxed);
        *self.ntt.lock().expect("webgpu ntt poisoned") = None;
    }

    /// [`ntt_words_async`](Self::ntt_words_async), blocking: the native
    /// tests' and benches' door.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn ntt_words(
        &self,
        data: &[u32],
        omega: &[u32; 8],
        twist: Option<ntt::NttTwist<'_>>,
    ) -> Result<Vec<u32>, GpuError> {
        pollster::block_on(self.ntt_words_async(data, omega, twist))
    }

    /// Keep `tables` twiddle tables (at least 1: the table of the transform
    /// before and no other, the default) from the next transform on, within
    /// a sixteenth of the device budget. The elements are the same whatever
    /// is kept: a table is a function of its root and size.
    pub fn ntt_set_twiddle_tables(&self, tables: u32) {
        self.ntt_tw_tables.store(tables.max(1), Ordering::Relaxed);
    }

    /// `(twiddle tables built, microseconds building and uploading them)`
    /// since the transform's pipelines were built: how often a transform
    /// met a root or a size the kept tables did not have, and what that
    /// cost this thread.
    pub fn ntt_twiddle_stats(&self) -> (u64, u64) {
        self.ntt
            .lock()
            .expect("webgpu ntt poisoned")
            .as_ref()
            .map_or((0, 0), |n| n.twiddle_stats())
    }

    /// The transform's device bytes, for a host's accounting.
    pub fn ntt_resident_bytes(&self) -> u64 {
        self.ntt
            .lock()
            .expect("webgpu ntt poisoned")
            .as_ref()
            .map_or(0, |n| n.resident_bytes())
    }

    /// Free the transform's buffers (the pipelines stay).
    pub fn ntt_trim(&self) {
        if let Some(n) = self.ntt.lock().expect("webgpu ntt poisoned").as_mut() {
            n.trim();
        }
    }

    /// One numerator window on the device (`window`): the program `prog`
    /// (ops then rotations) with constants `consts` over bands and locals
    /// the host supplies through `fill_bands` and `fill_locals` (their
    /// bytes, into the device's staging views), the window's `rows` output
    /// elements handed to `take` — the browser agent's door, which copies
    /// straight between the ring and the device. One submission:
    /// [`window_submit_async`](Self::window_submit_async) then
    /// [`window_finish_async`](Self::window_finish_async).
    pub async fn window_with_async(
        &self,
        shape: &window::WindowShape,
        prog: &[u32],
        consts: &[u32],
        fill_bands: impl FnOnce(&mut wgpu::QueueWriteBufferView),
        fill_locals: impl FnOnce(&mut wgpu::QueueWriteBufferView),
        take: impl FnOnce(&[u8]),
    ) -> Result<WindowPhases, GpuError> {
        let ticket = self
            .window_submit_async(shape, prog, consts, fill_bands, fill_locals)
            .await?;
        self.window_finish_async(ticket, take).await
    }

    /// The first half of a window: the uploads, the dispatch and the
    /// readback request go to the queue, and the call returns with the
    /// readback in flight — so the next piece's can go up while the device
    /// works on this one (the agent's pipeline: the readback wait was 69 % of a
    /// window request at k=22 in Chrome, with the agent's thread idle). The
    /// submission lock is held for the encode and the submit only. Up to
    /// [`window::WINDOW_SLOTS`] pieces may be in flight; a further one is
    /// refused until a ticket is finished.
    pub async fn window_submit_async(
        &self,
        shape: &window::WindowShape,
        prog: &[u32],
        consts: &[u32],
        fill_bands: impl FnOnce(&mut wgpu::QueueWriteBufferView),
        fill_locals: impl FnOnce(&mut wgpu::QueueWriteBufferView),
    ) -> Result<WindowTicket, GpuError> {
        let submission = self.submission.lock().await;
        if self.is_dead() {
            return Err(GpuError::Lost("device retired".into()));
        }
        let t = Timer::start();
        let (enc, staging, slot) = {
            let mut guard = self.window.lock().expect("webgpu window poisoned");
            let w = guard.get_or_insert_with(|| window::Window::new(&self.gpu));
            let (enc, slot) =
                w.encode_with(&self.gpu, shape, prog, consts, fill_bands, fill_locals)?;
            (enc, w.staging(slot).clone(), slot)
        };
        let encode_ms = t.ms();
        let readback = gpu::submit_and_map(&self.gpu, enc, &staging);
        self.submissions.fetch_add(1, Ordering::Relaxed);
        drop(submission);
        Ok(WindowTicket {
            slot,
            readback,
            encode_ms,
        })
    }

    /// The second half: wait for the ticket's readback and hand the
    /// window's output to `take`. Tickets finish in the order they were
    /// submitted when more than one is in flight (the readbacks complete
    /// in queue order; the agent keeps that order on the ring).
    pub async fn window_finish_async(
        &self,
        ticket: WindowTicket,
        take: impl FnOnce(&[u8]),
    ) -> Result<WindowPhases, GpuError> {
        let WindowTicket {
            slot,
            readback,
            encode_ms,
        } = ticket;
        let mut pending = PendingReadback {
            dead: &self.dead,
            complete: false,
        };
        let take_ms = std::cell::Cell::new(0.0f64);
        let read = readback
            .finish(&self.gpu, |src| {
                let t = Timer::start();
                take(src);
                take_ms.set(t.ms());
            })
            .await;
        if let Some(w) = self.window.lock().expect("webgpu window poisoned").as_mut() {
            w.release(slot);
        }
        let read = read?;
        pending.complete = true;
        // Submit + the device's wait + the take: the piece's own time, not
        // the time it sat behind the piece before it in the finish queue.
        Ok(WindowPhases {
            encode_ms,
            submit_read_ms: read.submit_ms + read.wait_ms + take_ms.get(),
            wait_ms: read.wait_ms,
        })
    }

    /// Whether a window of this shape fits the device (the register file,
    /// the rotation slots, the binding limit) — without building anything.
    pub fn window_fits(&self, shape: &window::WindowShape) -> bool {
        window::Window::check(&self.gpu, shape).is_ok()
    }

    /// [`window_with_async`](Self::window_with_async) over slices, blocking:
    /// the native test's and bench's door. `bands` is `shape.band_words()`
    /// words, `locals` `shape.local_words()`; the result `shape.out_words()`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn window_words(
        &self,
        shape: &window::WindowShape,
        prog: &[u32],
        consts: &[u32],
        bands: &[u32],
        locals: &[u32],
    ) -> Result<Vec<u32>, GpuError> {
        if bands.len() != shape.band_words() || locals.len() != shape.local_words() {
            return Err(GpuError::Unsupported(
                "window: the bands or the locals are not the shape's size".into(),
            ));
        }
        let mut out = Vec::new();
        pollster::block_on(self.window_with_async(
            shape,
            prog,
            consts,
            |v| v.copy_from_slice(gpu::bytes_of_u32(bands)),
            |v| v.copy_from_slice(gpu::bytes_of_u32(locals)),
            |src| out = gpu::u32_of_bytes(src),
        ))?;
        Ok(out)
    }

    /// The window's device bytes, for a host's accounting.
    pub fn window_resident_bytes(&self) -> u64 {
        self.window
            .lock()
            .expect("webgpu window poisoned")
            .as_ref()
            .map_or(0, |w| w.resident_bytes())
    }

    /// Free the window's buffers (the pipeline stays).
    pub fn window_trim(&self) {
        if let Some(w) = self.window.lock().expect("webgpu window poisoned").as_mut() {
            w.trim();
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl MsmBackend for WebgpuBackend {
    /// A fused batch is one pass over one table; jobs over different bases
    /// are answered one by one.
    fn batches_distinct_bases(&self) -> bool {
        false
    }

    /// Not measured on a WebGPU device; see the Metal sibling.
    fn fuses_batches(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "webgpu-sorted-bucket"
    }

    /// Several independent MSMs over one shared base set, fused.
    ///
    /// Same mechanism as the Vulkan sibling: the bucket index gains a job
    /// stride so B MSMs share one sort, one prefix scan and one accumulate
    /// pass. The seam's default maps `msm_g1` over the jobs, which is correct
    /// and pays one pipeline latency per job — and a single small MSM cannot
    /// fill this device, so B of them queued is B times not filling it.
    ///
    /// Falls back to that default whenever the shape does not fuse: differing
    /// lengths, differing base sets, or a fused working set past what the
    /// device will bind. Memory is the binding constraint on a phone and the
    /// fused set is B times one, so a refusal means "slower", never "fails".
    fn msm_g1_many(&self, jobs: &[pnp_accel::MsmJob<'_>]) -> Vec<G1Projective> {
        let serial = || {
            jobs.iter()
                .map(|j| self.msm_g1(j.scalars, j.bases))
                .collect()
        };
        let Some(first) = jobs.first() else {
            return Vec::new();
        };
        if jobs.len() < 2 || self.dead.load(Ordering::Relaxed) {
            return serial();
        }
        let n = first.bases.len();
        // Literally the same slice, not the same contents: comparing contents
        // would cost more than the fusion saves, and the caller this exists for
        // — a prover committing several polynomials against one SRS — passes
        // the same slice by construction.
        let same = jobs.iter().all(|j| {
            j.bases.len() == n
                && j.scalars.len() == n
                && std::ptr::eq(j.bases.as_ptr(), first.bases.as_ptr())
        });
        if !same || n < self.min_points.max(1) {
            return serial();
        }

        // Through the chunker and the cancel token, like every submission:
        // whole jobs per group as the budget admits, the token read between
        // groups.
        let per = self.chunker.lock().unwrap().next_chunk(n * jobs.len());
        let group = (per / n).clamp(1, jobs.len());
        if group < 2 {
            return serial();
        }
        let mut out = Vec::with_capacity(jobs.len());
        let mut subs = 0u32;
        for chunk in jobs.chunks(group) {
            if self.dead.load(Ordering::Relaxed) || self.cancelled() {
                out.extend(chunk.iter().map(|j| self.msm_g1(j.scalars, j.bases)));
                continue;
            }
            let mut cat: Vec<Fq> = Vec::with_capacity(n * chunk.len());
            for j in chunk {
                cat.extend_from_slice(j.scalars);
            }
            let t = Timer::start();
            match pollster::block_on(self.one_submission_async(&cat, first.bases, chunk.len())) {
                Ok(v) if v.len() == chunk.len() => {
                    let ms = t.ms();
                    if ms.is_finite() && ms > 0.0 {
                        self.chunker.lock().unwrap().observe(
                            n * chunk.len(),
                            std::time::Duration::from_secs_f64(ms / 1e3),
                        );
                    }
                    // One job is one MSM, however many share a submission:
                    // `call_counts` is what the proof gates read to know the
                    // kernels did the work, and a fused group left uncounted
                    // showed a k=13 proof as 18 GPU calls where it made 22.
                    self.gpu_calls.fetch_add(chunk.len(), Ordering::Relaxed);
                    out.extend(v);
                    subs += 1;
                }
                _ => out.extend(chunk.iter().map(|j| self.msm_g1(j.scalars, j.bases))),
            }
        }
        self.last.lock().unwrap().submissions = subs;
        out
    }

    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
        // A lost device stays lost. Retrying it is not merely futile: every
        // attempt records a submission and then blocks for the full timeout, so
        // a prover that kept trying would turn one device loss into five seconds
        // per MSM for the rest of the process.
        if self.dead.load(Ordering::Relaxed) || scalars.len() < self.min_points {
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
            return self.fallback.msm_g1(scalars, bases);
        }
        match self.try_msm(scalars, bases) {
            Ok(p) => {
                self.gpu_calls.fetch_add(1, Ordering::Relaxed);
                p
            }
            // A cancel is a yield, not an abort: the trait has no error channel
            // and a proof that cannot finish is worse than one that finishes on
            // the CPU. See the crate docs.
            Err(GpuError::Cancelled { .. }) => {
                self.cancelled_calls.fetch_add(1, Ordering::Relaxed);
                self.fallback.msm_g1(scalars, bases)
            }
            // A device loss is the one GPU failure that actually happens in the
            // field — a watchdog kill, a driver reset, a browser tab backgrounded
            // mid-submission. Finish on the CPU, and make it *observable*
            // through `call_counts` rather than silent.
            Err(e @ (GpuError::Lost(_) | GpuError::Timeout { .. })) => {
                let mut c = self.chunker.lock().unwrap();
                let failed_at = c.next_chunk(scalars.len());
                c.back_off(failed_at);
                drop(c);
                self.dead.store(true, Ordering::Relaxed);
                self.recovered_calls.fetch_add(1, Ordering::Relaxed);
                log_error(&format!("webgpu device lost, falling back to blst: {e}"));
                self.fallback.msm_g1(scalars, bases)
            }
            Err(e) => panic!("webgpu msm: {e}"),
        }
    }
}

// ---------------------------------------------------------------- conversions

/// `G1Affine` as raw 32-bit limbs, with no copy.
///
/// `G1Affine` is `#[repr(transparent)]` over `blst_p1_affine`: two base-field
/// elements in Montgomery form, little-endian 64-bit limbs — the same bytes as
/// little-endian 32-bit limbs, which is exactly what the shader reads before it
/// splits them into 16-bit limbs in register.
pub fn bases_as_u32(bases: &[G1Affine]) -> &[u32] {
    pnp_accel::words::base_words(bases)
}

/// # Safety
/// `raw` must be a whole number of `blst_p1`-shaped points written by a kernel.
pub unsafe fn u32_to_proj(raw: &[u32]) -> Vec<G1Projective> {
    const _: () = assert!(std::mem::size_of::<G1Projective>() == 144);
    assert_eq!(raw.len() % 36, 0);
    std::slice::from_raw_parts(raw.as_ptr() as *const G1Projective, raw.len() / 36).to_vec()
}

pub fn proj_as_u32(p: &[G1Projective]) -> &[u32] {
    // SAFETY: same layout argument as `bases_as_u32`, 144 bytes as 36 u32.
    unsafe { std::slice::from_raw_parts(p.as_ptr() as *const u32, p.len() * 36) }
}

/// Canonical little-endian scalar words.
///
/// Kept as a name in this crate because the shader-facing code reads better for
/// it; the encoding itself is [`pnp_accel::words::scalar_words`], which is the
/// single definition every backend and every bridge shares.
pub fn scalars_as_u32(scalars: &[Fq]) -> Vec<u32> {
    pnp_accel::words::scalar_words(scalars)
}

// ------------------------------------------------------------ host recoding

/// The same digit recoding the shader performs, in Rust.
///
/// Exists to be differentiated against `k_digit`: a recoding that is wrong only
/// in the top window, or only for the largest scalar, produces a wrong proof
/// rather than a slow one, and the failure is silent.
pub fn host_digit(words: &[u32; 8], w: u32, wbits: u32, signed: bool) -> (u32, bool) {
    let bit_at = |i: i64| -> u32 {
        if !(0..256).contains(&i) {
            0
        } else {
            (words[(i / 32) as usize] >> (i % 32)) & 1
        }
    };
    if signed {
        let base = w as i64 * wbits as i64 - 1;
        let mut u: u64 = 0;
        for k in 0..=wbits as i64 {
            u |= (bit_at(base + k) as u64) << k;
        }
        let d = (u + (u & 1)) >> 1;
        if (u >> wbits) != 0 {
            let mag = (1u64 << wbits) - d;
            (mag as u32, mag != 0)
        } else {
            (d as u32, false)
        }
    } else {
        let base = w as i64 * wbits as i64;
        let mut v: u64 = 0;
        for k in 0..wbits as i64 {
            v |= (bit_at(base + k) as u64) << k;
        }
        (v as u32, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each chunk in flight carries its own guard: completed, the backend
    /// lives; dropped uncompleted — the next one, or both — it is retired,
    /// since the device may still write the slot it maps.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_chunk_dropped_in_flight_retires_the_backend() {
        use ff::Field;
        let build = || match pollster::block_on(WebgpuBackend::build_async(Config::default())) {
            Ok(b) => Some(b),
            Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
                eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
                None
            }
            Err(e) => panic!("a real GPU is required: {e}"),
        };
        let scalars = vec![Fq::ONE; 512];
        let bases = vec![G1Affine::from(G1Projective::generator()); 512];
        let input = MsmInput::Typed(&scalars, &bases);
        let want = CpuBackend::default().msm_g1(&scalars, &bases);
        for drop_both in [false, true] {
            let Some(gpu) = build() else { return };
            let clock = Timer::start();
            let mut prev = f64::NEG_INFINITY;
            let first = gpu
                .msm_submit(input.slice(0..256), None, 0, 0, &clock)
                .unwrap();
            let second = gpu
                .msm_submit(
                    input.slice(256..512),
                    None,
                    1,
                    first.plan.upload_bytes,
                    &clock,
                )
                .unwrap();
            if drop_both {
                drop(first);
            } else {
                let got = pollster::block_on(gpu.msm_land(first, &mut prev)).unwrap();
                assert_eq!(
                    got,
                    CpuBackend::default().msm_g1(&scalars[..256], &bases[..256])
                );
                assert!(!gpu.is_dead(), "a landed chunk retired the backend");
            }
            drop(second);
            assert!(
                gpu.is_dead(),
                "a chunk dropped in flight left the backend live"
            );
        }
        let Some(gpu) = build() else { return };
        let clock = Timer::start();
        let mut prev = f64::NEG_INFINITY;
        let first = gpu
            .msm_submit(input.slice(0..256), None, 0, 0, &clock)
            .unwrap();
        let second = gpu
            .msm_submit(
                input.slice(256..512),
                None,
                1,
                first.plan.upload_bytes,
                &clock,
            )
            .unwrap();
        let a = pollster::block_on(gpu.msm_land(first, &mut prev)).unwrap();
        let b = pollster::block_on(gpu.msm_land(second, &mut prev)).unwrap();
        assert_eq!(a + b, want);
        assert!(!gpu.is_dead());
    }

    /// The window arithmetic, without a device.
    #[test]
    fn signed_windows_cover_the_scalar() {
        for w in 2u32..=16 {
            let c = Config {
                window_bits: w,
                signed: true,
                ..Config::default()
            };
            assert!(
                c.nwindows() * w >= 256,
                "w={w}: {} windows leaves the top sign bit below bit 255",
                c.nwindows()
            );
            assert_eq!(c.nbuckets(), 1 << (w - 1));
        }
    }

    #[test]
    fn unsigned_windows_cover_the_scalar() {
        for w in 2u32..=16 {
            let c = Config {
                window_bits: w,
                signed: false,
                ..Config::default()
            };
            assert!(c.nwindows() * w >= 255);
            assert_eq!(c.nbuckets(), (1 << w) - 1);
        }
    }

    /// The exact configuration that overruns
    /// `maxComputeWorkgroupsPerDimension`.
    ///
    /// WebGPU's default limit is 65535 — the same number Vulkan mandates as a
    /// floor — and this crate exceeds it at sizes its own suite runs. This is
    /// that arithmetic, and it runs on a machine with no GPU at all, which is
    /// the point: "the grid needs folding" is a claim about integers.
    #[test]
    fn the_suites_own_sizes_exceed_the_default_workgroup_limit() {
        let webgpu_default = 65_535u64;
        let groups = |n: usize, w: u32| -> u64 {
            let c = Config {
                window_bits: w,
                signed: true,
                ..Config::default()
            };
            (n as u64 * c.nwindows() as u64).div_ceil(gpu::WG as u64)
        };
        // The benchmark's top size at the default window.
        assert!(
            groups(1 << 17, 8) > webgpu_default,
            "2^17 at w=8 is {} groups",
            groups(1 << 17, 8)
        );
        // And the differential suite's largest case at the narrowest window it
        // runs, which is what CI hits first.
        assert!(
            groups(32_768, 2) > webgpu_default,
            "32768 at w=2 is {} groups",
            groups(32_768, 2)
        );
        // Not everywhere: the production circuit's largest MSM is fine.
        assert!(groups(8_192, 8) < webgpu_default);
    }

    /// The host recoding reconstructs the scalar it was derived from.
    ///
    /// A recoding wrong only in the top window, or only for the largest scalar,
    /// produces a wrong proof rather than a slow one, and the failure is silent.
    /// The reconstruction is done in `Fq` rather than in a big-integer crate:
    /// the digits are exact as integers, so agreeing in the scalar field is
    /// implied — and it avoids taking a dependency purely to check an identity.
    #[test]
    fn the_host_recoding_reconstructs_the_scalar() {
        use ff::Field;
        use rand::SeedableRng;
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(11);
        for signed in [true, false] {
            for wbits in 2u32..=16 {
                let cfg = Config {
                    window_bits: wbits,
                    signed,
                    ..Config::default()
                };
                let nw = cfg.nwindows();
                let mut cases: Vec<Fq> = vec![Fq::ZERO, Fq::ONE, -Fq::ONE, -Fq::ONE - Fq::ONE];
                for _ in 0..16 {
                    cases.push(Fq::random(&mut rng));
                }
                for s in cases {
                    let bytes = s.to_bytes_le();
                    let mut words = [0u32; 8];
                    for (k, wd) in words.iter_mut().enumerate() {
                        *wd = u32::from_le_bytes(bytes[k * 4..k * 4 + 4].try_into().unwrap());
                    }
                    let mut acc = Fq::ZERO;
                    for i in (0..nw).rev() {
                        for _ in 0..wbits {
                            acc = acc.double();
                        }
                        let (mag, neg) = host_digit(&words, i, wbits, signed);
                        // The magnitude fits a u64 for every width this crate
                        // accepts (2^16 at the widest), so no wider type is
                        // needed to carry it.
                        let d = Fq::from(mag as u64);
                        acc += if neg { -d } else { d };
                    }
                    assert_eq!(
                        acc, s,
                        "w={wbits} signed={signed}: the digits do not add back up"
                    );
                }
            }
        }
    }

    /// Every digit magnitude fits the bucket array the config sizes.
    ///
    /// The signed recoding's |d| can be exactly 2^{w-1}, which is `nbuckets`,
    /// and the bucket index is `mag - 1` — so the largest index is
    /// `nbuckets - 1` and fits. Off by one here is an out-of-bounds atomic on a
    /// neighbouring window's bucket, which is a wrong answer and not a crash.
    #[test]
    fn no_digit_indexes_past_its_window() {
        use ff::Field;
        use rand::SeedableRng;
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(12);
        for signed in [true, false] {
            for wbits in 2u32..=13 {
                let cfg = Config {
                    window_bits: wbits,
                    signed,
                    ..Config::default()
                };
                let mut cases: Vec<Fq> = vec![Fq::ZERO, Fq::ONE, -Fq::ONE];
                for _ in 0..64 {
                    cases.push(Fq::random(&mut rng));
                }
                for s in cases {
                    let bytes = s.to_bytes_le();
                    let mut words = [0u32; 8];
                    for (k, wd) in words.iter_mut().enumerate() {
                        *wd = u32::from_le_bytes(bytes[k * 4..k * 4 + 4].try_into().unwrap());
                    }
                    for i in 0..cfg.nwindows() {
                        let (mag, _) = host_digit(&words, i, wbits, signed);
                        assert!(
                            mag <= cfg.nbuckets(),
                            "w={wbits} signed={signed} window {i}: |d|={mag} > nbuckets={}",
                            cfg.nbuckets()
                        );
                    }
                }
            }
        }
    }
}
