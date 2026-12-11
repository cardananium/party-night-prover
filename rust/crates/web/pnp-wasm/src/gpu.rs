//! The GPU, reached across an agent boundary.
//!
//! # Why this is an import and not a device handle
//!
//! `MsmBackend::msm_g1` is synchronous and the prover calls it from deep inside
//! `midnight-proofs`. WebGPU's read-back is not: `GPUBuffer.mapAsync` resolves
//! on the **calling agent's** event loop, so an agent that blocks waiting for
//! its own promise never lets it resolve. That is a deadlock, not a slow path,
//! and no amount of spinning fixes it. `pnp_webgpu::bridge` states the argument
//! in full.
//!
//! So the device lives in a second agent and this module reaches it through one
//! host call. That is the same shape `pnp_web::host` already uses for OPFS,
//! and for the same reason: `createSyncAccessHandle()` is asynchronous, only
//! its *use* is synchronous, so the host owns the async lifecycle and hands
//! back something the module can call straight.
//!
//! # What is deliberately NOT here
//!
//! **wgpu is not linked into this module, and must not be.** Compiling the
//! WebGPU backend in would put the device in the prover's own agent, which is
//! the deadlock above; it would also add megabytes to the one artefact whose
//! size is a shipping constraint. The `.wasm` that owns the device is a
//! separate module the GPU agent instantiates.
//!
//! **The ring is not here either.** `pnp_webgpu::bridge::Ring` describes a
//! `SharedArrayBuffer` protocol, and the half of it that blocks belongs on the
//! JavaScript side because JavaScript is the side that holds the buffer. This
//! module hands the host two pointers into its own linear memory and gets 36
//! words back. The extra copy that costs is one memcpy against an MSM measured
//! in hundreds of milliseconds.
//!
//! # The host contract
//!
//! ```text
//!   pnpw_gpu_msm(scalars, bases, n, out) -> i32
//!
//!     scalars   n*8  canonical little-endian words, out of Montgomery form
//!     bases     n*24 blst_p1_affine bytes
//!     out       36   words for one blst_p1, written only when 0 is returned
//! ```
//!
//! The encoding is [`pnp_accel::words`] on both sides — one definition, because
//! two definitions of it once returned a wrong proof.
//!
//! A host with no GPU agent returns [`UNAVAILABLE`] and everything still works:
//! every MSM is answered by the CPU fallback, and [`stats`] says so rather than
//! the module pretending it used a device.

use std::sync::{
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    Mutex,
};

use midnight_curves::pairing::group::Group;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{words, CpuBackend, MsmBackend, MsmBlocks, MsmManyBlocks, StreamRoute};
use pnp_prover::window::Offer;
use rayon::prelude::*;

/// No GPU agent is attached. Permanent for the life of the instance: the host
/// answers this when it was never wired, not when a request failed.
pub const UNAVAILABLE: i32 = -1;
/// This request failed; the agent is still there. Fall back and keep trying.
pub const FAILED: i32 = -2;
/// The agent did not answer in time. Treated as permanent — see [`Bridge`].
pub const TIMED_OUT: i32 = -3;
/// Another thread owns the ring. Fall back for this call without losing GPU.
pub const BUSY: i32 = -4;

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "pnpw_host")]
extern "C" {
    /// 0 on success, or one of the negative codes above.
    fn pnpw_gpu_msm(scalars: *const u32, bases: *const u32, n: u32, out: *mut u32) -> i32;
    fn pnpw_gpu_msm_many(
        scalars: *const u32,
        bases: *const u32,
        n: u32,
        jobs: u32,
        out: *mut u32,
    ) -> i32;
    fn pnpw_gpu_register(bases: *const u32, n: u32, out: *mut u32) -> i32;
    fn pnpw_gpu_registered(
        scalars: *const u32,
        id: u32,
        offset: u32,
        n: u32,
        jobs: u32,
        out: *mut u32,
    ) -> i32;
    fn pnpw_gpu_release(id: u32) -> i32;
    fn pnpw_gpu_trim() -> i32;
    /// `n` elements of 8 words at `data`, transformed in place on the root at
    /// `omega` (8 words) — after the input twist whose two tables are at
    /// `twist` (`(2^lo + 2^(log n − lo)) × 8` words, `twist_tables`) when
    /// `lo` is not 0. 0, or a code above.
    fn pnpw_gpu_ntt(data: *mut u32, n: u32, omega: *const u32, twist: *const u32, lo: u32) -> i32;
    /// `pnpw_gpu_ntt`'s request handed to the agent and NOT waited for: the
    /// elements, the root and the twist's tables are copied into the ring
    /// and the request is posted. 0 — the ring is this thread's until
    /// `pnpw_gpu_ntt_wait` — or a code above, and then nothing is in flight.
    fn pnpw_gpu_ntt_submit(
        data: *const u32,
        n: u32,
        omega: *const u32,
        twist: *const u32,
        lo: u32,
    ) -> i32;
    /// The transform in flight, written over the elements at `data` (the
    /// ones submitted) on 0; a code above leaves them as they were. Either
    /// way the ring is given back (condemned, on a timeout).
    fn pnpw_gpu_ntt_wait(data: *mut u32) -> i32;
    /// How many transforms of `n` elements one request of this host's ring
    /// carries beside their root and the twist's tables (`lo` as
    /// `pnpw_gpu_ntt`'s; 0 for none). Below 2: no batches here (an agent
    /// that does not serve them, a ring too small).
    fn pnpw_gpu_ntt_many_capacity(n: u32, lo: u32) -> u32;
    /// Open a request for `k` transforms of `n` elements each on the root
    /// at `omega` after the twist at `twist` (as `pnpw_gpu_ntt`'s): 0 — the
    /// ring is this thread's until `pnpw_gpu_ntt_many_close` — or a code
    /// above with nothing open.
    fn pnpw_gpu_ntt_many_open(k: u32, n: u32, omega: *const u32, twist: *const u32, lo: u32)
        -> i32;
    /// The `n` elements at `data` into slot `slot` of the open request.
    fn pnpw_gpu_ntt_many_put(slot: u32, data: *const u32) -> i32;
    /// The open request, every slot put, posted to the agent; then waited
    /// for: 0 with every slot transformed, or a code (the ring condemned
    /// on a timeout) with nothing in the slots to be trusted.
    fn pnpw_gpu_ntt_many_submit() -> i32;
    fn pnpw_gpu_ntt_many_wait() -> i32;
    /// Slot `slot`'s transform over the `n` elements at `data`, after a 0
    /// wait. It answers nothing: after a request that ran it is a copy and
    /// cannot fail, and outside one the host traps (a misuse, not a
    /// refusal).
    fn pnpw_gpu_ntt_many_take(slot: u32, data: *mut u32);
    /// The open request is over: the ring is given back.
    fn pnpw_gpu_ntt_many_close();
    /// One piece of a numerator window for the agent's program interpreter
    /// (`pnp_webgpu::window`), submitted: the shape (16 words, word 11 the
    /// output's place in the ring), the program, the constants, `bands`
    /// band pointers and 4 local pointers in. Returns the piece's sequence
    /// (positive) once the agent holds its inputs — the ring is free for
    /// the next piece while the device works — or a code above.
    fn pnpw_gpu_window_submit(
        shape: *const u32,
        prog: *const u32,
        consts: *const u32,
        bands: *const u32,
        locals: *const u32,
    ) -> i32;
    /// The piece's output: `rows × 8` words from `HEADER_WORDS + out_at` of
    /// the ring to `out` once the agent has landed it; `last` gives the
    /// ring back after the window's final piece. 0, or a code above; after
    /// a code the host has given the ring back itself.
    fn pnpw_gpu_window_wait(seq: i32, out_at: u32, rows: u32, out: *mut u32, last: u32) -> i32;
    /// The ring's size in words — what a window is cut into pieces by.
    fn pnpw_gpu_ring_words() -> u32;
    /// `jobs` MSMs over one base table handed to the agent and NOT waited
    /// for: `n × jobs` scalars of 8 words (job after job) and `n` bases of
    /// 24 are copied into the ring and the request is posted. 0 — the ring
    /// is this thread's until `pnpw_gpu_msm_wait` — or a code above, and
    /// then nothing is in flight.
    fn pnpw_gpu_msm_submit(scalars: *const u32, bases: *const u32, n: u32, jobs: u32) -> i32;
    /// The answers of the request in flight, 36 words a job at `out`. 0, or
    /// a code above; either way the ring is given back (condemned, on a
    /// timeout).
    fn pnpw_gpu_msm_wait(out: *mut u32) -> i32;
}

/// Off this target there is no host to import from, so the contract is
/// satisfied by the answer a host without a GPU agent gives. This is what lets
/// the fallback logic, the counters and the size threshold be unit-tested on a
/// machine that has a test runner.
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_msm(_: *const u32, _: *const u32, _: u32, _: *mut u32) -> i32 {
    UNAVAILABLE
}

#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_msm_many(_: *const u32, _: *const u32, _: u32, _: u32, _: *mut u32) -> i32 {
    UNAVAILABLE
}

#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_register(_: *const u32, _: u32, _: *mut u32) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_registered(_: *const u32, _: u32, _: u32, _: u32, _: u32, _: *mut u32) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_release(_: u32) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_trim() -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ntt(_: *mut u32, _: u32, _: *const u32, _: *const u32, _: u32) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ntt_submit(_: *const u32, _: u32, _: *const u32, _: *const u32, _: u32) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ntt_wait(_: *mut u32) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ntt_many_capacity(_: u32, _: u32) -> u32 {
    1
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ntt_many_open(_: u32, _: u32, _: *const u32, _: *const u32, _: u32) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ntt_many_put(_: u32, _: *const u32) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ntt_many_submit() -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ntt_many_wait() -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ntt_many_take(_: u32, _: *mut u32) {}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ntt_many_close() {}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_window_submit(
    _: *const u32,
    _: *const u32,
    _: *const u32,
    _: *const u32,
    _: *const u32,
) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_window_wait(_: i32, _: u32, _: u32, _: *mut u32, _: u32) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_ring_words() -> u32 {
    0
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_msm_submit(_: *const u32, _: *const u32, _: u32, _: u32) -> i32 {
    UNAVAILABLE
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn pnpw_gpu_msm_wait(_: *mut u32) -> i32 {
    UNAVAILABLE
}

/// An MSM request in two halves, so a stream can prepare its next block
/// between them: the host's (`pnpw_gpu_msm_submit` / `pnpw_gpu_msm_wait`),
/// or a test's.
pub trait Flight: Send + Sync {
    /// Hand `jobs` MSMs of `n` points over one base table to the agent:
    /// `n × jobs` scalars (8 words each, job after job) and `n` bases (24
    /// each). 0, or a code; on a code nothing is in flight.
    fn submit(&self, scalars: &[u32], bases: &[u32], n: usize, jobs: usize) -> i32;
    /// The answers of the request in flight into `out`, which is 36 words
    /// for every job it carries. 0, or a code.
    fn wait(&self, out: &mut [u32]) -> i32;
}

/// The host imports.
struct HostFlight;

impl Flight for HostFlight {
    fn submit(&self, scalars: &[u32], bases: &[u32], n: usize, jobs: usize) -> i32 {
        debug_assert_eq!(
            (scalars.len(), bases.len()),
            (n * jobs * words::SCALAR_WORDS, n * words::BASE_WORDS)
        );
        // SAFETY: two slices of the lengths the import's contract names; the
        // host copies them before it returns.
        unsafe { pnpw_gpu_msm_submit(scalars.as_ptr(), bases.as_ptr(), n as u32, jobs as u32) }
    }
    fn wait(&self, out: &mut [u32]) -> i32 {
        // SAFETY: 36 words a job of the request in flight (the trait's
        // contract), this frame's, written only when 0 is returned.
        unsafe { pnpw_gpu_msm_wait(out.as_mut_ptr()) }
    }
}

/// A transform request (`pnpw_gpu_ntt`, the same contract): the host's
/// import, or a test's stand-in for it ([`Bridge::probe_ntt`]'s tests).
trait NttHost: Send + Sync {
    unsafe fn ntt(
        &self,
        data: *mut u32,
        n: u32,
        omega: *const u32,
        twist: *const u32,
        lo: u32,
    ) -> i32;
}

/// The host import.
struct HostNtt;

impl NttHost for HostNtt {
    unsafe fn ntt(
        &self,
        data: *mut u32,
        n: u32,
        omega: *const u32,
        twist: *const u32,
        lo: u32,
    ) -> i32 {
        // SAFETY: the caller's, which is the import's contract.
        unsafe { pnpw_gpu_ntt(data, n, omega, twist, lo) }
    }
}

/// A numerator window's two imports and the ring's size (the host's
/// `pnpw_gpu_window_submit` / `pnpw_gpu_window_wait` / `pnpw_gpu_ring_words`,
/// or a test's): the contract is the imports'.
pub trait WindowHost: Send + Sync {
    /// One piece submitted: its sequence (positive) once the agent holds
    /// its inputs, or a code.
    fn submit(
        &self,
        shape: *const u32,
        prog: *const u32,
        consts: *const u32,
        bands: *const u32,
        locals: *const u32,
    ) -> i32;
    /// The piece `seq`'s `rows × 8` words to `out`; `last` gives the ring
    /// back. 0, or a code (and the host has given the ring back).
    fn wait(&self, seq: i32, out_at: u32, rows: u32, out: *mut u32, last: u32) -> i32;
    /// The ring's size in words.
    fn ring_words(&self) -> usize;
}

/// The host imports.
struct HostWindow;

impl WindowHost for HostWindow {
    fn submit(
        &self,
        shape: *const u32,
        prog: *const u32,
        consts: *const u32,
        bands: *const u32,
        locals: *const u32,
    ) -> i32 {
        // SAFETY: the import's contract, which `Bridge::window` keeps.
        unsafe { pnpw_gpu_window_submit(shape, prog, consts, bands, locals) }
    }
    fn wait(&self, seq: i32, out_at: u32, rows: u32, out: *mut u32, last: u32) -> i32 {
        // SAFETY: as above; `out` names `rows` elements of the window's output.
        unsafe { pnpw_gpu_window_wait(seq, out_at, rows, out, last) }
    }
    fn ring_words(&self) -> usize {
        // SAFETY: no arguments.
        unsafe { pnpw_gpu_ring_words() as usize }
    }
}

/// A window whose last pieces were left with the agent
/// ([`Offer::Left`](pnp_prover::window::Offer)): the pieces still to land,
/// `(seq, out slot, rows, row offset)` in submission order; where the
/// window's rows go; whether it is its class's last (`start + rows == n`);
/// the thread that left it (its imports hold the ring's lock); and, once
/// another request landed it first, whether it landed.
struct LeftWindow {
    pieces: Vec<(i32, u32, usize, usize)>,
    out: usize,
    last_of_class: bool,
    thread: usize,
    landed: Option<bool>,
}

thread_local! {
    /// A byte whose address names the thread ([`LeftWindow::thread`]).
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static THREAD_MARK: u8 = const { 0 };
}

fn this_thread() -> usize {
    THREAD_MARK.with(|m| m as *const u8 as usize)
}

/// Bytes of bands one window piece may carry: under Chrome's default
/// `maxStorageBufferBindingSize` (128 MiB) with room for the piece's
/// locals and output beside it in the ring.
const WINDOW_BANDS_CAP_BYTES: usize = 96 << 20;
/// The window request's shape words (`pnp_webgpu::window::WindowShape::WORDS`).
const WINDOW_SHAPE_WORDS: usize = 16;
/// The ring's header (`pnp_webgpu::bridge::HEADER_WORDS`, `pnp-ring.mjs`;
/// pnp-wasm does not depend on the device crate, so the number is transcribed):
/// a window request's shape starts there.
const RING_HEADER_WORDS: usize = 12;
/// Output slots a window keeps in the ring (protocol v3): the piece in
/// flight writes one while the next piece's inputs go up beside it.
const WINDOW_OUT_SLOTS: usize = 2;

struct CachedBases {
    address: usize,
    words: Vec<u32>,
    id: u32,
}

/// A K-column stream's request in flight (`msm_g1_many_blocks`): where its
/// block was read from, the columns it carries, and whether it is the
/// block's last request.
struct ManyFlight {
    from: u64,
    jobs: Vec<usize>,
    last: bool,
}

/// The block whose requests are landing: its columns' sums so far, and the
/// jobs and requests that made them and the jobs blst answered beside them
/// — added to `acc` and counted only once the block's last request has
/// landed, so a block refused halfway is recomputed whole and nothing is
/// counted twice.
struct ManyBlock {
    part: Vec<G1Projective>,
    jobs: u32,
    requests: u32,
    cpu: u32,
}

/// A job with a term to compute: not empty, not all zeros.
fn live_job(j: &pnp_accel::MsmJob<'_>) -> bool {
    !j.scalars.is_empty() && pnp_accel::count_zero_scalars(j.scalars) < j.scalars.len()
}

/// A backend that answers through the host's GPU agent, and through blst when
/// it cannot.
pub struct Bridge {
    /// The agent and the CPU on one MSM at once ([`Bridge::set_split`]);
    /// unset, the agent has every MSM it takes whole.
    split: std::sync::OnceLock<pnp_accel::split::Rates>,
    batch_limit: AtomicU32,
    cache_limit: AtomicU32,
    bases: Mutex<Vec<CachedBases>>,
    fallback: CpuBackend,
    /// Below this, the CPU wins outright and the round trip is pure loss. The
    /// crossover is a property of the device, so the host sets it from what it
    /// measured rather than this module guessing.
    min_points: usize,
    /// A lost agent stays lost. Retrying it is not merely futile: every attempt
    /// pays the full timeout, so a prover that kept trying would turn one loss
    /// into seconds per MSM for the rest of the page's life. `pnp-webgpu`'s own
    /// backend reasons the same way about a lost device.
    dead: AtomicBool,
    gpu_calls: AtomicU32,
    cpu_calls: AtomicU32,
    busy_calls: AtomicU32,
    /// Streams (`msm_g1_blocks`) routed to the agent at their start, the
    /// blocks of those the agent answered, and streams the CPU took whole —
    /// see [`Bridge::stream_stats`].
    streams_gpu: AtomicU32,
    stream_blocks_gpu: AtomicU32,
    streams_cpu: AtomicU32,
    /// Transforms the agent took, and ones it declined (the CPU did them).
    ntt_gpu: AtomicU32,
    ntt_cpu: AtomicU32,
    /// Where a transform request goes ([`Bridge::ntt`]).
    ntt_host: Box<dyn NttHost>,
    /// How a transform is left with the agent while its neighbours are
    /// read and written (`pnp_domain::device::Flight`), the transforms that
    /// landed from it (each also counted in `ntt_gpu`), and the twist
    /// tables last made for it — one entry, kept so a list's transforms on
    /// one twist share them and the next block's are made before the one
    /// in flight lands; `trim` drops it.
    ntt_flight: Box<dyn NttFlight>,
    ntt_flown: AtomicU32,
    ntt_twist: Mutex<Option<std::sync::Arc<TwistTables>>>,
    /// Whether a list's transforms may go to the agent several a request
    /// ([`Bridge::set_ntt_many`]; off until a host says so), the slots of
    /// the request open now (0: none), and what became of the requests:
    /// the ones that ran, the transforms they carried (each also counted
    /// in `ntt_gpu` and `ntt_flown`), and the ones refused at the open, at
    /// a put or at the run (their transforms then went one a request).
    ntt_many: AtomicBool,
    ntt_batch_slots: AtomicU32,
    ntt_batches: AtomicU32,
    ntt_batch_cols: AtomicU32,
    ntt_batches_refused: AtomicU32,
    win_gpu: AtomicU32,
    win_cpu: AtomicU32,
    /// Time the requests' scalars took to become canonical words, and time
    /// the streams' sources took to produce the blocks the agent was sent
    /// (the scalars' read, the zero scan, the bases' read and decode), µs —
    /// see [`Bridge::prep_ms`].
    words_us: AtomicU64,
    blocks_us: AtomicU64,
    /// How a stream leaves a block with the agent (`msm_g1_blocks`).
    flight: Box<dyn Flight>,
    /// Requests of streams that were left in flight while the next one was
    /// prepared.
    flown: AtomicU32,
    /// How a window reaches the agent.
    window_host: Box<dyn WindowHost>,
    /// The window left with the agent, until it is collected.
    left: Mutex<Option<LeftWindow>>,
    /// Windows left that another request landed before the window loop
    /// collected them — a class's last, and one inside the window loop —
    /// and requests refused because another thread had left a window — see
    /// [`Bridge::land_left_window`].
    win_drained: AtomicU32,
    win_drained_mid: AtomicU32,
    win_cross: AtomicU32,
}

/// What [`Bridge::probe`] measured: one MSM of `n` points, the agent's wall
/// time and the pool's (ms, the faster of two each), whether the agent
/// answered at all, and whether its answer was the pool's.
#[derive(Debug, Clone, Copy)]
pub struct Probe {
    pub n: usize,
    pub gpu_ms: f64,
    pub cpu_ms: f64,
    pub answered: bool,
    pub agrees: bool,
}

/// What [`Bridge::probe_ntt`] measured: a transform of `n` elements, each
/// side in two blocks of `kept + 1` runs back to back. Every block's first
/// run is set apart (`*_first_ms`, ms, one a block in the order run), the
/// other `2 · kept` a side are its samples (`*_runs`, ms, in the order run)
/// and `gpu_ms` / `cpu_ms` their means. `answered`: the agent took every
/// request; `agrees`: every answer of it was the pool's. Unanswered, the
/// runs are empty and the means 0. `batch`: the transforms a device request
/// of the probe carried — 1 for [`Bridge::probe_ntt`]; for
/// [`Bridge::probe_ntt_many`] a list's batch, a device run then being one
/// request and its time the request's divided by them.
#[derive(Debug, Clone)]
pub struct NttProbe {
    pub n: usize,
    pub kept: usize,
    pub batch: usize,
    pub gpu_ms: f64,
    pub cpu_ms: f64,
    pub gpu_runs: Vec<f64>,
    pub cpu_runs: Vec<f64>,
    pub gpu_first_ms: Vec<f64>,
    pub cpu_first_ms: Vec<f64>,
    pub answered: bool,
    pub agrees: bool,
}

impl NttProbe {
    pub(crate) fn unanswered(n: usize, kept: usize) -> NttProbe {
        NttProbe {
            n,
            kept,
            batch: 1,
            gpu_ms: 0.0,
            cpu_ms: 0.0,
            gpu_runs: Vec::new(),
            cpu_runs: Vec::new(),
            gpu_first_ms: Vec::new(),
            cpu_first_ms: Vec::new(),
            answered: false,
            agrees: false,
        }
    }

    /// `pnpw_gpu_probe_ntt`'s JSON: `{"n", "gpu_ms", "cpu_ms", "answered",
    /// "agrees"}` as the MSM probe's — the two times now the means — and
    /// then `"kept"`, the four lists of runs and `"batch"`, which a reader
    /// of the first five fields does not see.
    pub fn json(&self) -> String {
        let list = |v: &[f64]| {
            v.iter()
                .map(|ms| format!("{ms:.3}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "{{\"n\":{},\"gpu_ms\":{:.3},\"cpu_ms\":{:.3},\"answered\":{},\"agrees\":{},\"kept\":{},\"gpu_runs\":[{}],\"cpu_runs\":[{}],\"gpu_first_ms\":[{}],\"cpu_first_ms\":[{}],\"batch\":{}}}",
            self.n,
            self.gpu_ms,
            self.cpu_ms,
            self.answered,
            self.agrees,
            self.kept,
            list(&self.gpu_runs),
            list(&self.cpu_runs),
            list(&self.gpu_first_ms),
            list(&self.cpu_first_ms),
            self.batch
        )
    }
}

/// Scalars a task converts to words ([`Bridge::scalar_words`]).
const WORDS_PIECE: usize = 4096;

/// Runs [`Bridge::probe_ntt`] keeps of each of its blocks when the host
/// names none, and the most it keeps when a host names more.
const NTT_PROBE_KEPT: usize = 4;
const NTT_PROBE_KEPT_MAX: usize = 32;

/// The list [`Bridge::probe_ntt_many`] models: a class's list of a
/// numerator is its circuit's fixed and permutation columns, 21 or 22 of
/// them for the deployed circuits and the stand's. The probe's request
/// carries what such a list's batches do on the host's ring — the list cut
/// as `pnp_domain` cuts it, into as few requests as hold it, of equal size.
const NTT_PROBE_LIST: usize = 21;

/// The batch a list of [`NTT_PROBE_LIST`] transforms goes in where a
/// request carries `capacity` of them.
fn probe_batch_of(capacity: usize) -> usize {
    NTT_PROBE_LIST.div_ceil(NTT_PROBE_LIST.div_ceil(capacity.max(1)))
}

impl Bridge {
    pub fn new(min_points: usize, thread_cap: Option<usize>) -> Bridge {
        Bridge {
            split: std::sync::OnceLock::new(),
            batch_limit: AtomicU32::new(4),
            cache_limit: AtomicU32::new(0),
            bases: Mutex::new(Vec::new()),
            fallback: CpuBackend { thread_cap },
            min_points,
            dead: AtomicBool::new(false),
            gpu_calls: AtomicU32::new(0),
            cpu_calls: AtomicU32::new(0),
            busy_calls: AtomicU32::new(0),
            streams_gpu: AtomicU32::new(0),
            stream_blocks_gpu: AtomicU32::new(0),
            streams_cpu: AtomicU32::new(0),
            ntt_gpu: AtomicU32::new(0),
            ntt_cpu: AtomicU32::new(0),
            ntt_host: Box::new(HostNtt),
            ntt_flight: Box::new(HostNttFlight),
            ntt_flown: AtomicU32::new(0),
            ntt_twist: Mutex::new(None),
            ntt_many: AtomicBool::new(false),
            ntt_batch_slots: AtomicU32::new(0),
            ntt_batches: AtomicU32::new(0),
            ntt_batch_cols: AtomicU32::new(0),
            ntt_batches_refused: AtomicU32::new(0),
            win_gpu: AtomicU32::new(0),
            win_cpu: AtomicU32::new(0),
            words_us: AtomicU64::new(0),
            blocks_us: AtomicU64::new(0),
            flight: Box::new(HostFlight),
            flown: AtomicU32::new(0),
            window_host: Box::new(HostWindow),
            left: Mutex::new(None),
            win_drained: AtomicU32::new(0),
            win_drained_mid: AtomicU32::new(0),
            win_cross: AtomicU32::new(0),
        }
    }

    /// This bridge with its streams' requests going through `flight` — a
    /// test's stand-in for the host's two imports.
    pub fn with_flight(mut self, flight: Box<dyn Flight>) -> Bridge {
        self.flight = flight;
        self
    }

    /// This bridge with its windows going through `host` — a test's
    /// stand-in for the host's window imports.
    pub fn with_window_host(mut self, host: Box<dyn WindowHost>) -> Bridge {
        self.window_host = host;
        self
    }

    /// A stream's request handed to the agent ([`Flight::submit`]), after
    /// any window left with it has landed ([`Bridge::land_left_window`]).
    fn flight_submit(&self, scalars: &[u32], bases: &[u32], n: usize, jobs: usize) -> i32 {
        if !self.land_left_window() {
            return BUSY;
        }
        self.flight.submit(scalars, bases, n, jobs)
    }

    /// Land a window left with the agent before another request takes the
    /// ring. A window's imports hold the ring's lock from its first piece
    /// to its last wait, so a request behind a window left would wait out
    /// the host's timeout and retire the bridge; every request of the ring
    /// calls this first — the transforms, the MSMs, the base cache, and a
    /// request kept in flight before its submit. Its pieces are waited for
    /// and its rows land in the `out` its call named, which the window loop
    /// keeps until it collects (`pnp_prover::window::Device::collect`); the
    /// collect then reports what happened here. The window loop leaves a
    /// class's last window so that the next class's first transform lands
    /// it ([`win_drained`](Self::window_tail_stats) counts these). A window
    /// landed here that is not its class's last means a request came into
    /// the window loop, which nothing does: still landed, but counted apart
    /// (`win_drained_mid`) and asserted in debug builds.
    ///
    /// `false` when another thread left the window: the lock is that
    /// thread's and so are its imports' pieces, so the caller must not take
    /// the ring and answers on the CPU. The window loop runs on one thread
    /// and nothing asks for the ring beside it, so this is a broken
    /// invariant: counted, and asserted in debug builds.
    pub fn land_left_window(&self) -> bool {
        let mut left = self.left.lock().unwrap();
        let Some(lw) = left.as_mut() else { return true };
        if lw.landed.is_some() {
            return true;
        }
        if lw.thread != this_thread() {
            self.win_cross.fetch_add(1, Ordering::Relaxed);
            debug_assert!(
                false,
                "gpu: a ring request on one thread while another left a window"
            );
            return false;
        }
        if lw.last_of_class {
            self.win_drained.fetch_add(1, Ordering::Relaxed);
        } else {
            self.win_drained_mid.fetch_add(1, Ordering::Relaxed);
            debug_assert!(false, "gpu: a ring request inside the window loop");
        }
        let ok = self.land_pieces(lw);
        lw.landed = Some(ok);
        true
    }

    /// `(classes' last windows another request landed before their
    /// collect, windows not a class's last landed that way, requests
    /// refused because another thread had left a window)`.
    pub fn window_tail_stats(&self) -> (u32, u32, u32) {
        (
            self.win_drained.load(Ordering::Relaxed),
            self.win_drained_mid.load(Ordering::Relaxed),
            self.win_cross.load(Ordering::Relaxed),
        )
    }

    /// Wait for a left window's pieces in order, each into its rows of the
    /// window's output, the last giving the ring back. `false`: lost — the
    /// host has drained the rest and given the ring back.
    fn land_pieces(&self, lw: &LeftWindow) -> bool {
        let last = lw.pieces.len() - 1;
        for (i, &(seq, out_at, rows, o)) in lw.pieces.iter().enumerate() {
            let rc = self.window_host.wait(
                seq,
                out_at,
                rows as u32,
                (lw.out + o * 32) as *mut u32,
                (i == last) as u32,
            );
            if rc != 0 {
                return self.window_lost(rc);
            }
            self.win_gpu.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    /// Requests of streams that were with the agent while the next request
    /// was prepared: a block of a stream, or a request of a block of a
    /// K-column stream ([`MsmBackend::msm_g1_many_blocks`]).
    pub fn flown(&self) -> u32 {
        self.flown.load(Ordering::Relaxed)
    }

    /// Is this device worth its round trip? One MSM of `2^log_n` points on
    /// the agent and the same one on the pool, each timed twice and the
    /// faster kept (a first call may still be warming, on either side), and
    /// the two answers compared.
    ///
    /// The question a host asks before it commits a session to the device
    /// (`gpu: "auto"`): a desktop GPU answers a product-size MSM several
    /// times faster than eight wasm threads, and nothing says a phone's
    /// does — so the device is asked, once, at the size of the smallest
    /// deployed circuit, instead of the answer being assumed from another
    /// machine's. Plain transport, not the base cache: the probe's bases are
    /// nobody's table. Bases are the generator's doublings and scalars a
    /// fixed full-width sequence; neither is secret, both are the same on
    /// every run.
    pub fn probe(&self, log_n: u32) -> Probe {
        let n = 1usize << log_n.clamp(8, 16);
        let mut unanswered = Probe {
            n,
            gpu_ms: 0.0,
            cpu_ms: 0.0,
            answered: false,
            agrees: false,
        };
        if self.dead.load(Ordering::Relaxed) {
            return unanswered;
        }
        let bases: Vec<G1Affine> = {
            let mut acc = G1Projective::generator();
            let proj: Vec<G1Projective> = (0..n)
                .map(|_| {
                    acc = acc.double();
                    acc
                })
                .collect();
            let mut out = vec![G1Affine::default(); n];
            use midnight_curves::pairing::group::Curve;
            G1Projective::batch_normalize(&proj, &mut out);
            out
        };
        let scalars: Vec<Fq> = {
            use ff::Field;
            let mut x = Fq::from(0x9E37_79B9_7F4A_7C15u64);
            (0..n as u64)
                .map(|i| {
                    x = x.square() + Fq::from(i | 1);
                    x
                })
                .collect()
        };
        let clock = pnp_prover::window::now_ms;
        let mut sc = Vec::new();
        self.scalar_words(&scalars, &mut sc);
        let bs = words::base_words(&bases);
        let mut gpu_ms = f64::INFINITY;
        let mut gpu = G1Projective::identity();
        for _ in 0..2 {
            let t = clock();
            let mut out = [0u32; words::POINT_WORDS];
            let mut rc = self.flight_submit(&sc, bs, n, 1);
            if rc == 0 {
                rc = self.flight.wait(&mut out);
            }
            if rc != 0 {
                self.refused(rc);
                return unanswered;
            }
            gpu_ms = gpu_ms.min(clock() - t);
            gpu = words::point_from_words(&out);
        }
        let mut cpu_ms = f64::INFINITY;
        let mut cpu = G1Projective::identity();
        for _ in 0..2 {
            let t = clock();
            cpu = self.fallback.msm_g1(&scalars, &bases);
            cpu_ms = cpu_ms.min(clock() - t);
        }
        unanswered.gpu_ms = gpu_ms;
        unanswered.cpu_ms = cpu_ms;
        unanswered.answered = true;
        unanswered.agrees = gpu == cpu;
        unanswered
    }

    /// Is a transform of `2^log_n` elements worth its round trip on this
    /// device? The paged prover's transform at that size — one block, a
    /// class twist folded in — on either side: the device's through
    /// [`ntt`](Self::ntt), the code the transform hook runs (the twist
    /// tables, the import, the ring's copies), between a read and a write
    /// of the column; the CPU's through `pnp_domain` as the prover calls it
    /// (`coeff_to_class_col_across` of a one-block column on the domain's
    /// tables), so it times whatever the in-memory transform of this build
    /// is. Each side runs in blocks of `kept + 1` back to back, as a
    /// proof's list of transforms reaches it — nothing between two runs
    /// but the column's read and write — in the order device, pool, pool,
    /// device, so a drift over the probe falls on both sides alike. Every
    /// block's first run is reported apart — in three blocks of the four it
    /// follows the other side's work, a state a proof's transforms are
    /// seldom in — and the other `kept` are the samples, whose mean is each
    /// side's time (a proof's transforms add up). Every answer of the device is held to the
    /// CPU's, element for element. `kept` 0 is `NTT_PROBE_KEPT`; more
    /// than `NTT_PROBE_KEPT_MAX` is that many.
    ///
    /// The question a host asks before it installs the hook
    /// (`gpuNttMinLogN: "auto"`), at its circuits' sizes: from which size
    /// a transform goes to the device is that device's answer, not another
    /// machine's. Only before the hook is installed — after, the CPU side
    /// would be offered to the device too — so a probe then answers
    /// nothing. The size is held to `2^2..2^FFT_CACHE_MAX_LOG_N`, the
    /// one-block transforms on the domain's tables. The elements are a
    /// fixed full-width sequence. The device's transforms count in
    /// [`ntt_stats`](Self::ntt_stats) like any; a refusal leaves the probe
    /// unanswered, and an agent absent or timed out is given up on, as
    /// [`ntt`](Self::ntt) does.
    pub fn probe_ntt(&self, log_n: u32, kept: usize) -> NttProbe {
        self.probe_ntt_with(log_n, kept, false, &pnp_prover::window::now_ms)
    }

    /// [`probe_ntt`](Self::probe_ntt) for a LIST of such transforms on a
    /// host whose request carries several (the switch of
    /// [`set_ntt_many`](Self::set_ntt_many) on, an agent that serves them):
    /// is a class's list of `2^log_n`-element columns worth sending there
    /// in batches? The device's side is the batch a list of
    /// `NTT_PROBE_LIST` columns goes in on this host's ring — every slot
    /// read and put, the request, every slot taken and written, as
    /// `pnp_domain`'s batches make it — and a run's time that request's
    /// divided by its transforms; the pool's side is the same transform one
    /// at a time, what the list costs where it stays. Blocks, order, first
    /// runs and means as the single probe's. The answers of each block's
    /// first request are held to the CPU's, slot by slot, element for
    /// element. Unanswered where the host has no batches at this size (the
    /// capacity is below 2) or declines one; the answer says the batch
    /// (`NttProbe::batch`).
    ///
    /// What a host asks at the sizes where one transform alone lost
    /// ([`probe_ntt`](Self::probe_ntt)): a request's fixed cost shared by a
    /// batch can win where a request of one does not, and the lists' floor
    /// (`pnp_domain::device::set_list_floor`) is this probe's answer.
    pub fn probe_ntt_many(&self, log_n: u32, kept: usize) -> NttProbe {
        self.probe_ntt_with(log_n, kept, true, &pnp_prover::window::now_ms)
    }

    /// [`probe_ntt`](Self::probe_ntt) on the clock `clock` (ms), read
    /// before and after each run — a test's virtual one.
    #[cfg(test)]
    fn probe_ntt_on(&self, log_n: u32, kept: usize, clock: &dyn Fn() -> f64) -> NttProbe {
        self.probe_ntt_with(log_n, kept, false, clock)
    }

    /// One request of `slots` transforms of the probe's column, as a list's
    /// batch makes it: every slot read from `src` and put, the request to
    /// the agent and back, every slot taken and written to `dst`. `seen`,
    /// when given, is shown each slot's answer. `false` when the store or
    /// the device failed; the request is closed either way.
    #[allow(clippy::too_many_arguments)]
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    fn probe_batch(
        &self,
        store: &pnp_store::Store<Fq>,
        src: pnp_store::ColId,
        dst: pnp_store::ColId,
        buf: &mut [Fq],
        slots: usize,
        omega: &Fq,
        twist: &[Fq; 2],
        mut seen: Option<&mut dyn FnMut(&[Fq])>,
    ) -> bool {
        let n = buf.len();
        if !self.ntt_batch_open(
            slots,
            n,
            omega as *const Fq as *const u8,
            twist.as_ptr() as *const u8,
        ) {
            return false;
        }
        let mut ok = true;
        for slot in 0..slots {
            ok = store.read(src, 0, buf).is_ok()
                && self.ntt_batch_put(slot, buf.as_ptr() as *const u8, n);
            if !ok {
                break;
            }
        }
        ok = ok && self.ntt_batch_run();
        if ok {
            for slot in 0..slots {
                ok = self.ntt_batch_take(slot, buf.as_mut_ptr() as *mut u8, n)
                    && store.write(dst, 0, buf).is_ok();
                if !ok {
                    break;
                }
                if let Some(f) = seen.as_mut() {
                    f(buf);
                }
            }
        }
        self.ntt_batch_close();
        ok
    }

    /// [`probe_ntt`](Self::probe_ntt) (`many` false) or
    /// [`probe_ntt_many`](Self::probe_ntt_many) on the clock `clock`.
    fn probe_ntt_with(
        &self,
        log_n: u32,
        kept: usize,
        many: bool,
        clock: &dyn Fn() -> f64,
    ) -> NttProbe {
        use ff::Field;
        let log_n = log_n.clamp(2, pnp_domain::FFT_CACHE_MAX_LOG_N);
        let n = 1usize << log_n;
        let kept = if kept == 0 {
            NTT_PROBE_KEPT
        } else {
            kept.min(NTT_PROBE_KEPT_MAX)
        };
        let mut p = NttProbe::unanswered(n, kept);
        if self.dead.load(Ordering::Relaxed) || pnp_domain::device::installed() {
            return p;
        }
        // Class 1 of a degree-3 domain: the twist `class_shift(1)^i`, as most
        // of a proof's transforms carry one.
        let domain = pnp_domain::Domain::<Fq>::new(3, log_n);
        let twist = [Fq::ONE, domain.class_shift(1)];
        let omega = domain.omega();
        // The transforms a device request of this probe carries: one, or a
        // list's batch on this host's ring.
        let slots = if many {
            let capacity = self.ntt_batch_capacity(n, twist.as_ptr() as *const u8);
            if capacity < 2 {
                return p;
            }
            probe_batch_of(capacity)
        } else {
            1
        };
        p.batch = slots;
        let input: Vec<Fq> = (0..n as u64)
            .into_par_iter()
            .map(|i| {
                Fq::from((i ^ 0x5851_F42D_4C95_7F2D).wrapping_mul(0x9E37_79B9_7F4A_7C15)) * twist[1]
            })
            .collect();
        let store = pnp_store::Store::<Fq>::new(Box::new(pnp_store::MemBlob::new()));
        let (Ok(src), Ok(cpu_col), Ok(gpu_col)) =
            (store.create_from(&input), store.create(n), store.create(n))
        else {
            return p;
        };
        drop(input);
        let mut scratch = vec![Fq::ZERO; 2 * n];
        let mut got = vec![Fq::ZERO; n];
        let mut want = vec![Fq::ZERO; n];
        // The device's first answer, held until the pool's is read after it.
        let mut first = vec![Fq::ZERO; n];
        let (mut have_first, mut have_want, mut agrees) = (false, false, true);
        let mut q = NttProbe {
            answered: true,
            ..p.clone()
        };
        for device in [true, false, false, true] {
            for run in 0..=kept {
                let t = clock();
                let ms = if device {
                    // An answer of the device's, held to the pool's — to
                    // the device's own first one until the pool's is known.
                    let mut hold = |a: &[Fq]| {
                        if have_want {
                            agrees &= a == &want[..];
                        } else if have_first {
                            agrees &= a == &first[..];
                        } else {
                            first.copy_from_slice(a);
                            have_first = true;
                        }
                    };
                    if slots == 1 {
                        let taken = store.read(src, 0, &mut got).is_ok()
                            && self.ntt(
                                got.as_mut_ptr() as *mut u8,
                                n,
                                &omega as *const Fq as *const u8,
                                twist.as_ptr() as *const u8,
                            )
                            && store.write(gpu_col, 0, &got).is_ok();
                        if !taken {
                            return p;
                        }
                        let ms = clock() - t;
                        hold(&got);
                        ms
                    } else {
                        // A request a run. The block's first — the run set
                        // apart — shows every slot's answer; the samples
                        // are the batch as a proof makes it, nothing added.
                        // Spelled out where it is used; an alias would only rename it.
                        #[allow(clippy::type_complexity)]
                        let seen: Option<&mut dyn FnMut(&[Fq])> =
                            if run == 0 { Some(&mut hold) } else { None };
                        if !self.probe_batch(
                            &store, src, gpu_col, &mut got, slots, &omega, &twist, seen,
                        ) {
                            return p;
                        }
                        (clock() - t) / slots as f64
                    }
                } else {
                    if domain
                        .coeff_to_class_col_across(
                            (&store, src),
                            1,
                            (&store, cpu_col),
                            log_n,
                            &mut scratch,
                        )
                        .is_err()
                    {
                        return p;
                    }
                    clock() - t
                };
                match (device, run) {
                    (true, 0) => q.gpu_first_ms.push(ms),
                    (true, _) => q.gpu_runs.push(ms),
                    (false, 0) => q.cpu_first_ms.push(ms),
                    (false, _) => q.cpu_runs.push(ms),
                }
            }
            if !device {
                if store.read(cpu_col, 0, &mut want).is_err() {
                    return p;
                }
                have_want = true;
                agrees &= first == want;
            }
        }
        let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
        q.gpu_ms = mean(&q.gpu_runs);
        q.cpu_ms = mean(&q.cpu_runs);
        q.agrees = agrees;
        q
    }

    /// Give the agent up for this session: every request from here on is
    /// blst's. What a host does when [`probe`](Self::probe) says the device
    /// is the slower of the two, or wrong.
    pub fn disable(&self) {
        self.dead.store(true, Ordering::Relaxed);
    }

    /// A refusal's bookkeeping: an agent that is absent or timed out is
    /// given up on, a busy ring is counted.
    fn refused(&self, rc: i32) {
        match rc {
            UNAVAILABLE | TIMED_OUT => self.dead.store(true, Ordering::Relaxed),
            BUSY => {
                self.busy_calls.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// The rest of a stream on blst: every block `blocks` still yields,
    /// into `acc`.
    fn rest_on_cpu(&self, mut acc: G1Projective, blocks: &mut dyn MsmBlocks) -> G1Projective {
        while let Some(j) = blocks.next_block() {
            assert_eq!(j.scalars.len(), j.bases.len(), "msm: block length mismatch");
            if j.scalars.is_empty() || pnp_accel::count_zero_scalars(j.scalars) == j.scalars.len() {
                continue;
            }
            pnp_accel::msm_g1_block_into_on(&self.fallback, &mut acc, j.scalars, j.bases);
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
        }
        acc
    }

    /// The rest of a K-column stream on blst: every block `blocks` still
    /// yields, into `acc`, one CPU call counted per job with a nonzero term.
    fn rest_many_on_cpu(&self, acc: &mut [G1Projective], blocks: &mut dyn MsmManyBlocks) {
        while let Some(jobs) = blocks.next_block() {
            let live = jobs.iter().filter(|j| live_job(j)).count();
            pnp_accel::msm_g1_block_many_into_on(&self.fallback, acc, &jobs);
            self.cpu_calls.fetch_add(live as u32, Ordering::Relaxed);
        }
    }

    /// One block of columns that go whole (`MsmManyBlocks::whole_jobs`),
    /// into `acc`: its live jobs through `msm_g1_many` — over one base
    /// slice, `batch_limit` jobs a request, no zero filter, as a lone
    /// column's block goes to the agent in `msm_g1_blocks`.
    fn whole_many_into(&self, acc: &mut [G1Projective], jobs: &[pnp_accel::MsmJob<'_>]) {
        let live: Vec<usize> = (0..jobs.len()).filter(|&i| live_job(&jobs[i])).collect();
        let fused: Vec<pnp_accel::MsmJob<'_>> = live.iter().map(|&i| jobs[i]).collect();
        for (&i, p) in live.iter().zip(self.msm_g1_many(&fused)) {
            acc[i] += p;
        }
    }

    /// The K-column request in flight lands (`msm_g1_many_blocks`): its
    /// answers into the block's partial sums, and when it was the block's
    /// last, the block into `acc`. `false`: refused, nothing added.
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn land(
        &self,
        f: &ManyFlight,
        out: &mut Vec<u32>,
        block: &mut ManyBlock,
        acc: &mut [G1Projective],
    ) -> bool {
        // Every word set before the wait. A host that copies out fewer
        // answers than the request carried jobs (a loader from before the
        // import took a job count answers one) leaves the others as they
        // are, and that is a refusal, not a point: no answer is all ones,
        // its coordinates being below the modulus.
        out.clear();
        out.resize(f.jobs.len() * words::POINT_WORDS, u32::MAX);
        let mut rc = self.flight.wait(out);
        if rc == 0
            && out
                .chunks_exact(words::POINT_WORDS)
                .any(|w| w.iter().all(|&x| x == u32::MAX))
        {
            rc = FAILED;
        }
        if rc != 0 {
            self.refused(rc);
            return false;
        }
        for (w, &i) in out.chunks_exact(words::POINT_WORDS).zip(&f.jobs) {
            block.part[i] += words::point_from_words(w.try_into().expect("whole point"));
        }
        block.jobs += f.jobs.len() as u32;
        block.requests += 1;
        if f.last {
            for (a, p) in acc.iter_mut().zip(block.part.iter_mut()) {
                *a += *p;
                *p = G1Projective::identity();
            }
            self.gpu_calls.fetch_add(block.jobs, Ordering::Relaxed);
            self.cpu_calls.fetch_add(block.cpu, Ordering::Relaxed);
            self.flown.fetch_add(block.requests, Ordering::Relaxed);
            (block.jobs, block.requests, block.cpu) = (0, 0, 0);
        }
        true
    }

    /// What a request costs on the CPU before the agent has it, cumulative
    /// ms: `(scalars to words, a stream's blocks from their source)`. The
    /// device computes nothing during either.
    pub fn prep_ms(&self) -> (f64, f64) {
        (
            self.words_us.load(Ordering::Relaxed) as f64 / 1e3,
            self.blocks_us.load(Ordering::Relaxed) as f64 / 1e3,
        )
    }

    /// `scalars` as canonical words appended to `out`, on the pool:
    /// [`words::scalar_words_into`] over pieces of [`WORDS_PIECE`]. The
    /// same words as `words::scalar_words` — the encoding is that one loop,
    /// here it only runs in pieces — where one thread converted the block
    /// while the device and the other threads waited for it. On the module
    /// without threads the pool is the calling thread.
    fn scalar_words(&self, scalars: &[Fq], out: &mut Vec<u32>) {
        let t = pnp_prover::window::now_ms();
        let at = out.len();
        out.resize(at + scalars.len() * words::SCALAR_WORDS, 0);
        out[at..]
            .par_chunks_mut(WORDS_PIECE * words::SCALAR_WORDS)
            .zip(scalars.par_chunks(WORDS_PIECE))
            .for_each(|(w, s)| words::scalar_words_into(s, w));
        self.words_us.fetch_add(
            ((pnp_prover::window::now_ms() - t).max(0.0) * 1e3) as u64,
            Ordering::Relaxed,
        );
    }

    /// `(streams routed to the agent, blocks of those the agent answered,
    /// streams routed to the CPU at their start)`. A stream routed to the
    /// agent whose later blocks the agent refused shows fewer answered
    /// blocks than it had; the difference went to blst, once, without a
    /// way back for that stream.
    pub fn stream_stats(&self) -> (u32, u32, u32) {
        (
            self.streams_gpu.load(Ordering::Relaxed),
            self.stream_blocks_gpu.load(Ordering::Relaxed),
            self.streams_cpu.load(Ordering::Relaxed),
        )
    }

    /// One block of a stream through the agent, or `None` when the agent
    /// refused it — a ring too small for the block (the loader answers
    /// `FAILED` for that), a busy ring, a lost agent. No CPU fallback here:
    /// the stream decides what a refusal means.
    fn block_on_agent(&self, scalars: &[Fq], bases: &[G1Affine]) -> Option<G1Projective> {
        if self.dead.load(Ordering::Relaxed) {
            return None;
        }
        let mut sc = Vec::new();
        self.scalar_words(scalars, &mut sc);
        let bs = words::base_words(bases);
        let mut out = [0u32; words::POINT_WORDS];
        let rc = self.request(&sc, bs, scalars.len(), 1, &mut out);
        match rc {
            0 => Some(words::point_from_words(&out)),
            UNAVAILABLE | TIMED_OUT => {
                self.dead.store(true, Ordering::Relaxed);
                None
            }
            BUSY => {
                self.busy_calls.fetch_add(1, Ordering::Relaxed);
                None
            }
            _ => None,
        }
    }

    pub fn configure(&self, max_batch: u32, cache_bytes: u32) {
        self.clear_bases();
        self.batch_limit
            .store(max_batch.clamp(1, 4), Ordering::Relaxed);
        self.cache_limit.store(cache_bytes, Ordering::Relaxed);
    }

    pub fn clear_bases(&self) {
        let mut entries = self.bases.lock().unwrap();
        for entry in entries.drain(..) {
            if !self.dead.load(Ordering::Relaxed) && self.land_left_window() {
                unsafe {
                    pnpw_gpu_release(entry.id);
                }
            }
        }
    }

    pub fn trim(&self) {
        self.clear_bases();
        *self.ntt_twist.lock().unwrap() = None;
        if !self.dead.load(Ordering::Relaxed) && self.land_left_window() {
            unsafe {
                pnpw_gpu_trim();
            }
        }
    }

    fn registered(&self, words: &[u32]) -> Option<(u32, u32)> {
        let limit = self.cache_limit.load(Ordering::Relaxed) as usize;
        let bytes = std::mem::size_of_val(words);
        let n = words.len() / words::BASE_WORDS;
        if limit == 0 || words.is_empty() || bytes > limit {
            return None;
        }
        let mut entries = self.bases.lock().unwrap();
        let address = words.as_ptr() as usize;
        // Pointer arithmetic is only a lookup hint. Full snapshot comparison
        // proves every range hit, including address reuse by another SRS.
        for entry in entries.iter() {
            if let Some(byte_offset) = address.checked_sub(entry.address) {
                if byte_offset % (4 * words::BASE_WORDS) == 0 {
                    let start = byte_offset / 4;
                    if entry.words.get(start..start.saturating_add(words.len())) == Some(words) {
                        return Some((entry.id, (start / words::BASE_WORDS) as u32));
                    }
                }
            }
        }
        // Compacted advice bases are short-lived and can crowd out the two
        // immutable SRS tables. Only admit dense base-domain shapes. Smaller
        // ranges of an already resident table were handled above.
        if n < 1024 || !n.is_power_of_two() {
            return None;
        }
        let mut used: usize = entries.iter().map(|e| e.words.len() * 4).sum();
        while used + bytes > limit || entries.len() >= 8 {
            let candidate = entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.words.len() < words.len())
                .min_by_key(|(_, e)| e.words.len())
                .map(|(i, _)| i)?;
            let rc = unsafe { pnpw_gpu_release(entries[candidate].id) };
            if rc != 0 {
                return None;
            }
            used -= entries.remove(candidate).words.len() * 4;
        }
        let mut id = 0u32;
        let rc = unsafe { pnpw_gpu_register(words.as_ptr(), n as u32, &mut id) };
        if rc == UNAVAILABLE || rc == TIMED_OUT {
            self.dead.store(true, Ordering::Relaxed);
        }
        if rc != 0 || id == 0 {
            return None;
        }
        entries.push(CachedBases {
            address,
            words: words.to_vec(),
            id,
        });
        Some((id, 0))
    }

    /// Whether the base cache is the route for these bases (`registered`
    /// admits them: the cache is on and they fit it).
    fn cached(&self, bases: &[G1Affine]) -> bool {
        let limit = self.cache_limit.load(Ordering::Relaxed) as usize;
        limit != 0 && !bases.is_empty() && std::mem::size_of_val(bases) <= limit
    }

    fn request(
        &self,
        scalars: &[u32],
        bases: &[u32],
        n: usize,
        jobs: usize,
        out: &mut [u32],
    ) -> i32 {
        if !self.land_left_window() {
            return BUSY;
        }
        if let Some((id, offset)) = self.registered(bases) {
            let rc = unsafe {
                pnpw_gpu_registered(
                    scalars.as_ptr(),
                    id,
                    offset,
                    n as u32,
                    jobs as u32,
                    out.as_mut_ptr(),
                )
            };
            if rc != FAILED {
                return rc;
            }
            // A host trim or a temporary refusal invalidates this cached route.
            // Retry the ordinary transport once; never keep sending stale IDs.
            self.bases.lock().unwrap().retain(|entry| entry.id != id);
            unsafe {
                pnpw_gpu_release(id);
            }
        }
        if self.dead.load(Ordering::Relaxed) {
            return UNAVAILABLE;
        }
        unsafe {
            if jobs == 1 {
                pnpw_gpu_msm(scalars.as_ptr(), bases.as_ptr(), n as u32, out.as_mut_ptr())
            } else {
                pnpw_gpu_msm_many(
                    scalars.as_ptr(),
                    bases.as_ptr(),
                    n as u32,
                    jobs as u32,
                    out.as_mut_ptr(),
                )
            }
        }
    }

    /// `(msm answered by the agent, msm answered by blst, agent given up on)`.
    pub fn stats(&self) -> (u32, u32, bool) {
        (
            self.gpu_calls.load(Ordering::Relaxed),
            self.cpu_calls.load(Ordering::Relaxed),
            self.dead.load(Ordering::Relaxed),
        )
    }

    /// Requests that used CPU because another thread held the GPU ring.
    pub fn busy_calls(&self) -> u32 {
        self.busy_calls.load(Ordering::Relaxed)
    }
    /// `(transforms the agent took, transforms it declined)`.
    pub fn ntt_stats(&self) -> (u32, u32) {
        (
            self.ntt_gpu.load(Ordering::Relaxed),
            self.ntt_cpu.load(Ordering::Relaxed),
        )
    }
    /// One in-memory transform through the agent: `count` elements of 32
    /// bytes at `elements` on the root at `omega`, in place — after the
    /// input twist `c · r^i` at `twist` (64 bytes, `c` then `r`; null for
    /// none), which goes with the request as the two tables of
    /// [`twist_tables`]. `false` leaves them for the CPU, twist included —
    /// a lost agent, a refusal, or the ring too small.
    pub fn ntt(&self, elements: *mut u8, count: usize, omega: *const u8, twist: *const u8) -> bool {
        if self.dead.load(Ordering::Relaxed)
            || count == 0
            || !count.is_power_of_two()
            || count > u32::MAX as usize / 8
        {
            self.ntt_cpu.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let tables = if twist.is_null() {
            None
        } else {
            // SAFETY: the hook's contract: 64 bytes at `twist`, 4-aligned.
            let cr = unsafe { std::slice::from_raw_parts(twist as *const u32, 16) };
            Some(twist_tables(
                cr[..8].try_into().unwrap(),
                cr[8..].try_into().unwrap(),
                count.trailing_zeros(),
            ))
        };
        let (twist_ptr, lo) = match &tables {
            Some((lo, words)) => (words.as_ptr(), *lo),
            None => (std::ptr::null(), 0),
        };
        // SAFETY: the hook's contract (`pnp_domain::device`): `count`
        // elements of 32 bytes at `elements`, 32 at `omega`, 4-aligned;
        // the tables live in `tables` for the call. A window left with the
        // agent lands first.
        let rc = if self.land_left_window() {
            unsafe {
                self.ntt_host.ntt(
                    elements as *mut u32,
                    count as u32,
                    omega as *const u32,
                    twist_ptr,
                    lo,
                )
            }
        } else {
            BUSY
        };
        if rc == 0 {
            self.ntt_gpu.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            if rc == TIMED_OUT || rc == UNAVAILABLE {
                self.dead.store(true, Ordering::Relaxed);
            }
            self.ntt_cpu.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// This bridge with its transforms' flights going through `flight` — a
    /// test's stand-in for the host's two imports.
    pub fn with_ntt_flight(mut self, flight: Box<dyn NttFlight>) -> Bridge {
        self.ntt_flight = flight;
        self
    }

    /// Transforms the agent answered from a flight: with the agent while
    /// the transform before them was written and the one after them read.
    pub fn ntt_flown(&self) -> u32 {
        self.ntt_flown.load(Ordering::Relaxed)
    }

    /// The twist tables of `[c, r]` at `twist` (the hook's 64 bytes) for
    /// `2^log_n` elements: the ones kept when they are for these, made and
    /// kept otherwise. Handed out, not lent under their lock: the caller
    /// goes on to the flight's submit, where a thread waits for the ring,
    /// and a lock held there would be one a second caller — holding the
    /// ring, preparing its next twist — waits for in turn.
    fn twist_kept(&self, twist: *const u8, log_n: u32) -> std::sync::Arc<TwistTables> {
        // SAFETY: the hook's contract: 64 bytes at `twist`, 4-aligned.
        let cr: [u32; 16] = unsafe { std::slice::from_raw_parts(twist as *const u32, 16) }
            .try_into()
            .unwrap();
        let mut kept = self.ntt_twist.lock().unwrap();
        match kept.as_ref() {
            Some(t) if t.cr == cr && t.log_n == log_n => t.clone(),
            _ => {
                let (lo, words) = twist_tables(
                    cr[..8].try_into().unwrap(),
                    cr[8..].try_into().unwrap(),
                    log_n,
                );
                let t = std::sync::Arc::new(TwistTables {
                    cr,
                    log_n,
                    lo,
                    words,
                });
                *kept = Some(t.clone());
                t
            }
        }
    }

    /// `pnp_domain::device::Flight::prepare`: the tables of the next
    /// submit's twist, made while the transform before it is with the
    /// agent.
    pub fn ntt_prepare(&self, count: usize, twist: *const u8) {
        if !twist.is_null() && count.is_power_of_two() && !self.dead.load(Ordering::Relaxed) {
            drop(self.twist_kept(twist, count.trailing_zeros()));
        }
    }

    /// The first half of [`ntt`](Self::ntt): the request handed to the agent
    /// and not waited for (`pnp_domain::device::Flight::submit`). `true`
    /// while it is in flight — the elements stay as they are until
    /// [`ntt_land`](Self::ntt_land); `false` when nothing is (counted for
    /// the CPU, as `ntt`'s refusals are).
    pub fn ntt_submit(
        &self,
        elements: *const u8,
        count: usize,
        omega: *const u8,
        twist: *const u8,
    ) -> bool {
        // A window left with the agent lands before a transform takes the
        // ring; one another thread left keeps it, and this is the CPU's.
        if self.dead.load(Ordering::Relaxed)
            || !self.land_left_window()
            || count == 0
            || !count.is_power_of_two()
            || count > u32::MAX as usize / 8
        {
            self.ntt_cpu.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        // SAFETY: the hook's contract (`pnp_domain::device`): `count`
        // elements of 32 bytes at `elements`, 32 at `omega`, 4-aligned.
        let (data, omega) = unsafe {
            (
                std::slice::from_raw_parts(elements as *const u32, count * 8),
                &*(omega as *const [u32; 8]),
            )
        };
        let rc = if twist.is_null() {
            self.ntt_flight.submit(data, omega, &[], 0)
        } else {
            let t = self.twist_kept(twist, count.trailing_zeros());
            self.ntt_flight.submit(data, omega, &t.words, t.lo)
        };
        if rc != 0 {
            if rc == TIMED_OUT || rc == UNAVAILABLE {
                self.dead.store(true, Ordering::Relaxed);
            }
            self.ntt_cpu.fetch_add(1, Ordering::Relaxed);
        }
        rc == 0
    }

    /// The second half: the transform in flight lands over the `count`
    /// elements at `elements` (the ones submitted) — `true` — or they are
    /// left as they were for the CPU, a lost agent retired.
    pub fn ntt_land(&self, elements: *mut u8, count: usize) -> bool {
        // SAFETY: the flight's contract: the `count` elements submitted,
        // 32 bytes each, written only when 0 is returned.
        let data = unsafe { std::slice::from_raw_parts_mut(elements as *mut u32, count * 8) };
        let rc = self.ntt_flight.wait(data);
        if rc == 0 {
            self.ntt_gpu.fetch_add(1, Ordering::Relaxed);
            self.ntt_flown.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            if rc == TIMED_OUT || rc == UNAVAILABLE {
                self.dead.store(true, Ordering::Relaxed);
            }
            self.ntt_cpu.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Let a list's transforms go to the agent several a request
    /// (`pnp_domain::device::Flight::batch_capacity` then answers what the
    /// host's ring carries), or one a request as before (`false`, the
    /// default): the switch a host measures the batches with.
    pub fn set_ntt_many(&self, on: bool) {
        self.ntt_many.store(on, Ordering::Relaxed);
    }

    /// Whether [`set_ntt_many`](Self::set_ntt_many) is on.
    pub fn ntt_many(&self) -> bool {
        self.ntt_many.load(Ordering::Relaxed)
    }

    /// `(batches that ran, the transforms they carried, batches refused)`.
    pub fn ntt_batch_stats(&self) -> (u32, u32, u32) {
        (
            self.ntt_batches.load(Ordering::Relaxed),
            self.ntt_batch_cols.load(Ordering::Relaxed),
            self.ntt_batches_refused.load(Ordering::Relaxed),
        )
    }

    /// `Flight::batch_capacity`: what one request of the host's ring
    /// carries of transforms of `count` elements with this twist — 1 with
    /// the switch off, a lost agent, or a size the request does not take.
    pub fn ntt_batch_capacity(&self, count: usize, twist: *const u8) -> usize {
        if !self.ntt_many.load(Ordering::Relaxed)
            || self.dead.load(Ordering::Relaxed)
            || count < 2
            || !count.is_power_of_two()
            || count > u32::MAX as usize / 8
        {
            return 1;
        }
        let lo = if twist.is_null() {
            0
        } else {
            self.twist_kept(twist, count.trailing_zeros()).lo
        };
        self.ntt_flight.many_capacity(count, lo).max(1)
    }

    /// A refusal of the request open now: counted, a lost agent retired.
    fn batch_refused(&self, rc: i32) -> bool {
        if rc == TIMED_OUT || rc == UNAVAILABLE {
            self.dead.store(true, Ordering::Relaxed);
        }
        self.ntt_batches_refused.fetch_add(1, Ordering::Relaxed);
        false
    }

    /// `Flight::batch_open`: a request for `slots` transforms of `count`
    /// elements on `omega` after `twist`, opened — the ring this thread's
    /// until [`ntt_batch_close`](Self::ntt_batch_close) — or `false` with
    /// nothing open (counted refused).
    pub fn ntt_batch_open(
        &self,
        slots: usize,
        count: usize,
        omega: *const u8,
        twist: *const u8,
    ) -> bool {
        // As a transform's submit: a window left with the agent lands
        // before the ring is taken.
        if !self.ntt_many.load(Ordering::Relaxed)
            || self.dead.load(Ordering::Relaxed)
            || !self.land_left_window()
            || slots < 2
            || slots > u32::MAX as usize
            || count < 2
            || !count.is_power_of_two()
            || count > u32::MAX as usize / 8
        {
            return self.batch_refused(FAILED);
        }
        // SAFETY: the flight's contract (`pnp_domain::device`): 32 bytes at
        // `omega`, 4-aligned.
        let omega = unsafe { &*(omega as *const [u32; 8]) };
        let rc = if twist.is_null() {
            self.ntt_flight.many_open(slots, count, omega, &[], 0)
        } else {
            let t = self.twist_kept(twist, count.trailing_zeros());
            self.ntt_flight
                .many_open(slots, count, omega, &t.words, t.lo)
        };
        if rc != 0 {
            return self.batch_refused(rc);
        }
        self.ntt_batch_slots.store(slots as u32, Ordering::Relaxed);
        true
    }

    /// `Flight::batch_put`: transform `slot`'s `count` elements into the
    /// open request.
    pub fn ntt_batch_put(&self, slot: usize, elements: *const u8, count: usize) -> bool {
        // SAFETY: the flight's contract: `count` elements of 32 bytes at
        // `elements`, 4-aligned.
        let data = unsafe { std::slice::from_raw_parts(elements as *const u32, count * 8) };
        let rc = self.ntt_flight.many_put(slot, data);
        rc == 0 || self.batch_refused(rc)
    }

    /// `Flight::batch_run`: the open request to the agent and back. `true`
    /// with every slot transformed (counted taken and flown, as the
    /// transforms they are); `false` with none.
    pub fn ntt_batch_run(&self) -> bool {
        let rc = match self.ntt_flight.many_submit() {
            0 => self.ntt_flight.many_wait(),
            rc => rc,
        };
        if rc != 0 {
            return self.batch_refused(rc);
        }
        let slots = self.ntt_batch_slots.load(Ordering::Relaxed);
        self.ntt_gpu.fetch_add(slots, Ordering::Relaxed);
        self.ntt_flown.fetch_add(slots, Ordering::Relaxed);
        self.ntt_batches.fetch_add(1, Ordering::Relaxed);
        self.ntt_batch_cols.fetch_add(slots, Ordering::Relaxed);
        true
    }

    /// `Flight::batch_take`: transform `slot`'s output over the `count`
    /// elements at `elements`. A host's take does not fail after a request
    /// that ran; if one does, that transform and the ones after it are the
    /// caller's again, and are taken back out of the counts.
    pub fn ntt_batch_take(&self, slot: usize, elements: *mut u8, count: usize) -> bool {
        // SAFETY: the flight's contract: `count` elements of 32 bytes at
        // `elements`, the caller's to write.
        let data = unsafe { std::slice::from_raw_parts_mut(elements as *mut u32, count * 8) };
        let rc = self.ntt_flight.many_take(slot, data);
        if rc == 0 {
            return true;
        }
        if rc == TIMED_OUT || rc == UNAVAILABLE {
            self.dead.store(true, Ordering::Relaxed);
        }
        let left = self
            .ntt_batch_slots
            .load(Ordering::Relaxed)
            .saturating_sub(slot as u32);
        self.ntt_gpu.fetch_sub(left, Ordering::Relaxed);
        self.ntt_flown.fetch_sub(left, Ordering::Relaxed);
        self.ntt_batch_cols.fetch_sub(left, Ordering::Relaxed);
        false
    }

    /// `Flight::batch_close`: the open request is over, the ring given back.
    pub fn ntt_batch_close(&self) {
        self.ntt_batch_slots.store(0, Ordering::Relaxed);
        self.ntt_flight.many_close();
    }

    /// `(window pieces the agent took, pieces it declined)`.
    pub fn window_stats(&self) -> (u32, u32) {
        (
            self.win_gpu.load(Ordering::Relaxed),
            self.win_cpu.load(Ordering::Relaxed),
        )
    }

    /// One numerator window through the agent (`pnp_prover::window::Hook`):
    /// the call's rows in pieces that fit the ring, each one request —
    /// the bands cut to the rows the piece's rotations reach, the locals
    /// and the output to the piece's rows. Two pieces in flight (protocol
    /// v3): piece `p + 1` is submitted before piece `p`'s
    /// output is waited for, so the device's work on one overlaps the
    /// copies of the next; the ring carries two output slots after the
    /// bands of a full piece, alternating. `Declined` leaves the whole
    /// window to the CPU: a lost agent, a refusal, or a program the ring
    /// cannot hold with even one row.
    ///
    /// With `leave` the window's last pieces — the last two, or the one —
    /// are not waited for: every piece's inputs are in the ring once its
    /// submit returns, so the call's bands and locals are the caller's
    /// again, and the window is `Left` until its collect
    /// (`pnp_prover::window::Device::collect`) or the
    /// next request of the ring ([`Bridge::land_left_window`]) waits for
    /// them into `call.out`. Without it, the calls are the ones the window
    /// always made.
    pub fn window(&self, call: &pnp_prover::window::WindowCall<'_>, leave: bool) -> Offer {
        if self.left.lock().unwrap().is_some() {
            // The window loop collects a window before it offers the next.
            debug_assert!(false, "gpu: a window offered while another is left");
            self.win_cpu.fetch_add(1, Ordering::Relaxed);
            return Offer::Declined;
        }
        if self.dead.load(Ordering::Relaxed)
            || call.rows == 0
            || call.bands.is_empty()
            || call.n == 0
            || !call.n.is_power_of_two()
        {
            self.win_cpu.fetch_add(1, Ordering::Relaxed);
            return Offer::Declined;
        }
        let mask = call.n - 1;
        // The bands' reach on either side of the window: the row loop's,
        // from where the bands start; the program's, from its rotations.
        let reach = call.start.wrapping_sub(call.base) & mask;
        let reach_p = call
            .rotations
            .iter()
            .map(|r| r.unsigned_abs() as usize)
            .max()
            .unwrap_or(0);
        // A band is either the window's rows with the reach on either side,
        // or — when that is more than the column (a window of the whole
        // column, every k ≤ 15) — the whole column, `n` rows from `base`,
        // which wraps under the mask: the pieces then carry it whole.
        // Bands lent tiled — `rows + 2·reach` rows each, the paged prover's —
        // are cut by rows like any other window's, whatever the column.
        let tiled = call
            .bands
            .iter()
            .all(|&(_, len)| len >= call.rows + 2 * reach);
        let whole = call.rows + 2 * reach > call.n && !tiled;
        let band_len = if whole { call.n } else { call.rows + 2 * reach };
        if reach_p > reach || call.bands.iter().any(|&(_, len)| len < band_len) {
            self.win_cpu.fetch_add(1, Ordering::Relaxed);
            return Offer::Declined;
        }
        let prog: Vec<u32> = call
            .ops
            .iter()
            .flat_map(|o| o.words())
            .chain(call.rotations.iter().map(|r| *r as u32))
            .collect();
        let consts_words = call.consts_len * 8;
        let ring = self.window_host.ring_words();
        let fixed = RING_HEADER_WORDS + WINDOW_SHAPE_WORDS + prog.len() + consts_words;
        let bands = call.bands.len();
        // Words per row of a piece: 4 locals + the output slots + one of
        // every band; plus the bands' 2·reach_p rows of reach.
        let per_row = (4 + WINDOW_OUT_SLOTS) * 8 + if whole { 0 } else { bands * 8 };
        let band_fixed = bands * 8 * if whole { call.n } else { 2 * reach_p };
        let avail = ring.saturating_sub(fixed + band_fixed);
        let mut rows_p = avail / per_row;
        let cap_rows = if whole {
            if bands * call.n * 32 > WINDOW_BANDS_CAP_BYTES {
                0
            } else {
                call.rows
            }
        } else {
            (WINDOW_BANDS_CAP_BYTES / 4 / 8 / bands).saturating_sub(2 * reach_p)
        };
        rows_p = rows_p.min(cap_rows).min(call.rows);
        if rows_p == 0 {
            self.win_cpu.fetch_add(1, Ordering::Relaxed);
            return Offer::Declined;
        }
        // The output slots, after a full piece's locals and bands, in words
        // from the shape's start (shape word 11); the last, shorter piece's
        // inputs end before them.
        let band_rows_full = if whole { call.n } else { rows_p + 2 * reach_p };
        let out_base = WINDOW_SHAPE_WORDS
            + prog.len()
            + consts_words
            + 4 * rows_p * 8
            + bands * band_rows_full * 8;
        debug_assert!(RING_HEADER_WORDS + out_base + WINDOW_OUT_SLOTS * rows_p * 8 <= ring);
        let mut band_ptrs: Vec<u32> = vec![0; bands];
        // The piece whose output is still to land: `(seq, out slot, rows, row offset)`.
        let mut in_flight: Option<(i32, u32, usize, usize)> = None;
        // With `leave`, the pieces not waited for.
        let mut left: Vec<(i32, u32, usize, usize)> = Vec::new();
        let mut o = 0usize;
        let mut piece = 0usize;
        while o < call.rows {
            let rows = rows_p.min(call.rows - o);
            let last_piece = o + rows == call.rows;
            // Band index of the piece's first reached row: `reach − reach_p + o`
            // from the band's start (`base`), whose global row is
            // `start + o − reach_p`; a whole-column band goes as it is.
            let (band_rows, skip, base) = if whole {
                (call.n, 0, call.base)
            } else {
                (
                    rows + 2 * reach_p,
                    reach - reach_p + o,
                    (call.start + o).wrapping_sub(reach_p) & mask,
                )
            };
            for (p, &(ptr, _)) in band_ptrs.iter_mut().zip(call.bands.iter()) {
                *p = ptr as usize as u32 + (skip * 32) as u32;
            }
            let locals: [u32; 4] =
                std::array::from_fn(|l| call.locals[l] as usize as u32 + (o * 32) as u32);
            let out_at = (out_base + (piece % WINDOW_OUT_SLOTS) * rows_p * 8) as u32;
            // `pnp_webgpu::window::WindowShape::to_words`'s order — the
            // protocol, transcribed as `pnp-ring.mjs` transcribes the ring's.
            let shape_words: [u32; WINDOW_SHAPE_WORDS] = [
                call.ops.len() as u32,
                call.consts_len as u32,
                call.rotations.len() as u32,
                bands as u32,
                band_rows as u32,
                rows as u32,
                base as u32,
                ((call.start + o) & mask) as u32,
                mask as u32,
                call.regs as u32,
                call.out_reg as u32,
                out_at,
                0,
                0,
                0,
                0,
            ];
            // SAFETY: the hook's contract (`pnp_prover::window::WindowCall`):
            // every pointer names that many 32-byte elements, 4-aligned; the
            // piece's slices stay inside them (checked above).
            let seq = self.window_host.submit(
                shape_words.as_ptr(),
                prog.as_ptr(),
                call.consts as *const u32,
                band_ptrs.as_ptr(),
                locals.as_ptr(),
            );
            if seq <= 0 {
                // The host drained the piece in flight and gave the ring back.
                return self.window_refused(seq);
            }
            if let Some((prev_seq, prev_at, prev_rows, prev_o)) = in_flight.take() {
                if leave && last_piece {
                    left.push((prev_seq, prev_at, prev_rows, prev_o));
                } else {
                    let rc = self.window_host.wait(
                        prev_seq,
                        prev_at,
                        prev_rows as u32,
                        (call.out as usize + prev_o * 32) as *mut u32,
                        0,
                    );
                    if rc != 0 {
                        return self.window_refused(rc);
                    }
                    self.win_gpu.fetch_add(1, Ordering::Relaxed);
                }
            }
            in_flight = Some((seq, out_at, rows, o));
            o += rows;
            piece += 1;
        }
        let (seq, out_at, rows, o) = in_flight.expect("at least one piece");
        if leave {
            left.push((seq, out_at, rows, o));
            *self.left.lock().unwrap() = Some(LeftWindow {
                pieces: left,
                out: call.out as usize,
                last_of_class: call.start + call.rows == call.n,
                thread: this_thread(),
                landed: None,
            });
            return Offer::Left;
        }
        let rc = self.window_host.wait(
            seq,
            out_at,
            rows as u32,
            (call.out as usize + o * 32) as *mut u32,
            1,
        );
        if rc != 0 {
            return self.window_refused(rc);
        }
        self.win_gpu.fetch_add(1, Ordering::Relaxed);
        Offer::Done
    }

    /// [`window_lost`](Self::window_lost) at an offer: the window is the CPU's.
    fn window_refused(&self, rc: i32) -> Offer {
        self.window_lost(rc);
        Offer::Declined
    }

    /// A window piece the host could not take: the window goes to the CPU,
    /// and a host that timed out or has no agent retires the bridge.
    fn window_lost(&self, rc: i32) -> bool {
        if rc == TIMED_OUT || rc == UNAVAILABLE {
            self.dead.store(true, Ordering::Relaxed);
        }
        self.win_cpu.fetch_add(1, Ordering::Relaxed);
        false
    }

    fn on_cpu(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        self.cpu_calls.fetch_add(1, Ordering::Relaxed);
        self.fallback.msm_g1(scalars, bases)
    }
}

/// A transform request in two halves, so the thread that runs a pass reads
/// and writes the neighbouring columns or blocks while the agent has one:
/// the host's (`pnpw_gpu_ntt_submit` / `pnpw_gpu_ntt_wait`), or a test's.
pub trait NttFlight: Send + Sync {
    /// Hand the transform of `data` (8 words an element) on the root
    /// `omega` to the agent, after the input twist whose two tables are
    /// `twist` ([`twist_tables`]) when `lo` is not 0. 0, or a code; on a
    /// code nothing is in flight.
    fn submit(&self, data: &[u32], omega: &[u32; 8], twist: &[u32], lo: u32) -> i32;
    /// The transform in flight over `data`, the elements submitted. 0, or
    /// a code with `data` as it was.
    fn wait(&self, data: &mut [u32]) -> i32;

    /// How many transforms of `n` elements one request carries, with the
    /// twist's tables for `lo` (0: none) beside them; below 2 — the
    /// default — where the host has no batches
    /// (`pnpw_gpu_ntt_many_capacity`).
    fn many_capacity(&self, _n: usize, _lo: u32) -> usize {
        1
    }
    /// Open a request for `slots` transforms of `n` elements on `omega`
    /// after `twist` (as [`submit`](Self::submit)'s). 0 with the ring this
    /// thread's until [`many_close`](Self::many_close), or a code with
    /// nothing open.
    fn many_open(
        &self,
        _slots: usize,
        _n: usize,
        _omega: &[u32; 8],
        _twist: &[u32],
        _lo: u32,
    ) -> i32 {
        UNAVAILABLE
    }
    /// The elements `data` into slot `slot` of the open request. 0, or a code.
    fn many_put(&self, _slot: usize, _data: &[u32]) -> i32 {
        UNAVAILABLE
    }
    /// The open request posted to the agent. 0, or a code.
    fn many_submit(&self) -> i32 {
        UNAVAILABLE
    }
    /// The posted request waited for. 0 with every slot transformed, or a
    /// code with none to be trusted.
    fn many_wait(&self) -> i32 {
        UNAVAILABLE
    }
    /// Slot `slot`'s transform over `data`, after a 0 wait. 0, or a code
    /// with `data` unspecified.
    fn many_take(&self, _slot: usize, _data: &mut [u32]) -> i32 {
        UNAVAILABLE
    }
    /// The open request is over: the ring is given back.
    fn many_close(&self) {}
}

/// The host imports.
struct HostNttFlight;

impl NttFlight for HostNttFlight {
    fn submit(&self, data: &[u32], omega: &[u32; 8], twist: &[u32], lo: u32) -> i32 {
        let twist = if lo == 0 {
            std::ptr::null()
        } else {
            twist.as_ptr()
        };
        // SAFETY: the slices of the import's contract; the host copies
        // them before it returns.
        unsafe {
            pnpw_gpu_ntt_submit(
                data.as_ptr(),
                (data.len() / 8) as u32,
                omega.as_ptr(),
                twist,
                lo,
            )
        }
    }
    fn wait(&self, data: &mut [u32]) -> i32 {
        // SAFETY: the elements submitted (the trait's contract), written
        // only when 0 is returned.
        unsafe { pnpw_gpu_ntt_wait(data.as_mut_ptr()) }
    }
    fn many_capacity(&self, n: usize, lo: u32) -> usize {
        // SAFETY: an import taking scalars.
        unsafe { pnpw_gpu_ntt_many_capacity(n as u32, lo) as usize }
    }
    fn many_open(&self, slots: usize, n: usize, omega: &[u32; 8], twist: &[u32], lo: u32) -> i32 {
        let twist = if lo == 0 {
            std::ptr::null()
        } else {
            twist.as_ptr()
        };
        // SAFETY: the slices of the import's contract; the host copies the
        // root and the tables before it returns.
        unsafe { pnpw_gpu_ntt_many_open(slots as u32, n as u32, omega.as_ptr(), twist, lo) }
    }
    fn many_put(&self, slot: usize, data: &[u32]) -> i32 {
        // SAFETY: the open request's `n` elements at `data`; copied before
        // the host returns.
        unsafe { pnpw_gpu_ntt_many_put(slot as u32, data.as_ptr()) }
    }
    fn many_submit(&self) -> i32 {
        // SAFETY: imports taking nothing.
        unsafe { pnpw_gpu_ntt_many_submit() }
    }
    fn many_wait(&self) -> i32 {
        // SAFETY: as above.
        unsafe { pnpw_gpu_ntt_many_wait() }
    }
    fn many_take(&self, slot: usize, data: &mut [u32]) -> i32 {
        // SAFETY: the open request's `n` elements at `data`, the caller's.
        // The host's take is a copy after a request that ran: no code.
        unsafe { pnpw_gpu_ntt_many_take(slot as u32, data.as_mut_ptr()) };
        0
    }
    fn many_close(&self) {
        // SAFETY: an import taking nothing.
        unsafe { pnpw_gpu_ntt_many_close() }
    }
}

/// The twist tables a flight's submit last carried: `[c, r]`'s words, the
/// size, and [`twist_tables`]' answer.
struct TwistTables {
    cr: [u32; 16],
    log_n: u32,
    lo: u32,
    words: Vec<u32>,
}

/// The bridge as the domain's transform flight (`pnpw_gpu_install_ntt_flight`).
impl pnp_domain::device::Flight for &'static Bridge {
    fn prepare(&self, count: usize, twist: *const u8) {
        self.ntt_prepare(count, twist);
    }
    fn submit(
        &self,
        elements: *const u8,
        count: usize,
        _log_n: u32,
        omega: *const u8,
        twist: *const u8,
    ) -> bool {
        self.ntt_submit(elements, count, omega, twist)
    }
    fn land(&self, elements: *mut u8, count: usize) -> bool {
        self.ntt_land(elements, count)
    }
    fn batch_capacity(&self, count: usize, twist: *const u8) -> usize {
        self.ntt_batch_capacity(count, twist)
    }
    fn batch_open(
        &self,
        slots: usize,
        count: usize,
        _log_n: u32,
        omega: *const u8,
        twist: *const u8,
    ) -> bool {
        self.ntt_batch_open(slots, count, omega, twist)
    }
    fn batch_put(&self, slot: usize, elements: *const u8, count: usize) -> bool {
        self.ntt_batch_put(slot, elements, count)
    }
    fn batch_run(&self) -> bool {
        self.ntt_batch_run()
    }
    fn batch_take(&self, slot: usize, elements: *mut u8, count: usize) -> bool {
        self.ntt_batch_take(slot, elements, count)
    }
    fn batch_close(&self) {
        self.ntt_batch_close()
    }
}

/// The bridge as the window loop's device (`pnpw_gpu_install_windows`).
impl pnp_prover::window::Device for Bridge {
    fn window(&self, call: &pnp_prover::window::WindowCall<'_>, leave: bool) -> Offer {
        Bridge::window(self, call, leave)
    }

    /// The window left lands: from the request that landed it first, or
    /// its pieces waited for now.
    fn collect(&self) -> bool {
        let Some(lw) = self.left.lock().unwrap().take() else {
            return false;
        };
        match lw.landed {
            Some(ok) => ok,
            None => self.land_pieces(&lw),
        }
    }
}

impl MsmBackend for Bridge {
    fn name(&self) -> &'static str {
        "webgpu-bridge"
    }

    /// A stream over the ring: routed ONCE, at its start, on the length the
    /// source announces (`pnp_accel::route_stream`; the first block when it
    /// announces none), and never re-routed block by block — the trait's
    /// default would apply the point floor to every block and the seam's
    /// zero filter before it, so a commitment streamed in blocks below the
    /// floor never reached the agent and one with a sparse block hopped to
    /// blst for it.
    ///
    /// The agent keeps no buckets across ring transfers (the ring carries
    /// one request and one answer; a persistent-bucket protocol is a
    /// protocol change in `pnp-ring.mjs`, `gpu-agent.js` and the agent
    /// crate), so each block is one request and the answers are summed —
    /// the same element as the whole-slice call. What the route buys is
    /// that the ring is used for every block of a commitment the agent can
    /// take, and that once the agent refuses a block of a stream (a block
    /// the ring cannot hold, a busy ring) the REST of that stream is blst's:
    /// a stream does not flip back. The ring must therefore be sized for the
    /// prover's MSM block (`packages/core/src/pnp-loader.mjs`, `executionProfile`
    /// with `msmBlockRows`), or every block of every stream is refused at
    /// once and the route is worth nothing — which `stream_stats` shows.
    fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> G1Projective {
        let total = blocks.total_len();
        // The source's time per block (`prep_ms`): its reads, its zero scan,
        // the bases' decode.
        let clock = pnp_prover::window::now_ms;
        let spent = |t: f64| {
            self.blocks_us
                .fetch_add(((clock() - t).max(0.0) * 1e3) as u64, Ordering::Relaxed)
        };
        // Where the stream starts, when its source can come back to it.
        let start = blocks.position();
        let t = clock();
        let Some(first) = blocks.next_block() else {
            return G1Projective::identity();
        };
        spent(t);
        assert_eq!(
            first.scalars.len(),
            first.bases.len(),
            "msm: block length mismatch"
        );
        let route = if self.dead.load(Ordering::Relaxed) {
            StreamRoute::Cpu
        } else {
            pnp_accel::route_stream(total, first.scalars.len(), self.min_points)
        };
        let mut acc = G1Projective::identity();
        let mut on_agent = route == StreamRoute::Accelerator;
        if on_agent {
            self.streams_gpu.fetch_add(1, Ordering::Relaxed);
        } else {
            self.streams_cpu.fetch_add(1, Ordering::Relaxed);
        }
        // ONE BLOCK IN FLIGHT. A block's request is two halves, and between
        // them the source prepares the next block: its scalars read, its
        // bases read and decoded, its words converted — all of which the
        // device used to wait for, block after block (`prep_ms`: 4.5 s of a
        // k=22 proof in Chrome). The ring holds the block in
        // flight, so the source's buffers are free for the next one and no
        // byte more is resident. What the ring cannot give back is a block
        // the agent then refuses, so this is for a source that can be read
        // again (`MsmBlocks::position`): the stream goes back to the refused
        // block and finishes on blst, the same element. Blocks the base
        // cache serves (a resident table's, small) keep the one-call path —
        // their bases are on the device already.
        if let Some(mut before) = start.filter(|_| on_agent && !self.cached(first.bases)) {
            let mut cur = Some(first);
            // The position the block in flight was read from.
            let mut in_flight: Option<u64> = None;
            loop {
                // This block's words, while the one before it is in flight.
                let sc = match &cur {
                    Some(j) => {
                        assert_eq!(j.scalars.len(), j.bases.len(), "msm: block length mismatch");
                        // Nothing to send for an empty or an all-zero block.
                        if j.scalars.is_empty()
                            || pnp_accel::count_zero_scalars(j.scalars) == j.scalars.len()
                        {
                            None
                        } else {
                            let mut sc = Vec::new();
                            self.scalar_words(j.scalars, &mut sc);
                            Some(sc)
                        }
                    }
                    None => None,
                };
                // The block in flight lands.
                if let Some(flown_from) = in_flight.take() {
                    let mut out = [0u32; words::POINT_WORDS];
                    let rc = self.flight.wait(&mut out);
                    if rc != 0 {
                        // Its rows are the source's alone: back to it, and
                        // blst from there.
                        self.refused(rc);
                        assert!(
                            blocks.seek(flown_from),
                            "msm: a stream that gave a position does not take it back"
                        );
                        return self.rest_on_cpu(acc, blocks);
                    }
                    acc += words::point_from_words(&out);
                    self.gpu_calls.fetch_add(1, Ordering::Relaxed);
                    self.stream_blocks_gpu.fetch_add(1, Ordering::Relaxed);
                    self.flown.fetch_add(1, Ordering::Relaxed);
                }
                let Some(j) = cur.take() else { break };
                if let Some(sc) = sc {
                    // An agent given up on since the stream was routed
                    // (another thread's request) is not asked again.
                    let rc = if self.dead.load(Ordering::Relaxed) {
                        UNAVAILABLE
                    } else {
                        self.flight_submit(&sc, words::base_words(j.bases), j.scalars.len(), 1)
                    };
                    if rc != 0 {
                        // Refused before it flew: the block is still here.
                        self.refused(rc);
                        pnp_accel::msm_g1_block_into_on(
                            &self.fallback,
                            &mut acc,
                            j.scalars,
                            j.bases,
                        );
                        self.cpu_calls.fetch_add(1, Ordering::Relaxed);
                        return self.rest_on_cpu(acc, blocks);
                    }
                    in_flight = Some(before);
                }
                // The next block, prepared under the one just sent.
                before = blocks
                    .position()
                    .expect("msm: a stream that gave a position has one");
                let t = clock();
                cur = blocks.next_block();
                if cur.is_some() {
                    spent(t);
                }
            }
            return acc;
        }
        let mut fold = |j: pnp_accel::MsmJob<'_>| {
            assert_eq!(j.scalars.len(), j.bases.len(), "msm: block length mismatch");
            if j.scalars.is_empty() {
                return;
            }
            // An all-zero block is the identity: no transfer, no request.
            if pnp_accel::count_zero_scalars(j.scalars) == j.scalars.len() {
                return;
            }
            if on_agent {
                match self.block_on_agent(j.scalars, j.bases) {
                    Some(p) => {
                        self.gpu_calls.fetch_add(1, Ordering::Relaxed);
                        self.stream_blocks_gpu.fetch_add(1, Ordering::Relaxed);
                        acc += p;
                        return;
                    }
                    None => on_agent = false,
                }
            }
            pnp_accel::msm_g1_block_into_on(&self.fallback, &mut acc, j.scalars, j.bases);
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
        };
        fold(first);
        loop {
            let t = clock();
            let Some(j) = blocks.next_block() else { break };
            spent(t);
            fold(j);
        }
        acc
    }

    /// K commitments over one base table, a shared base block at a time
    /// (`SrsSource::commit_cols`: the advice columns, the quotient's limbs).
    /// Routed once, as a stream is, on the longest column.
    ///
    /// THE BLOCK'S LAST REQUEST IN FLIGHT. A block's columns go to the agent
    /// as the step a caller used to drive itself sent them, by the seam's
    /// own decision for each (`pnp_accel::block_many_job`): the columns it
    /// keeps whole in requests of `batch_limit` jobs over the block's bases,
    /// a column it compacts — its non-zero terms and their bases copied out
    /// — as a request of its own (under the point floor, on blst), an
    /// all-zero column not at all. Each request's words are converted while
    /// the one before it is in flight; the block's last request stays with
    /// the agent while the source reads the next block — K columns' rows,
    /// their zero scan, one base block read and decoded — which the device
    /// used to wait for, block after block. So the last is the largest: a
    /// block's requests go in ascending rows × jobs, ties in the seam's
    /// order. A compacted column has fewer terms than the block's rows, so
    /// the compacted ones go first, the smallest first, and the kept groups
    /// after them, a short group before full ones. Each column is in one
    /// request of its block, and its sums are its own: the order changes
    /// no element, only how much device work the next read hides.
    ///
    /// One request in flight at a time, on the one ring. The ring holds it,
    /// so the source refills its scalar and base buffers for the next block
    /// and the words buffer is reused: nothing of a block is held twice. One
    /// compacted copy for the agent is alive at a time, from its compaction
    /// to its submit — at most the block's rows × (32 + 96) bytes, the old
    /// step's copy — and never beside the words of a request already sent:
    /// that buffer is let go first, and before it is made larger. A column
    /// compacted under the point floor is blst's: its copy, fewer rows than
    /// the floor, is summed beside the words buffer kept from before.
    ///
    /// A refusal — at a submit, or of the request in flight — sends the
    /// stream back to the refused request's block (`MsmManyBlocks::seek`:
    /// its rows are in the columns by then, not in the buffers or a copy)
    /// and the rest of it to blst; the block's partial sums are dropped, so
    /// it is recomputed whole. The same elements. The seam's stream and
    /// filter counters are bumped when a block is decided, before the
    /// request ahead of it lands, and blst's step bumps them again for the
    /// blocks it redoes: a refused stream counts the refused request's block
    /// twice, and the block read under it when that request was in flight.
    /// What does not
    /// fly takes the step a caller used to drive itself (the seam's filter
    /// and batches, then `msm_g1_many`): a stream routed to the CPU, one
    /// that cannot go back, one whose bases the base cache serves (a
    /// resident table's), and — after the request in flight has landed — a
    /// block whose columns with rows differ in length.
    ///
    /// COLUMNS THAT GO WHOLE. A stream of commitments put together only to
    /// share requests (`MsmManyBlocks::whole_jobs`: a lookup's permuted
    /// pair, two products) is sent as each of them was sent alone — whole,
    /// the filter not asked, an all-zero column not at all — on both of the
    /// agent's routes: over cached bases through `msm_g1_many`
    /// (`whole_many_into`), in the flight as kept columns. What pairing
    /// changes is the number of requests, never a job.
    fn msm_g1_many_blocks(&self, acc: &mut [G1Projective], blocks: &mut dyn MsmManyBlocks) {
        let total = blocks.total_len();
        let start = blocks.position();
        let whole = blocks.whole_jobs();
        let Some(first) = blocks.next_block() else {
            return;
        };
        let shared = first
            .iter()
            .map(|j| j.bases)
            .max_by_key(|b| b.len())
            .unwrap_or(&[]);
        let route = if self.dead.load(Ordering::Relaxed) {
            StreamRoute::Cpu
        } else {
            pnp_accel::route_stream(total, shared.len(), self.min_points)
        };
        let Some(mut from) =
            start.filter(|_| route == StreamRoute::Accelerator && !self.cached(shared))
        else {
            // Columns streamed together only to share requests
            // (`MsmManyBlocks::whole_jobs`) go as a lone column goes on the
            // agent's route — whole, the base cache's one-call path — and
            // together: `batch_limit` jobs a request.
            let whole = whole && route == StreamRoute::Accelerator;
            let step = |acc: &mut [G1Projective], jobs: &[pnp_accel::MsmJob<'_>]| {
                if whole {
                    self.whole_many_into(acc, jobs);
                } else {
                    pnp_accel::msm_g1_block_many_into_on(self, acc, jobs);
                }
            };
            step(acc, &first);
            while let Some(jobs) = blocks.next_block() {
                step(acc, &jobs);
            }
            return;
        };
        let k = acc.len();
        let batch = self.batch_limit.load(Ordering::Relaxed).max(1) as usize;
        let mut block = ManyBlock {
            part: vec![G1Projective::identity(); k],
            jobs: 0,
            requests: 0,
            cpu: 0,
        };
        let mut in_flight: Option<ManyFlight> = None;
        let mut sc: Vec<u32> = Vec::new();
        let mut out: Vec<u32> = Vec::new();
        let mut cur = Some(first);
        // The block to go back to, when the agent refused a request.
        let refused: Option<u64> = 'blocks: loop {
            let Some(jobs) = cur.take() else {
                if let Some(f) = in_flight.take() {
                    if !self.land(&f, &mut out, &mut block, acc) {
                        break 'blocks Some(f.from);
                    }
                }
                break 'blocks None;
            };
            assert_eq!(jobs.len(), k, "msm: one accumulator per job");
            for j in &jobs {
                assert_eq!(j.scalars.len(), j.bases.len(), "msm: block length mismatch");
            }
            // A block of empty columns sends nothing; the request in flight stays.
            if let Some((n, at)) = jobs
                .iter()
                .find(|j| !j.scalars.is_empty())
                .map(|j| (j.scalars.len(), j.bases.as_ptr()))
            {
                if jobs.iter().all(|j| {
                    j.scalars.is_empty()
                        || (j.scalars.len() == n && std::ptr::eq(j.bases.as_ptr(), at))
                }) {
                    // The old step's decision for every column, taken and
                    // counted by the seam: a kept column goes with the
                    // others over the block's bases, a compacted one on its
                    // own over its copy, an all-zero one nowhere.
                    let (mut kept, mut own, mut on_cpu) = (Vec::new(), Vec::new(), Vec::new());
                    for (i, j) in jobs.iter().enumerate() {
                        // Columns streamed together only to share requests
                        // (`MsmManyBlocks::whole_jobs`) fly as a lone
                        // column's block flies in `msm_g1_blocks`: whole
                        // unless all zero, the seam's filter not asked.
                        let decision = if !whole {
                            pnp_accel::block_many_job(self, j.scalars)
                        } else if live_job(j) {
                            pnp_accel::Filter::Keep
                        } else {
                            pnp_accel::Filter::AllZero
                        };
                        match decision {
                            pnp_accel::Filter::AllZero => {}
                            pnp_accel::Filter::Keep => kept.push(i),
                            // Under the floor the old step's call (`msm_g1`)
                            // was blst's, and it still is — here, while the
                            // request in flight is with the agent.
                            pnp_accel::Filter::Compact(m) if m < self.min_points => {
                                let (s, b) = pnp_accel::compact_job(j.scalars, j.bases, m);
                                on_cpu.push((i, self.fallback.msm_g1(&s, &b)));
                            }
                            pnp_accel::Filter::Compact(m) => own.push((i, m)),
                        }
                    }
                    // The block's requests, the largest last: `(columns,
                    // terms of a compacted one)`, ascending by rows × jobs
                    // — kept groups and compacted columns together, ties
                    // in the seam's order.
                    let mut requests: Vec<(&[usize], Option<usize>)> =
                        kept.chunks(batch).map(|g| (g, None)).collect();
                    requests.extend(own.iter().map(|(i, m)| (std::slice::from_ref(i), Some(*m))));
                    requests.sort_by_key(|&(cols, m)| m.unwrap_or(n) * cols.len());
                    for (r, &(cols, compacted)) in requests.iter().enumerate() {
                        // Exactly this request's words: grown job by job
                        // the buffer would double past them. A compacted
                        // column's copy lives from here to its submit: one
                        // at a time.
                        sc.clear();
                        let (rows, copy) = match compacted {
                            None => {
                                // A buffer too short for this group (a
                                // compacted request's, a short group's) is
                                // let go before the new one is made: grown,
                                // its words could be copied beside the new
                                // ones, and wasm's memory keeps that peak.
                                let need = n * cols.len() * words::SCALAR_WORDS;
                                if sc.capacity() < need {
                                    sc = Vec::new();
                                }
                                #[cfg(test)]
                                words_made(sc.capacity(), need, false);
                                sc.reserve_exact(need);
                                for &i in cols {
                                    self.scalar_words(jobs[i].scalars, &mut sc);
                                }
                                (n, None)
                            }
                            Some(m) => {
                                // The words buffer of the request before
                                // (of this block or the one before) is let
                                // go before the copy is made: both at once
                                // would be more than the old step ever held.
                                sc = Vec::new();
                                #[cfg(test)]
                                words_made(sc.capacity(), m * words::SCALAR_WORDS, true);
                                let (s, b) = pnp_accel::compact_job(
                                    jobs[cols[0]].scalars,
                                    jobs[cols[0]].bases,
                                    m,
                                );
                                sc.reserve_exact(m * words::SCALAR_WORDS);
                                self.scalar_words(&s, &mut sc);
                                (m, Some(b))
                            }
                        };
                        if let Some(f) = in_flight.take() {
                            if !self.land(&f, &mut out, &mut block, acc) {
                                break 'blocks Some(f.from);
                            }
                        }
                        // The block before this one has landed: blst's
                        // columns join this block's sums.
                        if r == 0 {
                            for (i, p) in on_cpu.drain(..) {
                                block.part[i] += p;
                                block.cpu += 1;
                            }
                        }
                        // An agent given up on since the stream was routed
                        // (the old step on a block before this one, another
                        // thread's request) is not asked again.
                        let rc = if self.dead.load(Ordering::Relaxed) {
                            UNAVAILABLE
                        } else {
                            let bases = copy.as_deref().unwrap_or(jobs[cols[0]].bases);
                            self.flight_submit(&sc, words::base_words(bases), rows, cols.len())
                        };
                        if rc != 0 {
                            self.refused(rc);
                            break 'blocks Some(from);
                        }
                        in_flight = Some(ManyFlight {
                            from,
                            jobs: cols.to_vec(),
                            last: r + 1 == requests.len(),
                        });
                    }
                    // Nothing for the agent but columns for blst: the block
                    // is theirs once the block before it has landed.
                    if requests.is_empty() && !on_cpu.is_empty() {
                        if let Some(f) = in_flight.take() {
                            if !self.land(&f, &mut out, &mut block, acc) {
                                break 'blocks Some(f.from);
                            }
                        }
                        self.cpu_calls
                            .fetch_add(on_cpu.len() as u32, Ordering::Relaxed);
                        for (i, p) in on_cpu {
                            acc[i] += p;
                        }
                    }
                } else {
                    // Not one request: the ring is this thread's until the
                    // request in flight lands, then the caller's old step.
                    if let Some(f) = in_flight.take() {
                        if !self.land(&f, &mut out, &mut block, acc) {
                            break 'blocks Some(f.from);
                        }
                    }
                    pnp_accel::msm_g1_block_many_into_on(self, acc, &jobs);
                }
            }
            // The next block, read under the request in flight.
            from = blocks
                .position()
                .expect("msm: a stream that gave a position has one");
            cur = blocks.next_block();
        };
        if let Some(back) = refused {
            assert!(
                blocks.seek(back),
                "msm: a stream that gave a position does not take it back"
            );
            // blst makes its own copies: the flight's buffers go first.
            drop(sc);
            drop(out);
            self.rest_many_on_cpu(acc, blocks);
        }
    }

    fn msm_g1_many(&self, jobs: &[pnp_accel::MsmJob<'_>]) -> Vec<G1Projective> {
        match self.split.get() {
            Some(rates) => pnp_accel::split_msm_g1_many(&Whole(self), rates, jobs),
            None => self.msm_g1_many_whole(jobs),
        }
    }

    /// With the split on (`pnpw_gpu_split`), the agent and the pool on one
    /// MSM at once (`pnp_accel::split`): the agent the first points, the
    /// CPU the rest, the two sums added — the same element.
    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        match self.split.get() {
            Some(rates) => pnp_accel::split_msm_g1(&Whole(self), rates, scalars, bases),
            None => self.msm_g1_whole(scalars, bases),
        }
    }
}

/// The bridge without its split: what the split gives its device's half.
struct Whole<'a>(&'a Bridge);

impl MsmBackend for Whole<'_> {
    fn name(&self) -> &'static str {
        "webgpu-bridge"
    }
    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        self.0.msm_g1_whole(scalars, bases)
    }
    fn msm_g1_many(&self, jobs: &[pnp_accel::MsmJob<'_>]) -> Vec<G1Projective> {
        self.0.msm_g1_many_whole(jobs)
    }
}

impl Bridge {
    /// The agent and the CPU on every MSM and batch at once from now on
    /// (`pnpw_gpu_split`), the agent's first share `first` (0.05-0.95)
    /// until both sides have been timed. Once an instance: `false` where it
    /// was on already. A stream of one column still goes to the agent whole;
    /// a K-column flight's batches (`msm_g1_many_blocks`, which asks
    /// `msm_g1_many`) are split as batches are. The agent's half is asked on
    /// the calling thread (`pnp_accel::split::both`), the pool's spawned.
    pub fn set_split(&self, first: f64) -> bool {
        self.split.set(pnp_accel::split::Rates::new(first)).is_ok()
    }

    /// The batch on the agent, as `msm_g1_many` was before the split
    /// (`Bridge::set_split`): the device's half of a split batch.
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn msm_g1_many_whole(&self, jobs: &[pnp_accel::MsmJob<'_>]) -> Vec<G1Projective> {
        let Some(first) = jobs.first() else {
            return Vec::new();
        };
        let n = first.bases.len();
        if jobs.len() < 2
            || n < self.min_points
            || self.dead.load(Ordering::Relaxed)
            || !jobs.iter().all(|j| {
                j.scalars.len() == n
                    && j.bases.len() == n
                    && std::ptr::eq(j.bases.as_ptr(), first.bases.as_ptr())
            })
        {
            return jobs
                .iter()
                .map(|j| self.msm_g1_whole(j.scalars, j.bases))
                .collect();
        }
        let mut result = Vec::with_capacity(jobs.len());
        for group in jobs.chunks(self.batch_limit.load(Ordering::Relaxed) as usize) {
            if self.dead.load(Ordering::Relaxed) {
                result.extend(group.iter().map(|j| self.on_cpu(j.scalars, j.bases)));
                continue;
            }
            let mut sc = Vec::with_capacity(n * group.len() * words::SCALAR_WORDS);
            for j in group {
                self.scalar_words(j.scalars, &mut sc);
            }
            let bs = words::base_words(first.bases);
            let mut out = vec![0; group.len() * words::POINT_WORDS];
            let rc = self.request(&sc, bs, n, group.len(), &mut out);
            if rc == 0 {
                self.gpu_calls
                    .fetch_add(group.len() as u32, Ordering::Relaxed);
                result.extend(
                    out.chunks_exact(words::POINT_WORDS)
                        .map(|w| words::point_from_words(w.try_into().expect("whole point"))),
                );
            } else {
                if rc == UNAVAILABLE || rc == TIMED_OUT {
                    self.dead.store(true, Ordering::Relaxed);
                }
                if rc == BUSY {
                    self.busy_calls
                        .fetch_add(group.len() as u32, Ordering::Relaxed);
                }
                result.extend(group.iter().map(|j| self.on_cpu(j.scalars, j.bases)));
            }
        }
        result
    }

    /// The MSM on the agent, as `msm_g1` was before the split: the
    /// device's half of a split MSM.
    fn msm_g1_whole(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
        let n = scalars.len();
        if n < self.min_points || self.dead.load(Ordering::Relaxed) {
            return self.on_cpu(scalars, bases);
        }

        let mut sc = Vec::new();
        self.scalar_words(scalars, &mut sc);
        let bs = words::base_words(bases);
        let mut out = [0u32; words::POINT_WORDS];
        // SAFETY: three slices this frame owns, with the lengths the contract
        // above names, and `out` is written only when the host returns 0.
        let rc = self.request(&sc, bs, n, 1, &mut out);
        match rc {
            0 => {
                self.gpu_calls.fetch_add(1, Ordering::Relaxed);
                words::point_from_words(&out)
            }
            // Absent or unreachable: stop asking. FAILED and BUSY do not
            // condemn the agent: one request can fail or meet contention on
            // an agent that will answer the next one.
            UNAVAILABLE | TIMED_OUT => {
                self.dead.store(true, Ordering::Relaxed);
                self.on_cpu(scalars, bases)
            }
            BUSY => {
                self.busy_calls.fetch_add(1, Ordering::Relaxed);
                self.on_cpu(scalars, bases)
            }
            _ => self.on_cpu(scalars, bases),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The K-column flight's words buffer as each request's words are made
    /// (`msm_g1_many_blocks`): `(capacity, words needed, compacted)`, the
    /// capacity before it is reserved for them — for a compacted column,
    /// before its copy is made.
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static WORDS_MADE: std::cell::RefCell<Vec<(usize, usize, bool)>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn words_made(capacity: usize, need: usize, compacted: bool) {
    WORDS_MADE.with(|w| w.borrow_mut().push((capacity, need, compacted)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff::Field;
    use group::{prime::PrimeCurveAffine, Curve, Group};
    use rand::SeedableRng;

    fn inputs(n: usize) -> (Vec<Fq>, Vec<G1Affine>) {
        let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(0x9E11 + n as u64);
        let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
        let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
        let mut bases = vec![G1Affine::identity(); n];
        G1Projective::batch_normalize(&proj, &mut bases);
        (scalars, bases)
    }

    /// The property that matters more than speed: a host with no agent still
    /// gets the right answer. Natively the import always reports UNAVAILABLE,
    /// so this exercises exactly the no-agent path.
    #[test]
    fn without_an_agent_it_still_answers_correctly() {
        let b = Bridge::new(0, None);
        let cpu = CpuBackend::default();
        for n in [1usize, 2, 17, 1024] {
            let (sc, bs) = inputs(n);
            assert_eq!(b.msm_g1(&sc, &bs), cpu.msm_g1(&sc, &bs), "n={n}");
        }
        let (gpu_calls, cpu_calls, dead) = b.stats();
        assert_eq!(gpu_calls, 0);
        assert_eq!(cpu_calls, 4);
        assert!(
            dead,
            "UNAVAILABLE should have condemned the agent on the first call"
        );
    }

    #[test]
    fn below_the_threshold_it_does_not_even_ask() {
        let b = Bridge::new(4096, None);
        let (sc, bs) = inputs(64);
        b.msm_g1(&sc, &bs);
        let (_, cpu_calls, dead) = b.stats();
        assert_eq!(cpu_calls, 1);
        assert!(
            !dead,
            "a request that was never made must not condemn the agent — \
             otherwise a prover whose first MSM is small loses the GPU for the \
             whole proof"
        );
    }

    /// A stand-in agent for a stream's flights: it answers a request from
    /// the words it was handed (so the answer is only right if the words
    /// and the bases were), job by job, holds one request at a time, and
    /// refuses on cue.
    struct MockAgent {
        held: Mutex<Option<Vec<G1Projective>>>,
        /// `(points, jobs)` of every request it took.
        sent: Mutex<Vec<(usize, usize)>>,
        submits: AtomicU32,
        waits: AtomicU32,
        refuse_submit: u32,
        refuse_wait: u32,
        refusal: i32,
    }

    impl MockAgent {
        fn new(refuse_submit: u32, refuse_wait: u32, refusal: i32) -> Box<Self> {
            Box::new(MockAgent {
                held: Mutex::new(None),
                sent: Mutex::new(Vec::new()),
                submits: AtomicU32::new(0),
                waits: AtomicU32::new(0),
                refuse_submit,
                refuse_wait,
                refusal,
            })
        }
    }

    impl Flight for MockAgent {
        fn submit(&self, scalars: &[u32], bases: &[u32], n: usize, jobs: usize) -> i32 {
            assert!((1..=4).contains(&jobs), "the ring carries one to four jobs");
            if self.submits.fetch_add(1, Ordering::Relaxed) == self.refuse_submit {
                return self.refusal;
            }
            let sc = words::scalars_from_words(scalars).expect("canonical scalar words");
            let bs = words::bases_from_words(bases).expect("whole bases");
            assert_eq!((sc.len(), bs.len()), (n * jobs, n));
            let answers = sc
                .chunks(n.max(1))
                .map(|s| CpuBackend::default().msm_g1(s, &bs))
                .collect();
            self.sent.lock().unwrap().push((n, jobs));
            let was = self.held.lock().unwrap().replace(answers);
            assert!(was.is_none(), "two requests in flight at once");
            0
        }
        // Chunk loop kept as written; `as_chunks` would only reshape it.
        #[allow(clippy::chunks_exact_to_as_chunks)]
        fn wait(&self, out: &mut [u32]) -> i32 {
            let answers = self
                .held
                .lock()
                .unwrap()
                .take()
                .expect("a wait with nothing in flight");
            assert_eq!(
                out.len(),
                answers.len() * words::POINT_WORDS,
                "room for every job's answer"
            );
            if self.waits.fetch_add(1, Ordering::Relaxed) == self.refuse_wait {
                return self.refusal;
            }
            for (w, p) in out.chunks_exact_mut(words::POINT_WORDS).zip(answers) {
                w.copy_from_slice(&words::point_words(p));
            }
            0
        }
    }

    /// One agent the test keeps a handle on, to read what it was sent.
    impl Flight for std::sync::Arc<MockAgent> {
        fn submit(&self, scalars: &[u32], bases: &[u32], n: usize, jobs: usize) -> i32 {
            (**self).submit(scalars, bases, n, jobs)
        }
        fn wait(&self, out: &mut [u32]) -> i32 {
            (**self).wait(out)
        }
    }

    const NEVER: u32 = u32::MAX;

    /// One block in flight: every block of a stream goes to the agent while
    /// the next is prepared, and the sum is the whole-slice element.
    #[test]
    fn a_stream_flies_its_blocks_and_sums_to_the_whole_slice() {
        let cpu = CpuBackend::default();
        let (mut sc, bs) = inputs(4096);
        // A block of zeros in the middle: nothing is sent for it.
        for s in &mut sc[1024..1536] {
            *s = Fq::ZERO;
        }
        let want = cpu.msm_g1(&sc, &bs);
        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
        let got = b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&sc, &bs, 512));
        assert_eq!(got, want);
        assert_eq!(b.flown(), 7, "eight blocks, one of them zeros");
        assert_eq!(b.stream_stats(), (1, 7, 0));
        let (gpu_calls, cpu_calls, dead) = b.stats();
        assert_eq!((gpu_calls, cpu_calls, dead), (7, 0, false));
        // A short last block, and a stream of one block.
        for (n, block) in [(4000usize, 512usize), (300, 512), (512, 512)] {
            let (sc, bs) = inputs(n);
            let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
            assert_eq!(
                b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&sc, &bs, block)),
                cpu.msm_g1(&sc, &bs),
                "n={n}"
            );
            assert_eq!(b.flown() as usize, n.div_ceil(block));
        }
    }

    /// The agent refuses a block that is already in flight — its rows are in
    /// the ring and nowhere in the stream's buffers, which hold the next
    /// block by then: the stream goes back to it and blst finishes, from
    /// that block on, the same element. At every block, and for a refusal
    /// at the submit (the block never flew) as well.
    #[test]
    fn a_block_refused_in_flight_is_read_again_and_finished_on_the_cpu() {
        let cpu = CpuBackend::default();
        let (sc, bs) = inputs(4096);
        let want = cpu.msm_g1(&sc, &bs);
        for at in 0..8u32 {
            let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, at, FAILED));
            assert_eq!(
                b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&sc, &bs, 512)),
                want,
                "refused in flight at block {at}"
            );
            let (gpu_calls, cpu_calls, dead) = b.stats();
            assert_eq!(
                (gpu_calls, cpu_calls),
                (at, 8 - at),
                "blocks before {at} from the agent, the rest from blst"
            );
            assert!(!dead, "a failed request does not condemn the agent");
            let b = Bridge::new(0, None).with_flight(MockAgent::new(at, NEVER, FAILED));
            assert_eq!(
                b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&sc, &bs, 512)),
                want,
                "refused at the submit of block {at}"
            );
            let (gpu_calls, cpu_calls, _) = b.stats();
            assert_eq!((gpu_calls, cpu_calls), (at, 8 - at));
        }
        // A timeout condemns the agent: the next stream is blst's from its start.
        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, 2, TIMED_OUT));
        assert_eq!(
            b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&sc, &bs, 512)),
            want
        );
        assert!(b.stats().2, "a timed-out agent is given up on");
        assert_eq!(
            b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&sc, &bs, 512)),
            want
        );
        assert_eq!(b.stream_stats(), (1, 2, 1));
    }

    /// The probe: the agent's answer for a fixed MSM, held to the pool's,
    /// and both timed. An agent that answers wrongly is seen (`agrees`), one
    /// that does not answer leaves the probe unanswered and — absent or
    /// timed out — is given up on; a disabled bridge asks nobody.
    #[test]
    fn the_probe_asks_the_device_and_checks_its_answer() {
        // The module's clock is installed once, by the first entry that arms
        // the progress sinks, and until then `now_ms` reads another anchor:
        // a probe timed across that switch — another test's proving entry on
        // its own thread — sees the clock go back and a negative time. A
        // module arms before anything else (`pnpw_abi_version`); so does
        // this test. (Seen once, under three parallel builds.)
        crate::progress::arm();
        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
        let p = b.probe(10);
        assert_eq!(p.n, 1024);
        assert!(p.answered && p.agrees, "{p:?}");
        assert!(p.gpu_ms >= 0.0 && p.cpu_ms >= 0.0);
        assert!(
            !b.stats().2,
            "a probe that was answered leaves the agent alive"
        );
        // The size is held to 2^8..2^16.
        assert_eq!(
            Bridge::new(0, None)
                .with_flight(MockAgent::new(NEVER, NEVER, FAILED))
                .probe(3)
                .n,
            256
        );

        // An agent whose answer is not the MSM.
        struct Liar;
        impl Flight for Liar {
            fn submit(&self, _: &[u32], _: &[u32], _: usize, _: usize) -> i32 {
                0
            }
            fn wait(&self, out: &mut [u32]) -> i32 {
                out.copy_from_slice(&words::point_words(G1Projective::generator()));
                0
            }
        }
        let p = Bridge::new(0, None).with_flight(Box::new(Liar)).probe(10);
        assert!(
            p.answered && !p.agrees,
            "a wrong answer is not agreement: {p:?}"
        );

        // No agent (the native imports): unanswered, and given up on.
        let b = Bridge::new(0, None);
        let p = b.probe(10);
        assert!(!p.answered && !p.agrees, "{p:?}");
        assert!(b.stats().2);
        // A refusal that is not an absence leaves the agent alive.
        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, 0, FAILED));
        assert!(!b.probe(10).answered);
        assert!(!b.stats().2);
        // Disabled: nobody is asked, and every MSM is blst's.
        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
        b.disable();
        assert!(!b.probe(10).answered);
        let (sc, bs) = inputs(1024);
        assert_eq!(b.msm_g1(&sc, &bs), CpuBackend::default().msm_g1(&sc, &bs));
        assert_eq!(b.stats().0, 0, "no request reached the agent");
    }

    /// A stand-in for the transform import: it transforms what it is
    /// handed — the twist from its two tables, then the DFT on `omega` —
    /// wrongly (without the twist, or with its first element off by one on
    /// the requests numbered in `wrong_on`, from 0) or not at all, on cue.
    /// A request whose elements are the last one's is answered from memory,
    /// so from the second on it is faster than any transform. With a
    /// `clock`, each request costs what the clock says a device request
    /// costs.
    struct StandInNtt {
        refusal: i32,
        forget_twist: bool,
        wrong_on: Vec<usize>,
        taken: std::sync::atomic::AtomicUsize,
        memo: Mutex<Option<(Vec<Fq>, Vec<Fq>)>>,
        clock: Option<std::sync::Arc<VirtualClock>>,
    }

    impl StandInNtt {
        fn new() -> Self {
            StandInNtt {
                refusal: 0,
                forget_twist: false,
                wrong_on: Vec::new(),
                taken: Default::default(),
                memo: Mutex::new(None),
                clock: None,
            }
        }
    }

    /// A probe's clock in a test, in virtual milliseconds. A device request
    /// ([`StandInNtt`] with this clock) costs `warm_ms`, and `cold_ms` more
    /// when more than `idle_ms` passed since the last one ended. A timed
    /// run in which no device request came — the pool's: the probe reads
    /// the clock before and after each run, so every second read closes
    /// one — costs `pool_ms`. Each timed run, of either side, costs
    /// `drift_ms` more than the one before it. Nothing else moves it.
    struct VirtualClock {
        warm_ms: f64,
        cold_ms: f64,
        idle_ms: f64,
        pool_ms: f64,
        drift_ms: f64,
        /// Now, the end of the last device request, reads so far, and
        /// whether a device request came since the last read.
        at: Mutex<(f64, f64, u64, bool)>,
    }

    impl VirtualClock {
        fn new(warm_ms: f64, cold_ms: f64, idle_ms: f64, pool_ms: f64) -> std::sync::Arc<Self> {
            Self::drifting(warm_ms, cold_ms, idle_ms, pool_ms, 0.0)
        }

        fn drifting(
            warm_ms: f64,
            cold_ms: f64,
            idle_ms: f64,
            pool_ms: f64,
            drift_ms: f64,
        ) -> std::sync::Arc<Self> {
            std::sync::Arc::new(VirtualClock {
                warm_ms,
                cold_ms,
                idle_ms,
                pool_ms,
                drift_ms,
                at: Mutex::new((0.0, f64::NEG_INFINITY, 0, false)),
            })
        }

        fn now(&self) -> f64 {
            let mut at = self.at.lock().unwrap();
            at.2 += 1;
            if at.2.is_multiple_of(2) && !at.3 {
                // The run this read closes is number `at.2 / 2 - 1`.
                at.0 += self.pool_ms + self.drift_ms * (at.2 / 2 - 1) as f64;
            }
            at.3 = false;
            at.0
        }

        fn device_request(&self) {
            let mut at = self.at.lock().unwrap();
            // Within run number `at.2 / 2`: its opening read is the last.
            at.0 += self.warm_ms
                + self.drift_ms * (at.2 / 2) as f64
                + if at.0 - at.1 > self.idle_ms {
                    self.cold_ms
                } else {
                    0.0
                };
            at.1 = at.0;
            at.3 = true;
        }
    }

    impl NttHost for StandInNtt {
        unsafe fn ntt(
            &self,
            data: *mut u32,
            n: u32,
            omega: *const u32,
            twist: *const u32,
            lo: u32,
        ) -> i32 {
            if self.refusal != 0 {
                return self.refusal;
            }
            let (n, log_n) = (n as usize, n.trailing_zeros());
            assert!(
                !twist.is_null() && lo == log_n.div_ceil(2),
                "the probe's transforms carry a twist"
            );
            // SAFETY: the import's contract — `n` elements of eight words
            // at `data` (the probe's `Vec<Fq>`), eight at `omega`, the two
            // tables of `twist_tables` at `twist` — in `Fq`'s own words.
            let (a, omega, words) = unsafe {
                (
                    std::slice::from_raw_parts_mut(data as *mut Fq, n),
                    std::ptr::read_unaligned(omega as *const Fq),
                    std::slice::from_raw_parts(
                        twist,
                        ((1usize << lo) + (1usize << (log_n - lo))) * 8,
                    ),
                )
            };
            let entry = |j: usize| -> Fq {
                unsafe {
                    std::mem::transmute::<[u32; 8], Fq>(words[j * 8..j * 8 + 8].try_into().unwrap())
                }
            };
            let mut memo = self.memo.lock().unwrap();
            match memo.as_ref() {
                Some((input, output)) if input[..] == a[..] => a.copy_from_slice(output),
                _ => {
                    let input = a.to_vec();
                    if !self.forget_twist {
                        for (i, v) in a.iter_mut().enumerate() {
                            *v *= entry(i & ((1 << lo) - 1)) * entry((1 << lo) + (i >> lo));
                        }
                    }
                    pnp_domain::fft(a, omega, log_n);
                    *memo = Some((input, a.to_vec()));
                }
            }
            if self
                .wrong_on
                .contains(&self.taken.fetch_add(1, Ordering::Relaxed))
            {
                a[0] += Fq::ONE;
            }
            if let Some(c) = &self.clock {
                c.device_request();
            }
            0
        }
    }

    fn with_ntt(s: StandInNtt) -> Bridge {
        let mut b = Bridge::new(0, None);
        b.ntt_host = Box::new(s);
        b
    }

    /// A stand-in for the batch imports (`pnpw_gpu_ntt_many_*`), for the
    /// batched probe: a request of up to `capacity` transforms, each the
    /// twist's tables and then the DFT on the root — slot `wrong_slot`'s
    /// first element off by one when asked —, an open refused on cue. With
    /// a `clock`, a request costs what the clock says a device request
    /// costs, whatever it carries. A transform sent on its own is a failure.
    struct StandInMany {
        capacity: usize,
        refuse_open: i32,
        wrong_slot: Option<usize>,
        clock: Option<std::sync::Arc<VirtualClock>>,
        open: Mutex<Option<ManyOpen>>,
        /// The sizes of the requests that ran, and the requests closed.
        sizes: std::sync::Arc<Mutex<Vec<usize>>>,
        closes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    struct ManyOpen {
        n: usize,
        omega: Fq,
        twist: Vec<u32>,
        lo: u32,
        slots: Vec<Option<Vec<Fq>>>,
        ran: bool,
    }

    impl StandInMany {
        fn new(capacity: usize) -> Self {
            StandInMany {
                capacity,
                refuse_open: 0,
                wrong_slot: None,
                clock: None,
                open: Mutex::new(None),
                sizes: Default::default(),
                closes: Default::default(),
            }
        }
    }

    impl NttFlight for StandInMany {
        fn submit(&self, _data: &[u32], _omega: &[u32; 8], _twist: &[u32], _lo: u32) -> i32 {
            panic!("the batched probe sent a transform on its own");
        }
        fn wait(&self, _data: &mut [u32]) -> i32 {
            panic!("the batched probe waited for a transform on its own");
        }
        fn many_capacity(&self, _n: usize, _lo: u32) -> usize {
            self.capacity
        }
        fn many_open(
            &self,
            slots: usize,
            n: usize,
            omega: &[u32; 8],
            twist: &[u32],
            lo: u32,
        ) -> i32 {
            if self.refuse_open != 0 {
                return self.refuse_open;
            }
            let log_n = n.trailing_zeros();
            assert!(
                slots >= 2 && slots <= self.capacity,
                "a request of {slots} on a ring that carries {}",
                self.capacity
            );
            assert!(
                lo == log_n.div_ceil(2)
                    && twist.len() == ((1usize << lo) + (1usize << (log_n - lo))) * 8,
                "the probe's transforms carry a twist"
            );
            let mut open = self.open.lock().unwrap();
            assert!(open.is_none(), "two requests open");
            // SAFETY: eight words in `Fq`'s own form, as the hook hands them.
            let omega = unsafe { std::mem::transmute::<[u32; 8], Fq>(*omega) };
            *open = Some(ManyOpen {
                n,
                omega,
                twist: twist.to_vec(),
                lo,
                slots: vec![None; slots],
                ran: false,
            });
            0
        }
        // Chunk loop kept as written; `as_chunks` would only reshape it.
        #[allow(clippy::chunks_exact_to_as_chunks)]
        fn many_put(&self, slot: usize, data: &[u32]) -> i32 {
            let mut open = self.open.lock().unwrap();
            let o = open.as_mut().expect("a put with nothing open");
            assert!(
                !o.ran && o.slots[slot].is_none() && data.len() == o.n * 8,
                "slot {slot} put twice, late or of another size"
            );
            // SAFETY: as `many_open`.
            o.slots[slot] = Some(
                data.chunks_exact(8)
                    .map(|w| unsafe { std::mem::transmute::<[u32; 8], Fq>(w.try_into().unwrap()) })
                    .collect(),
            );
            0
        }
        fn many_submit(&self) -> i32 {
            0
        }
        fn many_wait(&self) -> i32 {
            let mut open = self.open.lock().unwrap();
            let o = open.as_mut().expect("a wait with nothing open");
            assert!(
                !o.ran && o.slots.iter().all(Option::is_some),
                "a request run twice or with a slot not put"
            );
            let (lo, log_n, omega) = (o.lo, o.n.trailing_zeros(), o.omega);
            let twist = o.twist.clone();
            // SAFETY: as `many_open`.
            let entry = |j: usize| -> Fq {
                unsafe {
                    std::mem::transmute::<[u32; 8], Fq>(twist[j * 8..j * 8 + 8].try_into().unwrap())
                }
            };
            for (slot, a) in o.slots.iter_mut().enumerate() {
                let a = a.as_mut().unwrap();
                for (i, v) in a.iter_mut().enumerate() {
                    *v *= entry(i & ((1 << lo) - 1)) * entry((1 << lo) + (i >> lo));
                }
                pnp_domain::fft(a, omega, log_n);
                if self.wrong_slot == Some(slot) {
                    a[0] += Fq::ONE;
                }
            }
            o.ran = true;
            self.sizes.lock().unwrap().push(o.slots.len());
            if let Some(c) = &self.clock {
                c.device_request();
            }
            0
        }
        // Chunk loop kept as written; `as_chunks` would only reshape it.
        #[allow(clippy::chunks_exact_to_as_chunks)]
        fn many_take(&self, slot: usize, data: &mut [u32]) -> i32 {
            let open = self.open.lock().unwrap();
            let o = open.as_ref().expect("a take with nothing open");
            assert!(o.ran, "a take before the request ran");
            for (w, v) in data
                .chunks_exact_mut(8)
                .zip(o.slots[slot].as_ref().unwrap())
            {
                // SAFETY: as `many_open`.
                w.copy_from_slice(&unsafe { std::mem::transmute::<Fq, [u32; 8]>(*v) });
            }
            0
        }
        fn many_close(&self) {
            self.open
                .lock()
                .unwrap()
                .take()
                .expect("a close with nothing open");
            self.closes.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn with_many(s: StandInMany) -> Bridge {
        let b = Bridge::new(0, None).with_ntt_flight(Box::new(s));
        b.set_ntt_many(true);
        b
    }

    /// The batched probe: the batch a list goes in on the host's ring, a
    /// device run one request and its time the request's divided by its
    /// transforms; every slot of each block's first request held to the
    /// CPU's. Where there are no batches to ask about — the switch off, a
    /// ring that carries one, a request declined — it answers nothing, and
    /// nothing is given up.
    #[test]
    fn the_batched_probe_times_a_lists_batch_and_holds_every_slot_to_the_cpu() {
        // A list of 21 on a ring that carries 19, 9, 4 (the product's at
        // 2^13, 2^14, 2^15), 2, the whole list, more.
        assert_eq!(
            [19usize, 9, 4, 2, 21, 100].map(probe_batch_of),
            [11, 7, 4, 2, 21, 21]
        );

        // The switch off: there are no batches to ask about, nobody is asked.
        let many = StandInMany::new(9);
        let (sizes, closes) = (many.sizes.clone(), many.closes.clone());
        let b = Bridge::new(0, None).with_ntt_flight(Box::new(many));
        let p = b.probe_ntt_many(10, 0);
        assert!(!p.answered && sizes.lock().unwrap().is_empty(), "{p:?}");
        // On: two blocks of five requests of seven transforms.
        b.set_ntt_many(true);
        let p = b.probe_ntt_many(10, 0);
        assert_eq!((p.n, p.kept, p.batch), (1 << 10, NTT_PROBE_KEPT, 7));
        assert!(p.answered && p.agrees, "{p:?}");
        assert_eq!(
            (
                p.gpu_runs.len(),
                p.cpu_runs.len(),
                p.gpu_first_ms.len(),
                p.cpu_first_ms.len()
            ),
            (8, 8, 2, 2)
        );
        assert_eq!(*sizes.lock().unwrap(), vec![7; 10]);
        assert_eq!(closes.load(Ordering::Relaxed), 10, "every request closed");
        assert_eq!(b.ntt_stats(), (70, 0));
        assert_eq!(b.ntt_batch_stats(), (10, 70, 0));
        assert!(!b.stats().2);
        assert!(p.json().ends_with(",\"batch\":7}"), "{}", p.json());
        // The single probe's answer says one a request.
        assert!(with_ntt(StandInNtt::new())
            .probe_ntt(10, 0)
            .json()
            .ends_with(",\"batch\":1}"));

        // A device whose request costs 3 ms against a pool's 2 ms a
        // transform (virtual): one transform a request loses — the single
        // probe's case above —, seven a request win.
        let clock = VirtualClock::new(3.0, 0.0, 0.0, 2.0);
        let b = with_many(StandInMany {
            clock: Some(clock.clone()),
            ..StandInMany::new(9)
        });
        let p = b.probe_ntt_with(10, 0, true, &|| clock.now());
        assert!(p.answered && p.agrees, "{p:?}");
        assert_eq!(p.gpu_runs, vec![3.0 / 7.0; 2 * NTT_PROBE_KEPT]);
        assert_eq!(p.gpu_first_ms, vec![3.0 / 7.0; 2]);
        assert_eq!(p.cpu_runs, vec![2.0; 2 * NTT_PROBE_KEPT]);
        assert!(p.gpu_ms < p.cpu_ms, "{p:?}");

        // One slot answered wrongly — a lane of the device's off — is not
        // agreement, whichever slot.
        for wrong in [0usize, 3, 6] {
            let p = with_many(StandInMany {
                wrong_slot: Some(wrong),
                ..StandInMany::new(9)
            })
            .probe_ntt_many(10, 0);
            assert!(p.answered && !p.agrees, "slot {wrong} wrong: {p:?}");
        }

        // A request declined at its open, not an absence: unanswered,
        // counted, the agent alive.
        let b = with_many(StandInMany {
            refuse_open: FAILED,
            ..StandInMany::new(9)
        });
        let p = b.probe_ntt_many(10, 0);
        assert!(
            !p.answered && p.gpu_runs.is_empty() && p.gpu_ms == 0.0,
            "{p:?}"
        );
        assert_eq!(b.ntt_batch_stats(), (0, 0, 1));
        assert!(!b.stats().2);
        // An absence is given up on.
        let b = with_many(StandInMany {
            refuse_open: UNAVAILABLE,
            ..StandInMany::new(9)
        });
        assert!(!b.probe_ntt_many(10, 0).answered);
        assert!(b.stats().2);
        // A ring that carries one transform of this size: nothing to ask.
        let many = StandInMany::new(1);
        let sizes = many.sizes.clone();
        let b = with_many(many);
        assert!(!b.probe_ntt_many(10, 0).answered);
        assert!(sizes.lock().unwrap().is_empty() && !b.stats().2);
        // Disabled: nobody is asked.
        let many = StandInMany::new(9);
        let sizes = many.sizes.clone();
        let b = with_many(many);
        b.disable();
        assert!(!b.probe_ntt_many(10, 0).answered);
        assert!(sizes.lock().unwrap().is_empty());
    }

    /// The transform probe: the paged prover's one-block class transform on
    /// the device through the bridge's own path and on the CPU, both
    /// timed, the device's elements held to the CPU's. A device that is
    /// right and faster wins; a slower one is timed as slower; one that
    /// forgets the twist is seen (`agrees`); one that refuses leaves the
    /// probe unanswered — given up on only when absent; a disabled bridge
    /// asks nobody. Each side runs `2 · (kept + 1)` times.
    #[test]
    fn the_transform_probe_times_both_sides_and_holds_the_device_to_the_cpu() {
        let b = with_ntt(StandInNtt::new());
        let p = b.probe_ntt(14, 0);
        assert_eq!((p.n, p.kept), (1 << 14, NTT_PROBE_KEPT));
        assert!(p.answered && p.agrees, "{p:?}");
        assert!(
            p.gpu_ms < p.cpu_ms,
            "a device answering from memory is the faster: {p:?}"
        );
        assert_eq!(
            (
                p.gpu_runs.len(),
                p.cpu_runs.len(),
                p.gpu_first_ms.len(),
                p.cpu_first_ms.len()
            ),
            (8, 8, 2, 2)
        );
        assert_eq!(
            b.ntt_stats(),
            (10, 0),
            "two blocks of five requests, each taken"
        );
        assert!(!b.stats().2);

        let clock = VirtualClock::new(3.0, 0.0, 0.0, 2.0);
        let p = with_ntt(StandInNtt {
            clock: Some(clock.clone()),
            ..StandInNtt::new()
        })
        .probe_ntt_on(10, 0, &|| clock.now());
        assert!(p.answered && p.agrees, "{p:?}");
        assert_eq!(
            (p.gpu_ms, p.cpu_ms),
            (3.0, 2.0),
            "a device that takes 3 ms against a pool's 2 is the slower: {p:?}"
        );

        let p = with_ntt(StandInNtt {
            forget_twist: true,
            ..StandInNtt::new()
        })
        .probe_ntt(10, 0);
        assert!(
            p.answered && !p.agrees,
            "a transform without the twist is not agreement: {p:?}"
        );

        // A host's `kept`, and its cap.
        let b = with_ntt(StandInNtt::new());
        let p = b.probe_ntt(10, 2);
        assert_eq!((p.kept, p.gpu_runs.len(), p.cpu_runs.len()), (2, 4, 4));
        assert_eq!(b.ntt_stats(), (6, 0));
        assert_eq!(
            with_ntt(StandInNtt::new()).probe_ntt(4, 1000).kept,
            NTT_PROBE_KEPT_MAX
        );

        // A refusal that is not an absence: one request, unanswered, alive.
        let b = with_ntt(StandInNtt {
            refusal: FAILED,
            ..StandInNtt::new()
        });
        let p = b.probe_ntt(10, 0);
        assert!(
            !p.answered && p.gpu_runs.is_empty() && p.gpu_ms == 0.0,
            "{p:?}"
        );
        assert_eq!(b.ntt_stats(), (0, 1));
        assert!(!b.stats().2);
        // No agent (the native import): unanswered, and given up on.
        let b = Bridge::new(0, None);
        assert!(!b.probe_ntt(10, 0).answered);
        assert!(b.stats().2);
        // Disabled: nobody is asked.
        let b = with_ntt(StandInNtt::new());
        b.disable();
        assert!(!b.probe_ntt(10, 0).answered);
        assert_eq!(b.ntt_stats(), (0, 0));
        // The size is held to 2^2..2^FFT_CACHE_MAX_LOG_N.
        assert_eq!(with_ntt(StandInNtt::new()).probe_ntt(0, 0).n, 4);
        assert_eq!(
            Bridge::new(0, None).probe_ntt(40, 0).n,
            1 << pnp_domain::FFT_CACHE_MAX_LOG_N
        );
    }

    /// A device whose request after an idle stretch costs more than one
    /// right after another: 1 ms warm, 2.5 ms after more than 0.5 ms
    /// without a request, against a pool's 2 ms (virtual). Taking turns
    /// with the pool, as the probe did before, every device run follows
    /// the pool's and the fastest is 2.5 ms: the pool wins. In blocks, the
    /// cold run opens each device block and is set apart; the samples are
    /// warm, and the device wins.
    #[test]
    fn the_transform_probe_times_the_device_back_to_back_as_a_proof_does() {
        let (warm, cold, idle, pool) = (1.0, 1.5, 0.5, 2.0);
        let clock = VirtualClock::new(warm, cold, idle, pool);
        let b = with_ntt(StandInNtt {
            clock: Some(clock.clone()),
            ..StandInNtt::new()
        });
        let p = b.probe_ntt_on(10, 0, &|| clock.now());
        assert!(p.answered && p.agrees, "{p:?}");
        assert_eq!(p.gpu_runs, vec![warm; 2 * NTT_PROBE_KEPT]);
        assert_eq!(
            p.gpu_first_ms,
            vec![warm + cold; 2],
            "each device block opens cold"
        );
        assert_eq!(p.cpu_runs, vec![pool; 2 * NTT_PROBE_KEPT]);
        assert_eq!(p.cpu_first_ms, vec![pool; 2]);
        assert!(p.gpu_ms < p.cpu_ms, "{p:?}");

        // The order before, on the same device and a fresh clock: one run
        // a side in turn, three times, the fastest of each.
        let clock = VirtualClock::new(warm, cold, idle, pool);
        let b = with_ntt(StandInNtt {
            clock: Some(clock.clone()),
            ..StandInNtt::new()
        });
        let d = pnp_domain::Domain::<Fq>::new(3, 10);
        let (omega, twist) = (d.omega(), [Fq::ONE, d.class_shift(1)]);
        let mut a = vec![Fq::ONE; 1 << 10];
        let (mut gpu, mut cpu) = (f64::INFINITY, f64::INFINITY);
        for _ in 0..3 {
            let t = clock.now();
            assert!(b.ntt(
                a.as_mut_ptr() as *mut u8,
                a.len(),
                &omega as *const Fq as *const u8,
                twist.as_ptr() as *const u8
            ));
            gpu = gpu.min(clock.now() - t);
            // The pool's run, as the clock charges one.
            let t = clock.now();
            cpu = cpu.min(clock.now() - t);
        }
        assert_eq!((gpu, cpu), (warm + cold, pool));
        assert!(gpu > cpu, "taking turns, the pool would have won");
    }

    /// A drift over the probe — every run, of either side, 0.25 ms (virtual)
    /// slower than the one before — falls on both sides alike: a device and
    /// a pool of the same cost have the same mean. The blocks' first runs
    /// are runs 0 and 15 of the twenty on the device, 5 and 10 on the pool.
    #[test]
    fn the_transform_probe_orders_its_blocks_device_pool_pool_device() {
        let clock = VirtualClock::drifting(2.0, 0.0, f64::INFINITY, 2.0, 0.25);
        let b = with_ntt(StandInNtt {
            clock: Some(clock.clone()),
            ..StandInNtt::new()
        });
        let p = b.probe_ntt_on(10, 0, &|| clock.now());
        assert!(p.answered && p.agrees, "{p:?}");
        let run = |i: f64| 2.0 + 0.25 * i;
        assert_eq!(p.gpu_first_ms, vec![run(0.0), run(15.0)], "{p:?}");
        assert_eq!(p.cpu_first_ms, vec![run(5.0), run(10.0)], "{p:?}");
        assert_eq!((p.gpu_ms, p.cpu_ms), (run(10.0), run(10.0)), "{p:?}");
    }

    /// Every answer of the device is held to the pool's: one wrong on any
    /// request is seen, whichever comparison alone sees it — the first
    /// block wrong throughout (its runs agree with each other, not with the
    /// pool), one warm run of the first block (agrees with the pool, not
    /// with the block's first), the first of the last block (the pool's
    /// answer is known by then), and the very first request, set apart.
    #[test]
    fn the_transform_probe_holds_every_device_answer_to_the_pool() {
        let k = NTT_PROBE_KEPT;
        for wrong_on in [(0..=k).collect::<Vec<_>>(), vec![2], vec![k + 1], vec![0]] {
            let b = with_ntt(StandInNtt {
                wrong_on: wrong_on.clone(),
                ..StandInNtt::new()
            });
            let p = b.probe_ntt(10, 0);
            assert!(p.answered && !p.agrees, "wrong on {wrong_on:?}: {p:?}");
            assert_eq!(
                b.ntt_stats(),
                (2 * (k as u32 + 1), 0),
                "every request is taken: {wrong_on:?}"
            );
        }
    }

    /// The export as a host reaches it: the progress channel armed, as the
    /// loader's `pnpw_abi_version` arms it, and a bridge installed. The
    /// probe's CPU side reports its passes to the channel, whose census
    /// reads the installed bridge, so the export must not hold the bridge's
    /// lock through the probe. Its JSON is what `gpuProbeNtt` parses: the
    /// MSM probe's five fields first, the times the means of the runs, then
    /// `kept` and every run.
    #[test]
    fn the_transform_probe_export_answers_with_the_progress_channel_armed() {
        let _g = crate::test_lock::serial();
        crate::pnpw_abi_version();
        let mut b = Bridge::new(0, None);
        b.ntt_host = Box::new(StandInNtt::new());
        let b: &'static Bridge = Box::leak(Box::new(b));
        let before = (*crate::lock(&crate::BRIDGE)).replace(b);
        // The module's default `kept`, then a host's.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for kept in [0, 2] {
                let len = crate::pnpw_gpu_probe_ntt(10, kept);
                let _ = tx.send((len, crate::lock(&crate::RESULT).clone()));
            }
        });
        let answers: Vec<(i32, String)> = (0..2)
            .map_while(|_| rx.recv_timeout(std::time::Duration::from_secs(20)).ok())
            .collect();
        *crate::lock(&crate::BRIDGE) = before;
        let [(len, json), (_, json2)] = &answers[..] else {
            panic!("pnpw_gpu_probe_ntt did not return in 20 s");
        };
        assert_eq!(*len as usize, json.len());
        assert!(json.starts_with("{\"n\":1024,\"gpu_ms\":"), "{json}");
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(
            (
                v["answered"].as_bool(),
                v["agrees"].as_bool(),
                v["kept"].as_u64()
            ),
            (Some(true), Some(true), Some(NTT_PROBE_KEPT as u64)),
            "{json}"
        );
        let runs = |k: &str| {
            v[k].as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_f64().unwrap())
                .collect::<Vec<f64>>()
        };
        for (side, mean) in [("gpu", "gpu_ms"), ("cpu", "cpu_ms")] {
            let kept = runs(&format!("{side}_runs"));
            assert_eq!(
                (kept.len(), runs(&format!("{side}_first_ms")).len()),
                (2 * NTT_PROBE_KEPT, 2),
                "{json}"
            );
            let m = kept.iter().sum::<f64>() / kept.len() as f64;
            assert!(
                (v[mean].as_f64().unwrap() - m).abs() <= 1e-3,
                "{mean} is the mean of the kept runs: {json}"
            );
        }
        // A host's `kept` reaches the probe, two blocks of three requests a
        // side after the default's two of five.
        let v: serde_json::Value = serde_json::from_str(json2).unwrap();
        assert_eq!(v["kept"].as_u64(), Some(2), "{json2}");
        assert_eq!(
            (
                v["gpu_runs"].as_array().map(Vec::len),
                v["cpu_runs"].as_array().map(Vec::len)
            ),
            (Some(4), Some(4)),
            "{json2}"
        );
        assert_eq!(b.ntt_stats(), (10 + 6, 0), "each request taken");

        // Unanswered: the five fields, `kept`, and empty runs.
        let v: serde_json::Value =
            serde_json::from_str(&NttProbe::unanswered(0, 0).json()).unwrap();
        assert_eq!(
            (
                v["n"].as_u64(),
                v["answered"].as_bool(),
                v["gpu_runs"].as_array().map(Vec::len)
            ),
            (Some(0), Some(false), Some(0))
        );
    }

    /// A source that cannot be read again is never left with a block in
    /// flight: it takes the one-call path, block by block, as before.
    #[test]
    fn a_stream_that_cannot_go_back_is_not_flown() {
        struct Forward<'a>(pnp_accel::SliceBlocks<'a>);
        impl MsmBlocks for Forward<'_> {
            fn next_block(&mut self) -> Option<pnp_accel::MsmJob<'_>> {
                self.0.next_block()
            }
            fn total_len(&self) -> Option<usize> {
                self.0.total_len()
            }
        }
        let cpu = CpuBackend::default();
        let (sc, bs) = inputs(2048);
        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
        let got = b.msm_g1_blocks(&mut Forward(pnp_accel::SliceBlocks::new(&sc, &bs, 512)));
        assert_eq!(got, cpu.msm_g1(&sc, &bs));
        assert_eq!(b.flown(), 0, "no position, no flight");
    }

    /// K columns over one base table in blocks of `block` rows, the shape
    /// `SrsSource::commit_cols` streams: every job of a block borrows the
    /// same base slice, a shorter column its prefix. Blocks of zeros are
    /// yielded too, so the bridge meets them.
    struct Columns<'a> {
        cols: Vec<&'a [Fq]>,
        bases: &'a [G1Affine],
        block: usize,
        pos: usize,
        again: bool,
        whole: bool,
    }

    impl<'a> Columns<'a> {
        fn new(cols: &'a [Vec<Fq>], bases: &'a [G1Affine], block: usize) -> Self {
            Columns {
                cols: cols.iter().map(|c| c.as_slice()).collect(),
                bases,
                block,
                pos: 0,
                again: true,
                whole: false,
            }
        }
    }

    impl MsmManyBlocks for Columns<'_> {
        fn next_block(&mut self) -> Option<Vec<pnp_accel::MsmJob<'_>>> {
            let longest = self.cols.iter().map(|c| c.len()).max().unwrap_or(0);
            if self.pos >= longest {
                return None;
            }
            let at = self.pos;
            self.pos += self.block;
            let bases = &self.bases[at..];
            Some(
                self.cols
                    .iter()
                    .map(|c| {
                        let l = c.len().saturating_sub(at).min(self.block);
                        pnp_accel::MsmJob {
                            scalars: &c[at.min(c.len())..at.min(c.len()) + l],
                            bases: &bases[..l],
                        }
                    })
                    .collect(),
            )
        }
        fn total_len(&self) -> Option<usize> {
            self.cols.iter().map(|c| c.len()).max()
        }
        fn position(&self) -> Option<u64> {
            self.again.then_some(self.pos as u64)
        }
        fn seek(&mut self, position: u64) -> bool {
            if !self.again || position > self.pos as u64 {
                return false;
            }
            self.pos = position as usize;
            true
        }
        fn whole_jobs(&self) -> bool {
            self.whole
        }
    }

    /// Each column's commitment, whole, on blst.
    fn columns_want(cols: &[Vec<Fq>], bases: &[G1Affine]) -> Vec<G1Projective> {
        cols.iter()
            .map(|c| CpuBackend::default().msm_g1(c, &bases[..c.len()]))
            .collect()
    }

    fn columns_got(
        b: &Bridge,
        cols: &[Vec<Fq>],
        bases: &[G1Affine],
        block: usize,
    ) -> Vec<G1Projective> {
        let mut acc = vec![G1Projective::identity(); cols.len()];
        b.msm_g1_many_blocks(&mut acc, &mut Columns::new(cols, bases, block));
        acc
    }

    /// `k` dense columns of `n` rows over one table.
    fn columns(k: usize, n: usize) -> (Vec<Vec<Fq>>, Vec<G1Affine>) {
        let (_, bases) = inputs(n);
        let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(0xC015 + (k * n) as u64);
        (
            (0..k)
                .map(|_| (0..n).map(|_| Fq::random(&mut r)).collect())
                .collect(),
            bases,
        )
    }

    /// Five columns of eight blocks of 512 rows over one table: dense; every
    /// other row zero (compacted, 256 a block); all zeros; one row in 16
    /// zero (kept whole: under the guard's 1/8); three rows in four zero
    /// (compacted, 128 a block). Block 6 is zeros in every column, and in
    /// block 7 only the last column has terms.
    fn sparse_columns() -> (Vec<Vec<Fq>>, Vec<G1Affine>) {
        let (mut cols, bs) = columns(5, 4096);
        for (r, x) in cols[1].iter_mut().enumerate() {
            if r % 2 == 1 {
                *x = Fq::ZERO;
            }
        }
        cols[2].fill(Fq::ZERO);
        for (r, x) in cols[3].iter_mut().enumerate() {
            if r % 16 == 5 {
                *x = Fq::ZERO;
            }
        }
        for (r, x) in cols[4].iter_mut().enumerate() {
            if r % 4 != 0 {
                *x = Fq::ZERO;
            }
        }
        for (c, col) in cols.iter_mut().enumerate() {
            col[3072..3584].fill(Fq::ZERO);
            if c != 4 {
                col[3584..].fill(Fq::ZERO);
            }
        }
        (cols, bs)
    }

    /// The step the flight replaced, on a backend that records what it was
    /// asked — `(points, jobs)` a call, as the bridge would have been asked
    /// (it does not fuse batches either).
    fn old_step_sends(cols: &[Vec<Fq>], bases: &[G1Affine]) -> Vec<(usize, usize)> {
        struct Rec(Mutex<Vec<(usize, usize)>>);
        impl MsmBackend for Rec {
            fn name(&self) -> &'static str {
                "recorder"
            }
            fn msm_g1(&self, s: &[Fq], b: &[G1Affine]) -> G1Projective {
                self.0.lock().unwrap().push((s.len(), 1));
                CpuBackend::default().msm_g1(s, b)
            }
            fn msm_g1_many(&self, jobs: &[pnp_accel::MsmJob<'_>]) -> Vec<G1Projective> {
                assert!(jobs
                    .iter()
                    .all(|j| j.scalars.len() == jobs[0].scalars.len()));
                self.0
                    .lock()
                    .unwrap()
                    .push((jobs[0].scalars.len(), jobs.len()));
                jobs.iter()
                    .map(|j| CpuBackend::default().msm_g1(j.scalars, j.bases))
                    .collect()
            }
        }
        let rec = Rec(Mutex::new(Vec::new()));
        let mut acc = vec![G1Projective::identity(); cols.len()];
        let mut src = Columns::new(cols, bases, 512);
        while let Some(jobs) = src.next_block() {
            pnp_accel::msm_g1_block_many_into_on(&rec, &mut acc, &jobs);
        }
        assert_eq!(acc, columns_want(cols, bases));
        rec.0.into_inner().unwrap()
    }

    /// Points a job, sorted: what a list of `(points, jobs)` requests sent.
    fn per_job(sent: &[(usize, usize)]) -> Vec<usize> {
        let mut v: Vec<usize> = sent
            .iter()
            .flat_map(|&(n, j)| std::iter::repeat_n(n, j))
            .collect();
        v.sort_unstable();
        v
    }

    /// A column the seam's filter compacts goes compacted, as a request of
    /// its own over its copy; the columns it keeps go together over the
    /// block's bases, `batch_limit` a request; an all-zero column sends
    /// nothing — the points a job the old step sent, at every limit, and
    /// every column its element. A block's requests go in ascending rows ×
    /// jobs: the compacted 128 and 256 before the kept columns' 512 a job.
    #[test]
    fn k_columns_fly_as_the_seams_filter_decides() {
        let (cols, bs) = sparse_columns();
        let want = columns_want(&cols, &bs);
        let old = old_step_sends(&cols, &bs);
        assert_eq!(
            per_job(&old),
            [vec![128; 7], vec![256; 6], vec![512; 12]].concat(),
            "the old step: {old:?}"
        );
        for batch in [4u32, 2, 1] {
            let agent = std::sync::Arc::<MockAgent>::from(MockAgent::new(NEVER, NEVER, FAILED));
            let b = Bridge::new(0, None).with_flight(Box::new(agent.clone()));
            b.configure(batch, 0);
            assert_eq!(columns_got(&b, &cols, &bs, 512), want, "batch {batch}");
            let sent = agent.sent.lock().unwrap().clone();
            assert_eq!(
                per_job(&sent),
                per_job(&old),
                "batch {batch}: the old step's points a job"
            );
            let kept: &[(usize, usize)] = if batch == 1 {
                &[(512, 1), (512, 1)]
            } else {
                &[(512, 2)]
            };
            let block = [&[(128, 1), (256, 1)][..], kept].concat();
            let mut blocks = vec![block; 6];
            blocks.push(vec![(128, 1)]);
            assert_eq!(
                sent,
                blocks.concat(),
                "batch {batch}: the requests, in order"
            );
            assert_eq!(b.flown() as usize, sent.len(), "batch {batch}");
            assert_eq!(b.stats(), (6 * 4 + 1, 0, false), "batch {batch}");
        }
    }

    /// A refusal at every submit and of every request in flight — a block's
    /// compacted columns, its kept ones (the last of a block in flight while
    /// the next is read), the stream's last request — sends the stream back
    /// to the refused request's block, whose rows are in the columns, and
    /// the rest to blst: every column its element.
    #[test]
    fn a_compacted_request_refused_goes_back_to_its_block_and_finishes_on_the_cpu() {
        let (cols, bs) = sparse_columns();
        let want = columns_want(&cols, &bs);
        // Three requests a block in blocks 0-5, one in block 7.
        for at in 0..19u32 {
            let block = at / 3;
            for (refuse_submit, refuse_wait, what) in
                [(NEVER, at, "in flight"), (at, NEVER, "at the submit")]
            {
                let b = Bridge::new(0, None).with_flight(MockAgent::new(
                    refuse_submit,
                    refuse_wait,
                    FAILED,
                ));
                assert_eq!(
                    columns_got(&b, &cols, &bs, 512),
                    want,
                    "request {at} refused {what}"
                );
                let (gpu_calls, cpu_calls, dead) = b.stats();
                assert_eq!(
                    (gpu_calls, cpu_calls),
                    (4 * block, 4 * (6 - block) + 1),
                    "request {at} refused {what}"
                );
                assert_eq!(b.flown(), 3 * block);
                assert!(!dead);
            }
        }
    }

    /// A compacted column under the point floor is blst's, as the old
    /// step's single call was — beside the request in flight, and counted
    /// with its block; a block with nothing else (block 7) waits for the
    /// block before it to land. Refused anywhere, the same elements. The
    /// compacted 256 goes before the kept pair's 2 × 512.
    #[test]
    fn a_compacted_column_under_the_floor_is_blsts() {
        let (cols, bs) = sparse_columns();
        let want = columns_want(&cols, &bs);
        let agent = std::sync::Arc::<MockAgent>::from(MockAgent::new(NEVER, NEVER, FAILED));
        let b = Bridge::new(200, None).with_flight(Box::new(agent.clone()));
        assert_eq!(columns_got(&b, &cols, &bs, 512), want);
        assert_eq!(
            *agent.sent.lock().unwrap(),
            [(256usize, 1usize), (512, 2)].repeat(6)
        );
        assert_eq!((b.flown(), b.stats()), (12, (6 * 3, 6 + 1, false)));
        // Two requests a block in blocks 0-5; the last of block 5 lands in block 7.
        for at in 0..12u32 {
            let block = at / 2;
            for (refuse_submit, refuse_wait, what) in
                [(NEVER, at, "in flight"), (at, NEVER, "at the submit")]
            {
                let b = Bridge::new(200, None).with_flight(MockAgent::new(
                    refuse_submit,
                    refuse_wait,
                    FAILED,
                ));
                assert_eq!(
                    columns_got(&b, &cols, &bs, 512),
                    want,
                    "request {at} refused {what}"
                );
                let (gpu_calls, cpu_calls, _) = b.stats();
                assert_eq!(
                    (gpu_calls, cpu_calls),
                    (3 * block, block + 4 * (6 - block) + 1),
                    "request {at} refused {what}"
                );
                assert_eq!(b.flown(), 2 * block);
            }
        }
    }

    /// Five columns of four blocks of 512 rows: dense; one row in four live
    /// in blocks 0-1 and one in two in blocks 2-3; dense; dense; one in two
    /// live in blocks 0-1 and one in four in blocks 2-3.
    // The index is used as a value as well, so the loop stays an index loop.
    #[allow(clippy::needless_range_loop)]
    fn largest_last_columns() -> (Vec<Vec<Fq>>, Vec<G1Affine>) {
        let (mut cols, bs) = columns(5, 2048);
        for r in 0..2048 {
            let (sparse, half) = if r < 1024 { (1, 4) } else { (4, 1) };
            if r % 4 != 0 {
                cols[sparse][r] = Fq::ZERO;
            }
            if r % 2 == 1 {
                cols[half][r] = Fq::ZERO;
            }
        }
        (cols, bs)
    }

    /// The flight's words buffer is let go before a compacted column's copy
    /// is made and before it is made larger: no request's words or copy are
    /// made beside the words of one before it. Over both sets of columns,
    /// at every limit, where a compacted request follows a block's kept
    /// group and a kept group follows a smaller request; every column its
    /// element.
    #[test]
    fn the_words_buffer_is_let_go_before_a_copy_or_a_larger_request() {
        for (set, (cols, bs)) in [
            ("sparse", sparse_columns()),
            ("largest last", largest_last_columns()),
        ] {
            let want = columns_want(&cols, &bs);
            for batch in [4u32, 2, 1] {
                let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
                b.configure(batch, 0);
                WORDS_MADE.with(|w| w.borrow_mut().clear());
                assert_eq!(
                    columns_got(&b, &cols, &bs, 512),
                    want,
                    "{set}, batch {batch}"
                );
                let made = WORDS_MADE.with(|w| w.take());
                assert_eq!(
                    made.len(),
                    b.flown() as usize,
                    "{set}, batch {batch}: one a request"
                );
                for (r, &(capacity, need, compacted)) in made.iter().enumerate() {
                    if compacted {
                        assert_eq!(
                            capacity, 0,
                            "{set}, batch {batch}, request {r}: a copy beside a words buffer"
                        );
                    } else {
                        assert!(
                            capacity == 0 || capacity >= need,
                            "{set}, batch {batch}, request {r}: {capacity} words grown to {need}"
                        );
                    }
                }
                assert!(
                    made.windows(2).any(|p| !p[0].2 && p[1].2),
                    "{set}, batch {batch}: a copy after a kept group"
                );
                assert!(
                    made.windows(2).any(|p| !p[1].2 && p[1].1 > p[0].1),
                    "{set}, batch {batch}: a kept group after a smaller request"
                );
            }
        }
    }

    /// The largest request of a block is its last, whatever the seam's
    /// order: five columns of four blocks of 512 rows — dense; one row in
    /// four live in blocks 0-1 and one in two in blocks 2-3 (compacted, 128
    /// then 256 a block); dense; dense; one in two live in blocks 0-1 and
    /// one in four in blocks 2-3 (256 then 128). The two compacted columns
    /// go in their columns' order in blocks 0-1 and against it in blocks
    /// 2-3, and the kept columns' short group goes before a full one. Every
    /// column its element at every limit, the old step's points a job, and
    /// refused at every submit and in every flight the same elements.
    #[test]
    fn a_blocks_largest_request_flies_last() {
        let (cols, bs) = largest_last_columns();
        let want = columns_want(&cols, &bs);
        let old = old_step_sends(&cols, &bs);
        assert_eq!(
            per_job(&old),
            [vec![128; 4], vec![256; 4], vec![512; 12]].concat(),
            "the old step: {old:?}"
        );
        // By rows × jobs: the compacted 128 and 256, then the kept columns
        // in groups of `batch_limit`, a group of one (512) before a pair
        // (1024) and three together (1536) last.
        for (batch, block) in [
            (4u32, vec![(128usize, 1usize), (256, 1), (512, 3)]),
            (2, vec![(128, 1), (256, 1), (512, 1), (512, 2)]),
            (1, vec![(128, 1), (256, 1), (512, 1), (512, 1), (512, 1)]),
        ] {
            let agent = std::sync::Arc::<MockAgent>::from(MockAgent::new(NEVER, NEVER, FAILED));
            let b = Bridge::new(0, None).with_flight(Box::new(agent.clone()));
            b.configure(batch, 0);
            assert_eq!(columns_got(&b, &cols, &bs, 512), want, "batch {batch}");
            let sent = agent.sent.lock().unwrap().clone();
            assert_eq!(
                per_job(&sent),
                per_job(&old),
                "batch {batch}: the old step's points a job"
            );
            assert_eq!(
                sent,
                block.repeat(4),
                "batch {batch}: the requests, in order"
            );
            assert_eq!(
                (b.flown() as usize, b.stats()),
                (4 * block.len(), (4 * 5, 0, false)),
                "batch {batch}"
            );
            let r = block.len() as u32;
            for at in 0..4 * r {
                let block = at / r;
                for (refuse_submit, refuse_wait, what) in
                    [(NEVER, at, "in flight"), (at, NEVER, "at the submit")]
                {
                    let b = Bridge::new(0, None).with_flight(MockAgent::new(
                        refuse_submit,
                        refuse_wait,
                        FAILED,
                    ));
                    b.configure(batch, 0);
                    assert_eq!(
                        columns_got(&b, &cols, &bs, 512),
                        want,
                        "batch {batch}: request {at} refused {what}"
                    );
                    let (gpu_calls, cpu_calls, dead) = b.stats();
                    assert_eq!(
                        (gpu_calls, cpu_calls),
                        (5 * block, 5 * (4 - block)),
                        "batch {batch}: request {at} refused {what}"
                    );
                    assert_eq!(b.flown(), r * block);
                    assert!(!dead);
                }
            }
        }
    }

    /// The last request of every block in flight while the next block is
    /// read, the block's requests `batch_limit` jobs each — K a multiple of
    /// it or not —, a column's block of zeros left out of its request and a
    /// block where every column is zero sending nothing: every column's sum
    /// is its whole-slice element.
    #[test]
    fn k_columns_fly_their_blocks_and_sum_to_each_columns_element() {
        let (mut cols, bs) = columns(5, 4096);
        for x in &mut cols[0][512..1024] {
            *x = Fq::ZERO;
        }
        for c in &mut cols {
            for x in &mut c[1536..2048] {
                *x = Fq::ZERO;
            }
        }
        let want = columns_want(&cols, &bs);
        // Six blocks with five live columns, one with four, one with none.
        for (batch, flown) in [(4u32, 6 * 2 + 1), (2, 6 * 3 + 2), (1, 6 * 5 + 4)] {
            let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
            b.configure(batch, 0);
            assert_eq!(columns_got(&b, &cols, &bs, 512), want, "batch {batch}");
            assert_eq!(b.flown(), flown, "batch {batch}: requests");
            assert_eq!(b.stats(), (6 * 5 + 4, 0, false), "batch {batch}");
        }
        // Three columns in one request a block; one column; one block.
        for (k, n, block) in [
            (3usize, 4096usize, 512usize),
            (1, 4096, 512),
            (4, 512, 512),
            (3, 4000, 512),
        ] {
            let (cols, bs) = columns(k, n);
            let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
            assert_eq!(
                columns_got(&b, &cols, &bs, block),
                columns_want(&cols, &bs),
                "k={k} n={n}"
            );
            assert_eq!(
                b.flown() as usize,
                n.div_ceil(block),
                "k={k} n={n}: one request a block"
            );
        }
    }

    /// A request refused in flight — or at its submit — sends the stream
    /// back to that request's block and the rest to blst: the block is
    /// recomputed whole (its earlier request's answers dropped), the blocks
    /// before it stay the agent's, and every column is its element. At
    /// every request of a stream of eight blocks of two requests each.
    #[test]
    fn a_k_column_request_refused_goes_back_to_its_block_and_finishes_on_the_cpu() {
        let (cols, bs) = columns(5, 4096);
        let want = columns_want(&cols, &bs);
        for at in 0..16u32 {
            let block = at / 2;
            for (refuse_submit, refuse_wait, what) in
                [(NEVER, at, "in flight"), (at, NEVER, "at the submit")]
            {
                let b = Bridge::new(0, None).with_flight(MockAgent::new(
                    refuse_submit,
                    refuse_wait,
                    FAILED,
                ));
                assert_eq!(
                    columns_got(&b, &cols, &bs, 512),
                    want,
                    "request {at} refused {what}"
                );
                let (gpu_calls, cpu_calls, dead) = b.stats();
                assert_eq!(
                    (gpu_calls, cpu_calls),
                    (5 * block, 5 * (8 - block)),
                    "request {at} refused {what}: blocks before {block} the agent's"
                );
                assert_eq!(b.flown(), 2 * block);
                assert!(!dead, "a failed request does not condemn the agent");
            }
        }
        // A timeout condemns the agent: the next stream is blst's from its start.
        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, 5, TIMED_OUT));
        assert_eq!(columns_got(&b, &cols, &bs, 512), want);
        assert!(b.stats().2, "a timed-out agent is given up on");
        assert_eq!(b.flown(), 4);
        assert_eq!(columns_got(&b, &cols, &bs, 512), want);
        assert_eq!(b.flown(), 4, "not flown again");
    }

    /// A host from before the import took a job count: whatever the request
    /// carries, it copies one job's scalars in and one answer out.
    struct OneJobHost {
        held: Mutex<Option<G1Projective>>,
    }

    impl Flight for OneJobHost {
        fn submit(&self, scalars: &[u32], bases: &[u32], n: usize, _jobs: usize) -> i32 {
            let sc = words::scalars_from_words(&scalars[..n * words::SCALAR_WORDS])
                .expect("canonical scalar words");
            let bs = words::bases_from_words(bases).expect("whole bases");
            *self.held.lock().unwrap() = Some(CpuBackend::default().msm_g1(&sc, &bs));
            0
        }
        fn wait(&self, out: &mut [u32]) -> i32 {
            let p = self
                .held
                .lock()
                .unwrap()
                .take()
                .expect("a wait with nothing in flight");
            out[..words::POINT_WORDS].copy_from_slice(&words::point_words(p));
            0
        }
    }

    /// A host that answers one job of a request of several leaves the other
    /// answers unwritten, and the bridge takes that for a refusal: the
    /// stream goes back and every column is its element on blst — not a sum
    /// short of the unanswered terms. Requests of one job are answered whole
    /// by such a host and fly.
    #[test]
    fn an_answer_the_host_did_not_write_is_a_refusal_not_a_point() {
        let (cols, bs) = columns(3, 2048);
        let want = columns_want(&cols, &bs);
        let b = Bridge::new(0, None).with_flight(Box::new(OneJobHost {
            held: Mutex::new(None),
        }));
        assert_eq!(
            columns_got(&b, &cols, &bs, 512),
            want,
            "three jobs a request, one answered"
        );
        assert_eq!(
            (b.flown(), b.stats()),
            (0, (0, 3 * 4, false)),
            "nothing of the agent's was kept"
        );

        let b = Bridge::new(0, None).with_flight(Box::new(OneJobHost {
            held: Mutex::new(None),
        }));
        b.configure(1, 0);
        assert_eq!(columns_got(&b, &cols, &bs, 512), want, "one job a request");
        assert_eq!((b.flown(), b.stats()), (3 * 4, (3 * 4, 0, false)));
    }

    /// What does not fly is right too: a block whose columns differ in
    /// length (the caller's step, after the request in flight landed), a
    /// source that cannot go back, a stream under the floor, and bases the
    /// cache serves.
    #[test]
    fn k_columns_that_do_not_fly_are_right_too() {
        // The last block's columns differ in length: the seven before it
        // fly, the seventh lands, and the last takes the caller's old step —
        // which off-target finds no agent behind the one-call import and
        // gives the bridge up, on blst.
        let (mut cols, bs) = columns(3, 4096);
        cols[1].truncate(4000);
        let want = columns_want(&cols, &bs);
        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
        assert_eq!(
            columns_got(&b, &cols, &bs, 512),
            want,
            "a ragged last block"
        );
        assert_eq!(
            b.flown(),
            7,
            "the seven blocks with columns of one length flew"
        );
        assert_eq!((b.stats().0, b.stats().2), (7 * 3, true));
        // The first block's do: after its old step the agent is given up
        // on (off-target), and a stream does not ask such an agent again —
        // every later block is blst's, from the columns.
        cols[2].truncate(100);
        let want = columns_want(&cols, &bs);
        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
        assert_eq!(
            columns_got(&b, &cols, &bs, 512),
            want,
            "a ragged first block"
        );
        assert_eq!(
            (b.flown(), b.stats().0, b.stats().2),
            (0, 0, true),
            "an agent given up on mid-stream takes no request"
        );

        let (cols, bs) = columns(3, 2048);
        let want = columns_want(&cols, &bs);
        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
        let mut acc = vec![G1Projective::identity(); 3];
        let mut forward = Columns::new(&cols, &bs, 512);
        forward.again = false;
        b.msm_g1_many_blocks(&mut acc, &mut forward);
        assert_eq!(acc, want, "no position");
        assert_eq!(b.flown(), 0, "no position, no flight");

        let b = Bridge::new(4096, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
        assert_eq!(columns_got(&b, &cols, &bs, 512), want, "under the floor");
        assert_eq!(b.flown(), 0);

        let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
        b.configure(4, 1 << 20);
        assert_eq!(columns_got(&b, &cols, &bs, 512), want, "cached bases");
        assert_eq!(b.flown(), 0, "the base cache keeps its one-call path");
    }

    /// Columns streamed together only to share requests
    /// (`MsmManyBlocks::whole_jobs`) over cached bases go to the agent
    /// whole, as a lone column does, where the seam's filter compacts a
    /// sparse job and answers it on its own: here compacted below the
    /// floor, so the pool's without asking anyone. Off-target the request
    /// finds no agent and gives the bridge up — which is how the test sees
    /// that it was made. Uncached and dense, the flight is the same with
    /// or without.
    #[test]
    fn whole_columns_over_cached_bases_go_to_the_agent_whole() {
        let (mut cols, bs) = columns(2, 2048);
        for c in &mut cols {
            for (i, x) in c.iter_mut().enumerate() {
                if i % 4 != 0 {
                    *x = Fq::ZERO;
                }
            }
        }
        let want = columns_want(&cols, &bs);
        for whole in [false, true] {
            let b = Bridge::new(1024, None);
            b.configure(2, 1 << 20);
            let mut acc = vec![G1Projective::identity(); 2];
            let mut source = Columns::new(&cols, &bs, 2048);
            source.whole = whole;
            b.msm_g1_many_blocks(&mut acc, &mut source);
            assert_eq!(acc, want, "whole {whole}");
            assert_eq!(
                b.stats(),
                (0, 2, whole),
                "whole {whole}: the agent is asked only when the jobs go whole"
            );
        }
        let (cols, bs) = columns(3, 4096);
        let want = columns_want(&cols, &bs);
        for whole in [false, true] {
            let b = Bridge::new(0, None).with_flight(MockAgent::new(NEVER, NEVER, FAILED));
            let mut acc = vec![G1Projective::identity(); 3];
            let mut source = Columns::new(&cols, &bs, 512);
            source.whole = whole;
            b.msm_g1_many_blocks(&mut acc, &mut source);
            assert_eq!(acc, want, "whole {whole}, flown");
            assert_eq!(b.flown(), 8, "whole {whole}: one request a block");
        }
    }

    /// In the flight too: two sparse columns streamed together only to
    /// share requests are one request of two whole jobs over the block's
    /// bases, where the seam's filter — asked for any other stream —
    /// compacts each and sends it alone. An all-zero column beside them
    /// sends nothing either way. The same elements.
    #[test]
    fn whole_columns_fly_whole() {
        let (mut cols, bs) = columns(3, 2048);
        for c in &mut cols[..2] {
            for (i, x) in c.iter_mut().enumerate() {
                if i % 4 != 0 {
                    *x = Fq::ZERO;
                }
            }
        }
        cols[2].fill(Fq::ZERO);
        let want = columns_want(&cols, &bs);
        for (whole, requests) in [
            (false, vec![(512usize, 1usize), (512, 1)]),
            (true, vec![(2048, 2)]),
        ] {
            let agent = std::sync::Arc::<MockAgent>::from(MockAgent::new(NEVER, NEVER, FAILED));
            let b = Bridge::new(0, None).with_flight(Box::new(agent.clone()));
            b.configure(2, 0);
            let mut acc = vec![G1Projective::identity(); 3];
            let mut source = Columns::new(&cols, &bs, 2048);
            source.whole = whole;
            b.msm_g1_many_blocks(&mut acc, &mut source);
            assert_eq!(acc, want, "whole {whole}");
            assert_eq!(
                *agent.sent.lock().unwrap(),
                requests,
                "whole {whole}: the requests"
            );
            assert_eq!(
                (b.flown() as usize, b.stats()),
                (requests.len(), (2, 0, false)),
                "whole {whole}"
            );
        }
        // Refused at the submit or in flight, the pair goes back to its
        // block and blst answers it.
        for (refuse_submit, refuse_wait) in [(0, NEVER), (NEVER, 0)] {
            let b = Bridge::new(0, None).with_flight(MockAgent::new(
                refuse_submit,
                refuse_wait,
                FAILED,
            ));
            b.configure(2, 0);
            let mut acc = vec![G1Projective::identity(); 3];
            let mut source = Columns::new(&cols, &bs, 2048);
            source.whole = true;
            b.msm_g1_many_blocks(&mut acc, &mut source);
            assert_eq!(acc, want, "refused");
            assert_eq!(b.flown(), 0, "refused");
        }
    }

    /// A stream on a host with no agent: routed to the agent (the floor is
    /// met), refused on its first block (UNAVAILABLE), the rest on blst —
    /// and the element is the whole-slice one. Natively every request is
    /// UNAVAILABLE, so this is the no-agent path end to end.
    #[test]
    fn a_stream_routed_once_finishes_on_the_cpu_when_the_agent_refuses_it() {
        let b = Bridge::new(0, None);
        let cpu = CpuBackend::default();
        let (sc, bs) = inputs(2048);
        let want = cpu.msm_g1(&sc, &bs);
        let got = b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&sc, &bs, 512));
        assert_eq!(got, want);
        let (streams_gpu, blocks_gpu, streams_cpu) = b.stream_stats();
        assert_eq!(
            (streams_gpu, blocks_gpu, streams_cpu),
            (1, 0, 0),
            "routed to the agent, answered by nobody there"
        );
        let (gpu_calls, cpu_calls, dead) = b.stats();
        assert_eq!(
            (gpu_calls, cpu_calls),
            (0, 4),
            "every block on blst, one call each"
        );
        assert!(dead, "UNAVAILABLE condemned the agent on the first block");
        // Dead now: the next stream is routed to the CPU at its start.
        let got = b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&sc, &bs, 512));
        assert_eq!(got, want);
        assert_eq!(b.stream_stats(), (1, 0, 1));
        // Below the floor: the CPU's from the start, no request made.
        let b = Bridge::new(4096, None);
        let got = b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&sc, &bs, 512));
        assert_eq!(got, want);
        assert_eq!(b.stream_stats(), (0, 0, 1));
        assert!(
            !b.stats().2,
            "a stream routed to the CPU never asked the agent, so it is not condemned"
        );
    }

    #[test]
    fn the_batch_default_is_the_definition() {
        let b = Bridge::new(0, None);
        let cpu = CpuBackend::default();
        let (s1, b1) = inputs(8);
        let (s2, b2) = inputs(9);
        let jobs = [
            pnp_accel::MsmJob {
                scalars: &s1,
                bases: &b1,
            },
            pnp_accel::MsmJob {
                scalars: &s2,
                bases: &b2,
            },
        ];
        let got = b.msm_g1_many(&jobs);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], cpu.msm_g1(&s1, &b1));
        assert_eq!(got[1], cpu.msm_g1(&s2, &b2));
    }
}

/// The two tables the agent's transform multiplies its input by for the
/// twist `c · r^i` of `2^log_n` elements (`pnp_webgpu::ntt::NttTwist`, the
/// same construction): `(lo, words)` with `lo = ⌈log_n / 2⌉`, `2^lo`
/// entries `r^j` then `2^(log_n − lo)` entries `c · r^(j · 2^lo)`, eight
/// Montgomery words each — element `i` takes entry `i & (2^lo − 1)` of
/// the first and `i >> lo` of the second. `O(√n)` words up the ring
/// instead of a twisted copy of the block.
pub fn twist_tables(c: &[u32; 8], r: &[u32; 8], log_n: u32) -> (u32, Vec<u32>) {
    use ff::Field;
    use midnight_curves::Fq;
    // SAFETY: `Fq` is `#[repr(transparent)]` over `blst_fr`: four
    // little-endian u64 limbs in Montgomery form — the eight words the
    // hook hands over.
    let c: Fq = unsafe { std::mem::transmute::<[u32; 8], Fq>(*c) };
    let r: Fq = unsafe { std::mem::transmute::<[u32; 8], Fq>(*r) };
    let lo = log_n.div_ceil(2);
    let hi = log_n - lo;
    let mut out = Vec::with_capacity(((1usize << lo) + (1usize << hi)) * 8);
    let mut push = |v: Fq| {
        let words: [u32; 8] = unsafe { std::mem::transmute::<Fq, [u32; 8]>(v) };
        out.extend_from_slice(&words);
    };
    let mut acc = Fq::ONE;
    for _ in 0..1usize << lo {
        push(acc);
        acc *= r;
    }
    let step = acc; // r^(2^lo)
    let mut acc = c;
    for _ in 0..1usize << hi {
        push(acc);
        acc *= step;
    }
    (lo, out)
}

#[cfg(test)]
mod twist_tests {
    use super::twist_tables;
    use ff::Field;
    use midnight_curves::Fq;

    #[test]
    fn the_twist_tables_multiply_to_the_sequence() {
        let c = Fq::from(3u64).pow_vartime([5u64]);
        let r = Fq::from(11u64);
        let cw: [u32; 8] = unsafe { std::mem::transmute(c) };
        let rw: [u32; 8] = unsafe { std::mem::transmute(r) };
        for log_n in [1u32, 2, 7, 12] {
            let (lo, words) = twist_tables(&cw, &rw, log_n);
            let entry = |j: usize| -> Fq {
                unsafe {
                    std::mem::transmute::<[u32; 8], Fq>(words[j * 8..j * 8 + 8].try_into().unwrap())
                }
            };
            let mut want = c;
            for i in 0..1usize << log_n {
                assert_eq!(
                    entry(i & ((1 << lo) - 1)) * entry((1 << lo) + (i >> lo)),
                    want,
                    "log_n={log_n} element {i}"
                );
                want *= r;
            }
        }
    }
}

/// A window's last pieces left with the agent (`Bridge::window` with
/// `leave`): which imports are called, in what order, and what lands where,
/// through a stand-in for the host's window imports.
#[cfg(test)]
mod window_tail_tests {
    use super::*;
    use ff::Field;
    use group::prime::PrimeCurveAffine;
    use pnp_prover::window::{Device, WOp, WindowCall};
    use std::sync::Arc;

    /// The host's window imports, recorded: `S<seq>` a submit, `W<seq>:<last>`
    /// a wait, `Fs` / `Fw` a stream's request (`LogFlight`). A wait writes
    /// its piece's sequence into each of its rows' eight words; one wait
    /// may be refused on cue.
    struct MockWindowHost {
        log: Arc<Mutex<Vec<String>>>,
        seq: AtomicU32,
        ring: usize,
        refuse_seq: i32,
        refusal: i32,
    }

    impl WindowHost for MockWindowHost {
        fn submit(
            &self,
            _: *const u32,
            _: *const u32,
            _: *const u32,
            _: *const u32,
            _: *const u32,
        ) -> i32 {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed) as i32 + 1;
            self.log.lock().unwrap().push(format!("S{seq}"));
            seq
        }
        fn wait(&self, seq: i32, _: u32, rows: u32, out: *mut u32, last: u32) -> i32 {
            self.log.lock().unwrap().push(format!("W{seq}:{last}"));
            if seq == self.refuse_seq {
                return self.refusal;
            }
            // SAFETY: the window's output, `rows` elements at `out` (the call's).
            unsafe { std::slice::from_raw_parts_mut(out, rows as usize * 8) }.fill(seq as u32);
            0
        }
        fn ring_words(&self) -> usize {
            self.ring
        }
    }

    struct LogFlight {
        log: Arc<Mutex<Vec<String>>>,
    }

    impl Flight for LogFlight {
        fn submit(&self, _: &[u32], _: &[u32], _: usize, _: usize) -> i32 {
            self.log.lock().unwrap().push("Fs".into());
            0
        }
        fn wait(&self, out: &mut [u32]) -> i32 {
            self.log.lock().unwrap().push("Fw".into());
            out.copy_from_slice(&words::point_words(G1Projective::identity()));
            0
        }
    }

    /// Rows a full piece carries at the ring [`ring_for`] sizes.
    const PIECE: usize = 100;
    const REACH: usize = 2;

    /// A ring that cuts this module's test window into pieces of `PIECE`
    /// rows: the header, the shape, a one-op program with two rotations,
    /// one constant, two bands' reach of one row each side, then a row's
    /// four locals, two output slots and two bands.
    fn ring_for() -> usize {
        RING_HEADER_WORDS + WINDOW_SHAPE_WORDS + (4 + 2) + 8 + 2 * 8 * 2 + PIECE * (6 * 8 + 2 * 8)
    }

    fn bridge(refuse_seq: i32, refusal: i32) -> (Bridge, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let host = MockWindowHost {
            log: Arc::clone(&log),
            seq: AtomicU32::new(0),
            ring: ring_for(),
            refuse_seq,
            refusal,
        };
        let b = Bridge::new(0, None)
            .with_window_host(Box::new(host))
            .with_flight(Box::new(LogFlight {
                log: Arc::clone(&log),
            }));
        (b, log)
    }

    /// A window of `rows` rows over two bands from row `start` of a column
    /// of 2^16; `out` is where it lands.
    struct Fixture {
        start: usize,
        ops: Vec<WOp>,
        consts: Vec<[u32; 8]>,
        rotations: Vec<i32>,
        band_ptrs: Vec<(*const u8, usize)>,
        locals: Vec<Vec<[u32; 8]>>,
        out: Vec<[u32; 8]>,
        _bands: Vec<Vec<[u32; 8]>>,
    }

    impl Fixture {
        /// A window inside its class.
        fn new(rows: usize) -> Fixture {
            Fixture::at(1000, rows)
        }

        /// Its class's last window: the column's last `rows` rows.
        fn last_of_class(rows: usize) -> Fixture {
            Fixture::at((1 << 16) - rows, rows)
        }

        fn at(start: usize, rows: usize) -> Fixture {
            let bands: Vec<Vec<[u32; 8]>> =
                (0..2).map(|_| vec![[0u32; 8]; rows + 2 * REACH]).collect();
            let band_ptrs = bands
                .iter()
                .map(|b| (b.as_ptr() as *const u8, b.len()))
                .collect();
            Fixture {
                start,
                ops: vec![WOp {
                    code: pnp_prover::window::OP_CONST,
                    dst: 0,
                    a: 0,
                    b: 0,
                    c: 0,
                }],
                consts: vec![[0u32; 8]],
                rotations: vec![-1, 1],
                band_ptrs,
                locals: (0..4).map(|_| vec![[0u32; 8]; rows]).collect(),
                out: vec![[0u32; 8]; rows],
                _bands: bands,
            }
        }

        fn call(&mut self) -> WindowCall<'_> {
            let start = self.start;
            WindowCall {
                ops: &self.ops,
                consts: self.consts.as_ptr() as *const u8,
                consts_len: self.consts.len(),
                rotations: &self.rotations,
                regs: 1,
                out_reg: 0,
                bands: &self.band_ptrs,
                locals: std::array::from_fn(|l| self.locals[l].as_ptr() as *const u8),
                base: start - REACH,
                n: 1 << 16,
                start,
                rows: self.out.len(),
                out: self.out.as_mut_ptr() as *mut u8,
            }
        }

        /// Each row's first word: the piece that landed there, 0 for none.
        fn landed(&self) -> Vec<u32> {
            self.out.iter().map(|w| w[0]).collect()
        }
    }

    fn pieces(spans: &[(usize, u32)]) -> Vec<u32> {
        spans
            .iter()
            .flat_map(|&(rows, seq)| std::iter::repeat_n(seq, rows))
            .collect()
    }

    fn log_of(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        log.lock().unwrap().clone()
    }

    /// No wait is refused.
    const NONE: i32 = -100;

    /// Without `leave`: the calls a window always made — each piece's
    /// output waited for after the next piece is up, the last with `last`.
    #[test]
    fn a_window_not_left_makes_the_calls_it_always_made() {
        let (b, log) = bridge(NONE, FAILED);
        let mut f = Fixture::new(250);
        assert_eq!(b.window(&f.call(), false), Offer::Done);
        assert_eq!(log_of(&log), ["S1", "S2", "W1:0", "S3", "W2:0", "W3:1"]);
        assert_eq!(f.landed(), pieces(&[(100, 1), (100, 2), (50, 3)]));
        assert_eq!(b.window_stats(), (3, 0));
        assert!(!Device::collect(&b), "nothing was left");
    }

    /// With `leave` and three pieces: three submits and the first piece's
    /// wait, then `Left`; the collect waits for the other two in order,
    /// `last` only on the final one, each into its own rows.
    #[test]
    fn a_window_left_lands_its_last_two_pieces_at_the_collect() {
        let (b, log) = bridge(NONE, FAILED);
        let mut f = Fixture::new(250);
        assert_eq!(b.window(&f.call(), true), Offer::Left);
        assert_eq!(log_of(&log), ["S1", "S2", "W1:0", "S3"]);
        assert_eq!(f.landed(), pieces(&[(100, 1), (150, 0)]));
        assert_eq!(b.window_stats(), (1, 0), "a piece is counted when it lands");
        assert!(Device::collect(&b));
        assert_eq!(log_of(&log), ["S1", "S2", "W1:0", "S3", "W2:0", "W3:1"]);
        assert_eq!(f.landed(), pieces(&[(100, 1), (100, 2), (50, 3)]));
        assert_eq!(b.window_stats(), (3, 0));
        assert!(!Device::collect(&b), "collected once");
        // Two pieces: both left.
        let (b, log) = bridge(NONE, FAILED);
        let mut f = Fixture::new(180);
        assert_eq!(b.window(&f.call(), true), Offer::Left);
        assert_eq!(log_of(&log), ["S1", "S2"]);
        assert!(Device::collect(&b));
        assert_eq!(log_of(&log), ["S1", "S2", "W1:0", "W2:1"]);
        assert_eq!(f.landed(), pieces(&[(100, 1), (80, 2)]));
    }

    /// One piece: the window is left whole after its submit.
    #[test]
    fn a_window_of_one_piece_is_left_after_its_submit() {
        let (b, log) = bridge(NONE, FAILED);
        let mut f = Fixture::new(50);
        assert_eq!(b.window(&f.call(), true), Offer::Left);
        assert_eq!(log_of(&log), ["S1"]);
        assert!(Device::collect(&b));
        assert_eq!(log_of(&log), ["S1", "W1:1"]);
        assert_eq!(f.landed(), pieces(&[(50, 1)]));
    }

    /// A refusal at the collect, on the first piece left or the second:
    /// the window is lost (the CPU's), the bridge is not given up on, and
    /// the next window goes to the agent as before.
    #[test]
    fn a_refusal_at_the_collect_loses_the_window_and_keeps_the_agent() {
        for (refuse, waits) in [(2, vec!["W2:0"]), (3, vec!["W2:0", "W3:1"])] {
            let (b, log) = bridge(refuse, FAILED);
            let mut f = Fixture::new(250);
            assert_eq!(b.window(&f.call(), true), Offer::Left);
            assert!(!Device::collect(&b), "refused at piece {refuse}");
            let mut want: Vec<String> = ["S1", "S2", "W1:0", "S3"].map(String::from).to_vec();
            want.extend(waits.iter().map(|w| w.to_string()));
            assert_eq!(log_of(&log), want);
            let (gpu, cpu) = b.window_stats();
            assert_eq!(cpu, 1, "one window lost");
            assert_eq!(gpu, if refuse == 2 { 1 } else { 2 });
            assert!(!b.stats().2, "FAILED does not give the agent up");
            assert_eq!(b.window(&f.call(), false), Offer::Done);
        }
    }

    /// A timed-out collect gives the agent up: the next window is declined
    /// without a call to the host.
    #[test]
    fn a_collect_that_times_out_gives_the_agent_up() {
        let (b, log) = bridge(2, TIMED_OUT);
        let mut f = Fixture::new(250);
        assert_eq!(b.window(&f.call(), true), Offer::Left);
        assert!(!Device::collect(&b));
        assert!(b.stats().2, "TIMED_OUT gives the agent up");
        let calls = log_of(&log).len();
        assert_eq!(b.window(&f.call(), true), Offer::Declined);
        assert_eq!(log_of(&log).len(), calls, "no call to the host");
    }

    /// A transform asked for with a class's last window left: the window
    /// lands first, into its own rows, and its collect reports that without
    /// a call.
    #[test]
    fn a_transform_lands_the_window_left_before_it_takes_the_ring() {
        let (b, log) = bridge(NONE, FAILED);
        let mut f = Fixture::last_of_class(250);
        assert_eq!(b.window(&f.call(), true), Offer::Left);
        let mut data = vec![0u32; 8 * 4];
        let omega = [0u32; 8];
        // Natively the transform's import answers UNAVAILABLE: what matters
        // here is that the window landed before it was asked.
        assert!(!b.ntt(
            data.as_mut_ptr() as *mut u8,
            4,
            omega.as_ptr() as *const u8,
            std::ptr::null()
        ));
        assert_eq!(log_of(&log), ["S1", "S2", "W1:0", "S3", "W2:0", "W3:1"]);
        assert_eq!(f.landed(), pieces(&[(100, 1), (100, 2), (50, 3)]));
        assert_eq!(b.window_tail_stats(), (1, 0, 0));
        assert!(Device::collect(&b), "landed by the transform's request");
        assert_eq!(log_of(&log).len(), 6, "no wait at the collect");
        // A window the request found lost is lost at the collect.
        let (b, _) = bridge(3, FAILED);
        let mut f = Fixture::last_of_class(250);
        assert_eq!(b.window(&f.call(), true), Offer::Left);
        b.ntt(
            data.as_mut_ptr() as *mut u8,
            4,
            omega.as_ptr() as *const u8,
            std::ptr::null(),
        );
        assert!(!Device::collect(&b));
    }

    /// An MSM asked for with a class's last window left — a stream's
    /// flight and a one-call request alike: the window lands before the
    /// request is made.
    #[test]
    fn an_msm_lands_the_window_left_before_it_takes_the_ring() {
        let sc = vec![Fq::ONE; 64];
        let bs = vec![G1Affine::generator(); 64];
        let (b, log) = bridge(NONE, FAILED);
        let mut f = Fixture::last_of_class(250);
        assert_eq!(b.window(&f.call(), true), Offer::Left);
        b.msm_g1_blocks(&mut pnp_accel::SliceBlocks::new(&sc, &bs, 64));
        assert_eq!(
            log_of(&log),
            ["S1", "S2", "W1:0", "S3", "W2:0", "W3:1", "Fs", "Fw"]
        );
        assert!(Device::collect(&b));
        let (b, log) = bridge(NONE, FAILED);
        let mut f = Fixture::last_of_class(250);
        assert_eq!(b.window(&f.call(), true), Offer::Left);
        b.msm_g1(&sc, &bs);
        assert_eq!(log_of(&log), ["S1", "S2", "W1:0", "S3", "W2:0", "W3:1"]);
        assert!(Device::collect(&b));
        assert_eq!(f.landed(), pieces(&[(100, 1), (100, 2), (50, 3)]));
        assert_eq!(b.window_tail_stats(), (1, 0, 0));
    }

    /// A request that lands a window not its class's last came into the
    /// window loop, which nothing does: the window still lands, into its
    /// rows, but the drain is counted apart from a class's end. A broken
    /// invariant, asserted in debug builds.
    #[cfg(not(debug_assertions))]
    #[test]
    fn a_request_inside_the_window_loop_is_counted_apart() {
        let (b, log) = bridge(NONE, FAILED);
        let mut f = Fixture::new(250);
        assert_eq!(b.window(&f.call(), true), Offer::Left);
        let mut data = vec![0u32; 8 * 4];
        let omega = [0u32; 8];
        b.ntt(
            data.as_mut_ptr() as *mut u8,
            4,
            omega.as_ptr() as *const u8,
            std::ptr::null(),
        );
        assert_eq!(log_of(&log), ["S1", "S2", "W1:0", "S3", "W2:0", "W3:1"]);
        assert_eq!(b.window_tail_stats(), (0, 1, 0));
        assert!(Device::collect(&b));
        assert_eq!(f.landed(), pieces(&[(100, 1), (100, 2), (50, 3)]));
    }

    /// A request on another thread than the one that left the window must
    /// not take the ring (the lock is that thread's): refused, counted. A
    /// window offered while one is left is declined. Both are broken
    /// invariants, asserted in debug builds.
    #[cfg(not(debug_assertions))]
    #[test]
    fn a_request_beside_a_window_left_on_another_thread_is_refused() {
        let (b, log) = bridge(NONE, FAILED);
        let mut f = Fixture::new(250);
        assert_eq!(b.window(&f.call(), true), Offer::Left);
        std::thread::scope(|t| {
            t.spawn(|| assert!(!b.land_left_window())).join().unwrap();
        });
        assert_eq!(b.window_tail_stats(), (0, 0, 1));
        let mut g = Fixture::new(50);
        assert_eq!(b.window(&g.call(), true), Offer::Declined);
        assert_eq!(log_of(&log), ["S1", "S2", "W1:0", "S3"]);
        assert!(Device::collect(&b));
    }
}
