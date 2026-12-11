//! Progress and events on the browser host — progress as bytes, not a
//! phase number (ABI 6).
//!
//! A proof is one synchronous wasm call, and the worker's message queue does
//! not turn until it returns — so what the proof *says* about itself leaves
//! only through a call it makes. Two `pnpw_host` imports are those calls:
//!
//! ```text
//!   pnpw_progress(phase: u32, bytes_done: f64, bytes_planned: f64, blocks_done: f64) -> f64
//!   pnpw_event(kind: u32, a: f64, b: f64)
//! ```
//!
//! The seam's snapshot (`pnp_accel::progress`, fed by the store's passes
//! once per block, by the scratch store per byte and by the prover at every
//! phase mark) reaches them through the two sinks this module registers
//! with [`arm`]. Byte counts cross as `f64` — exact to 2^53, the convention
//! `pnpw_store_stats` already keeps — and the loader's import handler
//! `postMessage`s them to the page: a message *sent* from a blocked worker
//! is delivered, only *received* ones wait.
//!
//! # The throttle, without a clock
//!
//! `std::time::Instant` does not exist on `wasm32-unknown-unknown`, and the
//! module has no clock import. So `pnpw_progress` *returns* the host's
//! clock (`performance.now()`), and the module throttles itself on what it
//! learns: it calls the import at the first block, then every `stride`
//! blocks, doubling the stride while two calls land under 100 ms apart and
//! halving it when they land more than 400 ms apart. Two or three blocks
//! settle it; a phase boundary always calls, and resets the count. The
//! clock the import returns also feeds `ms_elapsed` (`set_clock_ms`).
//!
//! # The GPU
//!
//! The bridge's counters (`crate::bridge_stats`) are read on every call to
//! the host: `gpu_blocks_done` is the device's calls since the proof began;
//! a `gpu_fallback` event says blst answered a request beside the agent,
//! `gpu_refused` that the agent was given up on (`gave_up`) with nothing
//! answered.
//!
//! Off target the two imports are stubs that record what they were given
//! ([`taken`]), so the export chain's test holds the channel's contract
//! natively — ≥ 12 messages, monotone bytes, every mark — exactly as the
//! Node test does on the built module.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use pnp_accel::progress as core;
use pnp_keygen::v2::{Forms, KeyHead};
use pnp_store::Budget;

/// The least host-clock distance the module aims for between two
/// `pnpw_progress` calls from block ticks (a phase boundary is unthrottled).
pub const MIN_INTERVAL_MS: f64 = 100.0;
/// Above this distance the stride halves.
const SLOW_INTERVAL_MS: f64 = 400.0;
/// The stride's cap: a block of ≥ 64 KiB every 2^16 blocks is 4 GiB between
/// calls, more than any pass moves in 100 ms.
const MAX_STRIDE: u64 = 1 << 16;

static STRIDE: AtomicU64 = AtomicU64::new(1);
static SINCE_CALL: AtomicU64 = AtomicU64::new(0);
static LAST_CALL_MS: AtomicU64 = AtomicU64::new(0);
static GPU_BASE: AtomicU64 = AtomicU64::new(0);
static CPU_BASE: AtomicU64 = AtomicU64::new(0);
static CPU_SEEN: AtomicU64 = AtomicU64::new(0);
static REFUSED_SENT: AtomicBool = AtomicBool::new(false);
/// The proof's phase marks on the host's clock — `(phase index, ms)`, the
/// last one [`FINISH_MARK`] when the call returned — for `pnpw_stage_spans`.
/// The module has no clock of its own, so this is the only stage timing a
/// browser can give; natively `PNP_TRACE_STAGES` prints the same boundaries.
static SPANS: Mutex<Vec<(u32, u64)>> = Mutex::new(Vec::new());
/// The mark past the last phase: the proving call returned.
pub const FINISH_MARK: u32 = u32::MAX;
/// Marks kept per proof: the 14 phases, the finish, and room for a resumed
/// proof's repeats.
const MAX_MARKS: usize = 64;
fn mark(phase: u32, at_ms: u64) {
    let mut m = SPANS.lock().unwrap_or_else(|p| p.into_inner());
    if m.len() < MAX_MARKS {
        m.push((phase, at_ms));
    }
}

/// The host's clock for the module's sub-stage timers (`pnpw_now_ms`).
fn host_now_ms() -> f64 {
    unsafe { imp::pnpw_now_ms() }
}

/// Install the sinks. Idempotent and cheap after the first call; done by
/// `pnpw_abi_version` and by each proving entry, like `cancel::arm`.
pub fn arm() {
    static ARMED: AtomicBool = AtomicBool::new(false);
    if !ARMED.swap(true, Ordering::AcqRel) {
        core::set_sink(Some(on_snapshot));
        core::set_event_sink(Some(on_event));
        // Every tick reaches the sink; the stride is the throttle.
        core::set_min_interval_ms(0);
        // The window loop's phase timers run on the host's clock.
        pnp_prover::window::set_clock(host_now_ms);
        // The four-step transforms' passes, as sub-stage marks: the
        // ordinal counts the transforms (a transpose, or a one-block
        // transform's block pass, ends one).
        pnp_domain::device::observe_passes(on_pass);
    }
}

static TRANSFORMS: AtomicU64 = AtomicU64::new(0);

fn on_pass(pass: u32) {
    let n = TRANSFORMS.load(Ordering::Relaxed);
    let name = match pass {
        0 => "transform.start",
        1 => "transform.columns",
        2 => "transform.blocks",
        _ => "transform.transpose",
    };
    if core::snapshot().running {
        core::mark(name, n);
    } else if let Some(i) = core::SUB_MARKS.iter().position(|m| *m == name) {
        // Outside a proof (a key install's transforms) the mark is an event
        // alone. Through `core::mark` it would also hand the snapshot sink
        // the idle snapshot, which `on_snapshot` passes on unthrottled: a
        // progress message per pass that belongs to no proof (the zero
        // `proof.start` before the first proof, the last proof's
        // `proof.done` after one).
        // SAFETY: a host import taking scalars.
        unsafe { imp::pnpw_event(core::EventKind::Mark as u32, i as f64, n as f64) };
    }
    if pass == 3 || (pass == 2 && !IN_FOUR_STEP.swap(false, Ordering::Relaxed)) {
        TRANSFORMS.fetch_add(1, Ordering::Relaxed);
    }
    if pass == 0 {
        IN_FOUR_STEP.store(true, Ordering::Relaxed);
    }
}

/// Whether the transform in flight had a column pass (so its block pass
/// is not the end of a one-block transform).
static IN_FOUR_STEP: AtomicBool = AtomicBool::new(false);

/// What a proving entry tells the channel before the prover runs: the bytes
/// the split's model expects the scratch to move at `budget`'s blocks
/// (`pnp_admit::PagedForecast` on this host's calibration), the route —
/// 1 in-core (tiered) when the tier covers the model's scratch estimate,
/// 2 paged otherwise, as `PnpPagedStats.route` codes it — and the GPU
/// baseline the census counts from.
pub fn plan(head: &KeyHead, budget: &Budget, ram_tier: u64) {
    // The proof's clock starts here, and the module has no clock of its
    // own: the first call to the host — phase 0, nothing done — returns
    // it. The message it makes is the proof's "starting" one, before the
    // route event.
    // SAFETY: a host import taking scalars.
    let now = unsafe { imp::pnpw_progress(0, 0.0, 0.0, 0.0) };
    if now.is_finite() && now > 0.0 {
        core::set_clock_ms(now as u64);
    }
    SPANS.lock().unwrap_or_else(|p| p.into_inner()).clear();
    TRANSFORMS.store(0, Ordering::Relaxed);
    IN_FOUR_STEP.store(false, Ordering::Relaxed);
    let shape = admit_shape(head);
    // The index's forms (`KeyHead::forms`): on the class index the key
    // columns' class transforms are reads the plan must not count.
    let model = pnp_admit::PagedForecast::with_forms(
        &shape,
        head.k,
        budget.resident_bytes,
        budget.threads.max(1) as u32,
        &pnp_admit::Calibration::wasm(),
        index_forms(head),
    );
    // The stores' share of the model: the total less the SRS bases (three
    // volumes per commitment, read from the published file, not a store).
    // Measured against the stores' counters on the golden proofs
    // (Node, the `Both` index): 0.92–0.99 of the plan at
    // block = n, 0.77–1.05 on a 1 MiB budget; on the class index at k=13
    // (native and Node): 1.014 at block = n, 0.802 on 1 MiB.
    let n = 1u64 << head.k.min(40);
    core::set_planned(
        ((model.io.total_volumes - model.io.commitments * 0.75).max(0.0) * (32 * n) as f64) as u64,
    );
    let route = if ram_tier >= model.disk.scratch_bytes {
        1
    } else {
        2
    };
    STRIDE.store(1, Ordering::Relaxed);
    SINCE_CALL.store(0, Ordering::Relaxed);
    LAST_CALL_MS.store(0, Ordering::Relaxed);
    REFUSED_SENT.store(false, Ordering::Relaxed);
    let (gpu, cpu) = crate::bridge_stats()
        .map(|(g, c, _)| (g as u64, c as u64))
        .unwrap_or((0, 0));
    GPU_BASE.store(gpu, Ordering::Relaxed);
    CPU_BASE.store(cpu, Ordering::Relaxed);
    CPU_SEEN.store(0, Ordering::Relaxed);
    core::event(core::EventKind::Route, route, ram_tier);
}

/// `pnp_admit::Shape` off a key's head, as `pnp-ffi`'s `Shape::of_circuit`
/// reads the counts: `reach` the largest query rotation and never less than
/// `bf + 1`, point sets the distinct rotations the multi-open groups by, the
/// arguments' three included (the same derivation `paged::phase_shape` makes
/// for the split).
/// The model's reading of the index's forms (`KeyHead::forms`).
fn index_forms(head: &KeyHead) -> pnp_admit::IndexForms {
    match head.forms() {
        Forms::Both => pnp_admit::IndexForms::Both,
        Forms::LagrangeOnly => pnp_admit::IndexForms::LagrangeOnly,
        Forms::WithClasses => pnp_admit::IndexForms::WithClasses,
    }
}

fn admit_shape(head: &KeyHead) -> pnp_admit::Shape {
    let c = &head.circuit;
    let rotations = c
        .advice_queries
        .iter()
        .chain(c.instance_queries.iter())
        .chain(c.fixed_queries.iter())
        .map(|(_, r)| r.0);
    let reach = rotations
        .clone()
        .map(|r| r.unsigned_abs() as usize)
        .max()
        .unwrap_or(0)
        .max(c.blinding_factors + 1);
    let mut rots: Vec<i32> = rotations.collect();
    rots.extend([0, 1, -1, -((c.blinding_factors as i32) + 1)]);
    rots.sort_unstable();
    rots.dedup();
    pnp_admit::Shape {
        advice: c.num_advice as u32,
        instance: c.num_instance as u32,
        fixed: c.num_fixed as u32,
        selectors: 0,
        permutation: c.permutation_columns.len() as u32,
        fixed_gates_only: pnp_keygen::lagrange_readers(c)
            .iter()
            .filter(|&&read| !read)
            .count() as u32,
        lookups: c.lookups.len() as u32,
        trashcans: c.trashcans.len() as u32,
        degree: c.degree.max(2) as u32,
        blinding_factors: c.blinding_factors as u32,
        max_query_rotation: reach as u32,
        point_sets: rots.len() as u32,
        source: pnp_admit::shape::ShapeSource::Arch,
    }
}

/// The proof is over, whichever way the call returned.
pub fn finish() {
    core::finish();
}

fn census() {
    let Some((gpu, cpu, dead)) = crate::bridge_stats() else {
        return;
    };
    let gpu = (gpu as u64).saturating_sub(GPU_BASE.load(Ordering::Relaxed));
    let cpu = (cpu as u64).saturating_sub(CPU_BASE.load(Ordering::Relaxed));
    core::set_gpu_blocks(gpu);
    let seen = CPU_SEEN.swap(cpu, Ordering::Relaxed);
    if dead && gpu == 0 {
        if !REFUSED_SENT.swap(true, Ordering::Relaxed) {
            core::event(core::EventKind::GpuRefused, cpu, 0);
        }
    } else if cpu > seen && gpu > 0 {
        core::event(core::EventKind::GpuFallback, cpu, gpu);
    }
}

/// One call to the host; returns its clock in ms (0 when it has none).
fn call(s: &core::Snapshot) -> u64 {
    // SAFETY: a host import taking scalars; no memory is touched.
    let now = unsafe {
        imp::pnpw_progress(
            s.phase,
            s.bytes_done as f64,
            s.bytes_planned as f64,
            s.blocks_done as f64,
        )
    };
    let now_ms = if now.is_finite() && now > 0.0 {
        now as u64
    } else {
        0
    };
    if now_ms != 0 {
        core::set_clock_ms(now_ms);
        let last = LAST_CALL_MS.swap(now_ms, Ordering::Relaxed);
        if last != 0 {
            let gap = now_ms.saturating_sub(last) as f64;
            let stride = STRIDE.load(Ordering::Relaxed);
            if gap < MIN_INTERVAL_MS {
                STRIDE.store((stride * 2).min(MAX_STRIDE), Ordering::Relaxed);
            } else if gap > SLOW_INTERVAL_MS {
                STRIDE.store((stride / 2).max(1), Ordering::Relaxed);
            }
        }
    }
    SINCE_CALL.store(0, Ordering::Relaxed);
    census();
    now_ms
}

fn on_snapshot(s: &core::Snapshot) {
    let n = SINCE_CALL.fetch_add(1, Ordering::Relaxed) + 1;
    // The proof's last snapshot (`finish`, `running` false) is never
    // throttled: it carries the columns moved after the last mark.
    if n >= STRIDE.load(Ordering::Relaxed) || !s.running {
        let now = call(s);
        if !s.running {
            mark(FINISH_MARK, now);
        }
    }
}

fn on_event(e: &core::Event, s: &core::Snapshot) {
    // SAFETY: a host import taking scalars.
    unsafe { imp::pnpw_event(e.kind, e.a as f64, e.b as f64) };
    if e.kind == core::EventKind::Phase as u32 {
        let now = call(s);
        mark(e.a as u32, now);
    }
}

/// The proof's phase marks on the host's clock, as JSON:
/// `[{"phase":i,"name":"advice.done","at_ms":t}, …]` in the order reached,
/// the last one `"finish"` (phase 4294967295) when the proving call
/// returned; a stage's time is the difference between two marks, and an
/// `at_ms` of 0 means the host gave no clock. Cleared by the next proving
/// entry. Returns the length of the text at `pnpw_result_ptr`.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_stage_spans() -> i32 {
    let marks = SPANS.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let mut text = String::from("[");
    for (i, (phase, at)) in marks.iter().enumerate() {
        if i > 0 {
            text.push(',');
        }
        let name = core::PHASES
            .get(*phase as usize)
            .copied()
            .unwrap_or("finish");
        text.push_str(&format!(
            "{{\"phase\":{phase},\"name\":\"{name}\",\"at_ms\":{at}}}"
        ));
    }
    text.push(']');
    crate::publish_text(text)
}

/// The stride the throttle has settled on (for the tests and the stats).
pub fn stride() -> u64 {
    STRIDE.load(Ordering::Relaxed)
}

#[cfg(target_arch = "wasm32")]
mod imp {
    #[link(wasm_import_module = "pnpw_host")]
    extern "C" {
        /// The snapshot, throttled to ~100 ms or a phase boundary; returns
        /// the host's clock in ms (`performance.now()`), 0 when it has none.
        pub fn pnpw_progress(
            phase: u32,
            bytes_done: f64,
            bytes_planned: f64,
            blocks_done: f64,
        ) -> f64;
        /// One event, as it happens: `kind` is `pnp_accel::progress::EventKind`.
        pub fn pnpw_event(kind: u32, a: f64, b: f64);
        /// The host's clock, ms (`performance.now()`), for the module's own
        /// sub-stage timers (`pnp_prover::window::phase_ms`); 0 where there
        /// is none. Side-effect free, unlike `pnpw_progress`, whose first
        /// zero call starts the proof's clock.
        pub fn pnpw_now_ms() -> f64;
    }
}

/// Off target: the imports record what they were given, so the export
/// chain's test can hold the channel to its contract natively.
#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use std::sync::Mutex;

    /// `(phase, bytes_done, bytes_planned, blocks_done)` per call.
    pub static PROGRESS: Mutex<Vec<(u32, f64, f64, f64)>> = Mutex::new(Vec::new());
    /// `(kind, a, b)` per call.
    pub static EVENTS: Mutex<Vec<(u32, f64, f64)>> = Mutex::new(Vec::new());

    fn now_ms() -> f64 {
        static ANCHOR: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        ANCHOR
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_secs_f64()
            * 1000.0
            + 1.0
    }

    /// The clock, as the host import gives it.
    pub unsafe fn pnpw_now_ms() -> f64 {
        now_ms()
    }

    pub unsafe fn pnpw_progress(
        phase: u32,
        bytes_done: f64,
        bytes_planned: f64,
        blocks_done: f64,
    ) -> f64 {
        PROGRESS.lock().unwrap_or_else(|p| p.into_inner()).push((
            phase,
            bytes_done,
            bytes_planned,
            blocks_done,
        ));
        now_ms()
    }

    pub unsafe fn pnpw_event(kind: u32, a: f64, b: f64) {
        EVENTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((kind, a, b));
    }
}

/// Off target: take what the stub imports recorded — `(progress calls,
/// events)` — and clear them.
#[cfg(not(target_arch = "wasm32"))]
// Spelled out where it is used; an alias would only rename it.
#[allow(clippy::type_complexity)]
pub fn taken() -> (Vec<(u32, f64, f64, f64)>, Vec<(u32, f64, f64)>) {
    (
        std::mem::take(&mut *imp::PROGRESS.lock().unwrap_or_else(|p| p.into_inner())),
        std::mem::take(&mut *imp::EVENTS.lock().unwrap_or_else(|p| p.into_inner())),
    )
}

/// The snapshot as JSON, for a host that polls rather than listens
/// (`Pnp.progress()` in the loader): `{"phase","phase_name","phases",
/// "bytes_done","bytes_planned","blocks_done","gpu_blocks_done",
/// "ms_elapsed","ms_paused","running","paused","stride"}`. Returns the length
/// of the text at `pnpw_result_ptr`.
#[no_mangle]
pub extern "C" fn pnpw_progress_snapshot() -> i32 {
    let s = core::snapshot();
    // The transaction's two counters, appended — 0
    // outside a `pnpw_prove_tx`, and always present so a reader need not
    // test for them.
    let (proofs_done, proofs_total) = tx_proofs();
    let text = format!(
        "{{\"phase\":{},\"phase_name\":\"{}\",\"phases\":{},\"bytes_done\":{},\"bytes_planned\":{},\"blocks_done\":{},\"gpu_blocks_done\":{},\"ms_elapsed\":{},\"ms_paused\":{},\"running\":{},\"paused\":{},\"stride\":{},\"proofs_done\":{},\"proofs_total\":{}}}",
        s.phase,
        s.phase_name(),
        s.phases,
        s.bytes_done,
        s.bytes_planned,
        s.blocks_done,
        s.gpu_blocks_done,
        s.ms_elapsed,
        s.ms_paused,
        s.running,
        s.paused,
        stride(),
        proofs_done,
        proofs_total
    );
    crate::publish_text(text)
}

/// The transaction's `(proofs_done, proofs_total)`; zeros
/// on a module built without the `tx` feature.
#[cfg(feature = "tx")]
fn tx_proofs() -> (u64, u64) {
    crate::tx::proofs()
}
#[cfg(not(feature = "tx"))]
fn tx_proofs() -> (u64, u64) {
    (0, 0)
}
