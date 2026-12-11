//! What the running proof says about itself: one atomic snapshot and a
//! bounded ring of events. Progress is counted in bytes, not in phases.
//!
//! A proof is one synchronous call, so anything it *says* leaves only
//! through a call it makes. This module is where those calls land:
//!
//! * the store's passes [`tick`] once per block (one relaxed add, the same
//!   place the cancel checkpoint runs);
//! * the scratch store [`add_bytes`] for every byte it moves through its
//!   blob — reads and writes, RAM tier and disk alike, which is exactly the
//!   number `Store::io_bytes` reports;
//! * the prover names each of its [`PHASES`] as it reaches it
//!   ([`phase`], beside `diagnostics::Trace::record`);
//! * the host says how many bytes the split expects the scratch to move
//!   ([`set_planned`], the admission model's `io_bytes` at the prover's
//!   blocks) and which route it took ([`event`]).
//!
//! Everything is a process-wide atomic: natively the executor serialises
//! proofs, in the browser there is one instance, so the cell is the running
//! proof's. `done / planned` is monotone and deterministic — the same proof
//! moves the same bytes in the same order on every host — and the phase
//! gives it a name. A sink ([`set_sink`], [`set_event_sink`]) is called on
//! the proving thread: throttled by wall time on ticks (natively; the wasm
//! host throttles itself, see [`set_clock_ms`]) and unconditionally on
//! events, which every phase boundary is.
//!
//! This crate is host-free (blst, rayon, libc), so — like the cancel hook —
//! the sinks are plain function pointers: no allocation, no host type.

use std::sync::{
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    Mutex, RwLock,
};

/// The phase marks of the paged prover, in the order it records them
/// (`pnp-prover/src/paged.rs`, the `memory.record` sites). `phase` in a
/// [`Snapshot`] is an index into this table; a name the prover records that is
/// not here (the resident prover's `quotient.extended.inputs`) leaves the
/// phase where it was.
///
/// `advice.synthesized` and `advice.fractions.done` recur once per advice
/// phase of a multi-phase circuit; the snapshot's `phase` is monotone (the
/// largest index reached), the event carries the mark as recorded.
pub const PHASES: [&str; 14] = [
    "proof.start",
    "advice.start",
    "advice.synthesized",
    "advice.fractions.done",
    "advice.done",
    "lookups.permute.done",
    "products.done",
    "lookups.products.done",
    "vanishing.done",
    "cosets.done",
    "quotient.numerator.done",
    "quotient.done",
    "multi_open.start",
    "proof.done",
];

/// `PHASES.len()` as the snapshot carries it.
pub const PHASE_COUNT: u32 = PHASES.len() as u32;

/// The sub-stage marks ([`EventKind::Mark`], [`mark`]): what the paged prover
/// closes inside a phase, in the order a proof reaches them. The numerator's
/// two halves recur once per class (`b` = the class), the lookups' three once
/// per lookup (`b` = the lookup; the sort's mark carries 0, it is made where
/// the lookup is not known). A sub-stage's time is the stretch from the
/// previous mark or phase boundary to its mark.
pub const SUB_MARKS: [&str; 14] = [
    "lookups.permute.sorted",
    "lookups.permute.paired",
    "lookups.permute.committed",
    "numerator.class_cols",
    "numerator.windows",
    // A blocked four-step transform's passes (`pnp_domain::device::observe_passes`):
    // the column pass, the block pass (the in-memory transforms, the
    // device's when it has them), the transpose; `b` = the transform's
    // ordinal in the proof. A one-block transform marks only the block pass.
    "transform.columns",
    "transform.blocks",
    "transform.transpose",
    // The transform's start: the stretch to `transform.columns`
    // is then the column pass alone, not the producer of the column too.
    "transform.start",
    // The multi-open's pieces, each closing at its mark: the
    // `q` combinations, the divisions into `f`, its commitment, the `q`
    // evaluations at x3; the final combination and the last division are
    // one pass that closes at `multi_open.pi_division`; `proof.done` is
    // marked as that pass starts, and π's commitment is the rest.
    "multi_open.q_polys",
    "multi_open.f_poly",
    "multi_open.f_commit",
    "multi_open.q_evals",
    "multi_open.pi_division",
];

/// The index of `proof.done`, the last mark (the host's [`finish`] ends the proof).
pub const PHASE_DONE: u32 = PHASE_COUNT - 1;

/// Events the proof reports beside its progress. The discriminants are the
/// wire values (`PnpEvent.kind`, `pnpw_event`'s first argument).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// The route the host took: `a` = 1 in-core (tiered), 2 paged, 3 the
    /// resident prover (the `PNP_ROUTE_*` codes); `b` = the RAM tier's cap.
    Route = 1,
    /// The first byte of scratch reached the device under the RAM tier:
    /// `a` = the bytes of that write, `b` = the offset in the blob.
    TierSpilled = 2,
    /// A GPU backend was selected and the device answered none of the proof's
    /// MSMs (the temporal probe refused it, or the agent was gone): `a` =
    /// the CPU's calls, `b` = 0.
    GpuRefused = 3,
    /// An MSM the accelerator was routed went to blst: `a` = the CPU's
    /// calls so far, `b` = the device's.
    GpuFallback = 4,
    /// A phase boundary: `a` = the mark's index in [`PHASES`], `b` = how
    /// many marks the proof has recorded (a recurring mark counts each time).
    Phase = 5,
    /// The proof was parked at a checkpoint: `a` = the phase it was in.
    Paused = 6,
    /// The proof was released: `a` = the phase, `b` = the pause's length in ms.
    Resumed = 7,
    /// A proof resumed after the process died, from the journal's
    /// checkpoint: `a` = the phase it continues from, `b` = 0.
    ResumedFromPhase = 8,
    /// A proof of a transaction completed (the hosts' `pnp_prove_tx` /
    /// `pnpw_prove_tx`): `a` = proofs done so far, `b` = proofs the walk
    /// yields in all. Recorded by the host between the proofs, on the
    /// calling thread; the per-proof marks above are unchanged.
    TxProof = 9,
    /// A sub-stage mark inside a phase — the split the native
    /// `PNP_TRACE_STAGES` prints, on the wire for the hosts that have no
    /// stderr: `a` = the mark's index in [`SUB_MARKS`], `b` = the ordinal of the
    /// unit it closes (the numerator's class, the lookup). Between two
    /// marks of the same proof lies one sub-stage; a host that times them
    /// sums the stretches by name.
    Mark = 10,
}

impl EventKind {
    /// The kind for a wire value, if it is one.
    pub fn from_u32(v: u32) -> Option<Self> {
        Some(match v {
            1 => Self::Route,
            2 => Self::TierSpilled,
            3 => Self::GpuRefused,
            4 => Self::GpuFallback,
            5 => Self::Phase,
            6 => Self::Paused,
            7 => Self::Resumed,
            8 => Self::ResumedFromPhase,
            9 => Self::TxProof,
            10 => Self::Mark,
            _ => return None,
        })
    }

    /// The name the hosts print.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Route => "route",
            Self::TierSpilled => "tier_spilled",
            Self::GpuRefused => "gpu_refused",
            Self::GpuFallback => "gpu_fallback",
            Self::Phase => "phase",
            Self::Paused => "paused",
            Self::Resumed => "resumed",
            Self::ResumedFromPhase => "resumed_from_phase",
            Self::TxProof => "tx_proof",
            Self::Mark => "mark",
        }
    }
}

/// One event, as the ring holds it and the hosts hand it on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Event {
    /// An [`EventKind`] as its wire value.
    pub kind: u32,
    pub a: u64,
    pub b: u64,
    /// Milliseconds since the proof began ([`begin`]) when it happened.
    pub ms: u64,
}

impl Event {
    /// The kind, if the value is one.
    pub fn kind(&self) -> Option<EventKind> {
        EventKind::from_u32(self.kind)
    }
}

/// The proof's progress at one instant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The host's job identifier for the proof ([`set_job`]; 0 when the
    /// host set none).
    pub job: u64,
    /// The largest [`PHASES`] index the proof has reached.
    pub phase: u32,
    /// [`PHASE_COUNT`].
    pub phases: u32,
    /// Bytes the scratch store has moved (reads + writes, RAM and disk).
    pub bytes_done: u64,
    /// What the host expects it to move, from the split's model; 0 when
    /// the host set none.
    pub bytes_planned: u64,
    /// Blocks the store's passes have completed.
    pub blocks_done: u64,
    /// MSM blocks the accelerator answered, as the host reports them.
    pub gpu_blocks_done: u64,
    /// Wall milliseconds since the proof began, paused time included; 0
    /// before the first proof. Frozen at `proof.done`.
    pub ms_elapsed: u64,
    /// Of `ms_elapsed`, the milliseconds spent parked ([`paused`] /
    /// [`resumed`]), the current pause included.
    pub ms_paused: u64,
    /// Whether a proof is between its `proof.start` and its end.
    pub running: bool,
    /// Whether the proof is parked right now.
    pub paused: bool,
}

impl Snapshot {
    /// The name of `phase`.
    pub fn phase_name(&self) -> &'static str {
        PHASES.get(self.phase as usize).copied().unwrap_or("")
    }
}

/// A sink for the snapshot: called on the proving thread from [`tick`] no
/// more often than the interval ([`set_min_interval_ms`]) natively, and
/// after every event. It must return quickly and must not call back into
/// the prover.
pub type Sink = fn(&Snapshot);
/// A sink for events: called on the proving thread as each is recorded,
/// with the snapshot at that moment.
pub type EventSink = fn(&Event, &Snapshot);

/// How many events the ring keeps before the oldest is dropped.
pub const RING_CAPACITY: usize = 64;

static JOB: AtomicU64 = AtomicU64::new(0);
static PHASE: AtomicU32 = AtomicU32::new(0);
static MARKS: AtomicU64 = AtomicU64::new(0);
static BYTES_DONE: AtomicU64 = AtomicU64::new(0);
static BYTES_PLANNED: AtomicU64 = AtomicU64::new(0);
static PLANNED_ARMED: AtomicBool = AtomicBool::new(false);
static BLOCKS_DONE: AtomicU64 = AtomicU64::new(0);
static GPU_BLOCKS_DONE: AtomicU64 = AtomicU64::new(0);
static START_MS: AtomicU64 = AtomicU64::new(0);
static END_MS: AtomicU64 = AtomicU64::new(0);
static RUNNING: AtomicBool = AtomicBool::new(false);
static PAUSED_MS: AtomicU64 = AtomicU64::new(0);
static PAUSE_SINCE_MS: AtomicU64 = AtomicU64::new(0);
static PAUSED: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static RING: Mutex<std::collections::VecDeque<Event>> =
    Mutex::new(std::collections::VecDeque::new());

static SINK: RwLock<Option<Sink>> = RwLock::new(None);
static EVENT_SINK: RwLock<Option<EventSink>> = RwLock::new(None);
static HAS_SINK: AtomicBool = AtomicBool::new(false);
static MIN_INTERVAL_MS: AtomicU64 = AtomicU64::new(100);
static LAST_EMIT_MS: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// The clock
// ---------------------------------------------------------------------------

#[cfg(not(target_arch = "wasm32"))]
fn now_ms() -> u64 {
    static ANCHOR: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    // 1 so that "no time yet" (0) never collides with the anchor itself.
    ANCHOR
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
        + 1
}

#[cfg(target_arch = "wasm32")]
static HOST_CLOCK_MS: AtomicU64 = AtomicU64::new(1);

#[cfg(target_arch = "wasm32")]
fn now_ms() -> u64 {
    HOST_CLOCK_MS.load(Ordering::Relaxed)
}

/// wasm32 only: the host's clock, in milliseconds from any epoch, as the
/// module last learned it. `std::time::Instant` does not exist on
/// `wasm32-unknown-unknown`, so the module that owns the host imports
/// feeds the clock it gets back from them (`pnpw_progress` returns
/// `performance.now()`), and `ms_elapsed` / `Event::ms` are measured on
/// it. A no-op natively.
pub fn set_clock_ms(ms: u64) {
    #[cfg(target_arch = "wasm32")]
    {
        HOST_CLOCK_MS.store(ms.max(1), Ordering::Relaxed);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = ms;
    }
}

// ---------------------------------------------------------------------------
// The proof's lifecycle
// ---------------------------------------------------------------------------

/// A proof begins: the counters are zeroed, the clock starts, `phase` is
/// 0. `bytes_planned` is kept when the host armed it since the last proof
/// ([`set_planned`]) and cleared otherwise, so a host that plans nothing
/// reads 0 rather than the previous proof's number. Called by the prover
/// prover at `proof.start`; idempotent within a proof only in the sense that
/// a second call restarts the count.
pub fn begin() {
    reset_counters();
    // A planned proof's clock started at the plan (the route event is on
    // it); an unplanned one starts here.
    if !PLANNED_ARMED.swap(false, Ordering::AcqRel) {
        BYTES_PLANNED.store(0, Ordering::Relaxed);
        START_MS.store(now_ms(), Ordering::Relaxed);
    }
    END_MS.store(0, Ordering::Relaxed);
    RUNNING.store(true, Ordering::Release);
}

/// The proof is over: the proving call returned, whichever way. Freezes
/// `ms_elapsed`, and sends the sinks one last, unthrottled snapshot — the
/// prover moves a few columns after its `proof.done` mark (the final
/// commitments), and this is the message that carries them. Idempotent.
/// The HOST calls it, after the call returns (a failed or cancelled proof
/// does not read as running); the last mark alone does not end a proof.
pub fn finish() {
    if RUNNING.swap(false, Ordering::AcqRel) {
        if PAUSED.swap(false, Ordering::AcqRel) {
            let since = PAUSE_SINCE_MS.load(Ordering::Relaxed);
            PAUSED_MS.fetch_add(now_ms().saturating_sub(since), Ordering::Relaxed);
        }
        END_MS.store(now_ms(), Ordering::Relaxed);
        emit_snapshot(true);
    }
}

/// The host's identifier for the job the next snapshot belongs to (a
/// context handle natively). Read back as `Snapshot::job`.
pub fn set_job(job: u64) {
    JOB.store(job, Ordering::Relaxed);
}

/// What the host expects the proof's stores to move for the proof about to
/// start (the admission model's `io_bytes` at the prover's blocks less the
/// SRS bases; `pnp-ffi/src/progress.rs`, `pnp-wasm/src/progress.rs`). A
/// plan is the first thing a host says about a proof, before the prover's
/// [`begin`]: the previous proof's counters are zeroed here, so the
/// `route` event that follows — and the snapshot it brings the sinks —
/// carry the new proof's numbers. Armed for the next [`begin`], which
/// keeps it; a plan set during a proof updates the running snapshot.
pub fn set_planned(bytes: u64) {
    if !RUNNING.load(Ordering::Acquire) {
        reset_counters();
        END_MS.store(0, Ordering::Relaxed);
        START_MS.store(now_ms(), Ordering::Relaxed);
    }
    BYTES_PLANNED.store(bytes, Ordering::Relaxed);
    PLANNED_ARMED.store(true, Ordering::Release);
}

fn reset_counters() {
    PHASE.store(0, Ordering::Relaxed);
    MARKS.store(0, Ordering::Relaxed);
    BYTES_DONE.store(0, Ordering::Relaxed);
    BLOCKS_DONE.store(0, Ordering::Relaxed);
    GPU_BLOCKS_DONE.store(0, Ordering::Relaxed);
    PAUSED_MS.store(0, Ordering::Relaxed);
    PAUSE_SINCE_MS.store(0, Ordering::Relaxed);
    PAUSED.store(false, Ordering::Relaxed);
    LAST_EMIT_MS.store(0, Ordering::Relaxed);
}

/// One block of a store pass completed. One relaxed add; the sink, when
/// one is installed, is offered the snapshot under the throttle.
#[inline]
pub fn tick() {
    BLOCKS_DONE.fetch_add(1, Ordering::Relaxed);
    if HAS_SINK.load(Ordering::Relaxed) {
        emit_snapshot(false);
    }
}

/// `n` bytes moved through the scratch store's blob. One relaxed add.
#[inline]
pub fn add_bytes(n: u64) {
    BYTES_DONE.fetch_add(n, Ordering::Relaxed);
}

/// The accelerator's block count as the host reads it off its backend.
pub fn set_gpu_blocks(n: u64) {
    GPU_BLOCKS_DONE.store(n, Ordering::Relaxed);
}

/// The prover reached the mark `name`. Returns its index in [`PHASES`] when
/// it is one. Every mark is an event, which reaches the sinks unthrottled.
/// `proof.done` is the last mark, not the end: the host [`finish`]es when
/// the call returns.
pub fn phase(name: &str) -> Option<u32> {
    let idx = PHASES.iter().position(|p| *p == name).map(|i| i as u32);
    let marks = MARKS.fetch_add(1, Ordering::Relaxed) + 1;
    if let Some(i) = idx {
        PHASE.fetch_max(i, Ordering::Relaxed);
        event(EventKind::Phase, i as u64, marks);
    }
    idx
}

/// The prover closed the sub-stage `name` (one of [`SUB_MARKS`]) for `ordinal`.
/// Returns the mark's index when it is one. An event, unthrottled, like a
/// phase boundary; the snapshot's phase does not move.
pub fn mark(name: &str, ordinal: u64) -> Option<u32> {
    let idx = SUB_MARKS.iter().position(|m| *m == name).map(|i| i as u32);
    if let Some(i) = idx {
        event(EventKind::Mark, i as u64, ordinal);
    }
    idx
}

/// The proof was parked at a checkpoint (called as the first worker
/// blocks). Idempotent while parked.
pub fn paused() {
    if !PAUSED.swap(true, Ordering::AcqRel) {
        PAUSE_SINCE_MS.store(now_ms(), Ordering::Relaxed);
        event(EventKind::Paused, PHASE.load(Ordering::Relaxed) as u64, 0);
    }
}

/// The proof was released. The pause's length goes into `ms_paused`.
/// Idempotent when not parked.
pub fn resumed() {
    if PAUSED.swap(false, Ordering::AcqRel) {
        let since = PAUSE_SINCE_MS.load(Ordering::Relaxed);
        let len = now_ms().saturating_sub(since);
        PAUSED_MS.fetch_add(len, Ordering::Relaxed);
        event(
            EventKind::Resumed,
            PHASE.load(Ordering::Relaxed) as u64,
            len,
        );
    }
}

/// A proof continues from the journal's checkpoint at `phase` after the
/// process died (the resume path calls this before it skips ahead). Sets the
/// phase and records the event.
pub fn resumed_from_phase(phase: u32) {
    PHASE.fetch_max(phase.min(PHASE_DONE), Ordering::Relaxed);
    event(EventKind::ResumedFromPhase, phase as u64, 0);
}

/// Record an event: into the ring (the oldest dropped past
/// [`RING_CAPACITY`], counted by [`events_dropped`]) and to the event sink
/// and the snapshot sink, unthrottled, on the calling thread.
pub fn event(kind: EventKind, a: u64, b: u64) {
    let e = Event {
        kind: kind as u32,
        a,
        b,
        ms: elapsed_ms(),
    };
    {
        let mut ring = RING.lock().unwrap_or_else(|p| p.into_inner());
        if ring.len() == RING_CAPACITY {
            ring.pop_front();
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
        ring.push_back(e);
    }
    if HAS_SINK.load(Ordering::Relaxed) {
        let s = snapshot();
        // The pointers are copied out and the read guards dropped BEFORE
        // the sinks run: a sink may record an event of its own (the wasm
        // host's GPU census does), which takes these locks again.
        let event_sink = *EVENT_SINK.read().unwrap_or_else(|p| p.into_inner());
        let sink = *SINK.read().unwrap_or_else(|p| p.into_inner());
        if let Some(sink) = event_sink {
            sink(&e, &s);
        }
        if let Some(sink) = sink {
            LAST_EMIT_MS.store(now_ms(), Ordering::Relaxed);
            sink(&s);
        }
    }
}

/// The first byte of scratch reached the device under a RAM tier
/// (`TieredBlob` calls this once per blob).
pub fn tier_spilled(bytes: u64, offset: u64) {
    event(EventKind::TierSpilled, bytes, offset);
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

fn elapsed_ms() -> u64 {
    let start = START_MS.load(Ordering::Relaxed);
    if start == 0 {
        return 0;
    }
    let end = END_MS.load(Ordering::Relaxed);
    let now = if end != 0 { end } else { now_ms() };
    now.saturating_sub(start)
}

/// The snapshot, from any thread.
pub fn snapshot() -> Snapshot {
    let paused = PAUSED.load(Ordering::Relaxed);
    let mut ms_paused = PAUSED_MS.load(Ordering::Relaxed);
    if paused && END_MS.load(Ordering::Relaxed) == 0 {
        ms_paused += now_ms().saturating_sub(PAUSE_SINCE_MS.load(Ordering::Relaxed));
    }
    Snapshot {
        job: JOB.load(Ordering::Relaxed),
        phase: PHASE.load(Ordering::Relaxed),
        phases: PHASE_COUNT,
        bytes_done: BYTES_DONE.load(Ordering::Relaxed),
        bytes_planned: BYTES_PLANNED.load(Ordering::Relaxed),
        blocks_done: BLOCKS_DONE.load(Ordering::Relaxed),
        gpu_blocks_done: GPU_BLOCKS_DONE.load(Ordering::Relaxed),
        ms_elapsed: elapsed_ms(),
        ms_paused,
        running: RUNNING.load(Ordering::Relaxed),
        paused,
    }
}

/// Move up to `out.len()` events out of the ring, oldest first; returns
/// how many. What is not drained stays for the next call.
pub fn drain_events(out: &mut [Event]) -> usize {
    let mut ring = RING.lock().unwrap_or_else(|p| p.into_inner());
    let n = out.len().min(ring.len());
    for slot in out.iter_mut().take(n) {
        *slot = ring.pop_front().unwrap_or_default();
    }
    n
}

/// Events the ring dropped for want of a reader, since process start.
pub fn events_dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

/// Events waiting in the ring.
pub fn events_pending() -> usize {
    RING.lock().unwrap_or_else(|p| p.into_inner()).len()
}

/// Empty the ring.
pub fn clear_events() {
    RING.lock().unwrap_or_else(|p| p.into_inner()).clear();
}

// ---------------------------------------------------------------------------
// The sinks
// ---------------------------------------------------------------------------

/// Install (or with `None` remove) the snapshot sink. Idempotent.
pub fn set_sink(sink: Option<Sink>) {
    *SINK.write().unwrap_or_else(|p| p.into_inner()) = sink;
    refresh_has_sink();
}

/// Install (or with `None` remove) the event sink. Idempotent.
pub fn set_event_sink(sink: Option<EventSink>) {
    *EVENT_SINK.write().unwrap_or_else(|p| p.into_inner()) = sink;
    refresh_has_sink();
}

fn refresh_has_sink() {
    let has = SINK.read().unwrap_or_else(|p| p.into_inner()).is_some()
        || EVENT_SINK
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_some();
    HAS_SINK.store(has, Ordering::Release);
}

/// The least wall time between two snapshot sinks from [`tick`], natively.
/// Default 100 ms; 0 is every block. Events are never throttled.
pub fn set_min_interval_ms(ms: u64) {
    MIN_INTERVAL_MS.store(ms, Ordering::Relaxed);
}

/// The interval as set.
pub fn min_interval_ms() -> u64 {
    MIN_INTERVAL_MS.load(Ordering::Relaxed)
}

fn emit_snapshot(force: bool) {
    let sink = *SINK.read().unwrap_or_else(|p| p.into_inner());
    let Some(sink) = sink else { return };
    if !force {
        // Natively the throttle is the wall clock. On wasm32 the clock only
        // advances when the host module feeds it (`set_clock_ms`), which it
        // does from inside its own sink — so there the sink sees every tick
        // and throttles itself.
        #[cfg(not(target_arch = "wasm32"))]
        {
            let now = now_ms();
            let last = LAST_EMIT_MS.load(Ordering::Relaxed);
            if now.saturating_sub(last) < MIN_INTERVAL_MS.load(Ordering::Relaxed) {
                return;
            }
            if LAST_EMIT_MS
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
        }
    } else {
        LAST_EMIT_MS.store(now_ms(), Ordering::Relaxed);
    }
    sink(&snapshot());
}

#[cfg(test)]
mod tests {
    use super::*;

    // The statics are process-wide, so the tests run one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());
    static SEEN: Mutex<Vec<Snapshot>> = Mutex::new(Vec::new());
    static SEEN_EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());

    fn sink(s: &Snapshot) {
        SEEN.lock().unwrap().push(*s);
    }
    fn event_sink(e: &Event, _: &Snapshot) {
        SEEN_EVENTS.lock().unwrap().push(*e);
    }

    #[test]
    fn a_proof_counts_blocks_bytes_and_phases_and_keeps_the_plan_it_was_armed_with() {
        let _serial = SERIAL.lock().unwrap();
        set_sink(None);
        set_event_sink(None);
        clear_events();
        set_job(42);
        set_planned(1000);
        begin();
        let s = snapshot();
        assert!(s.running && !s.paused);
        assert_eq!(
            (
                s.job,
                s.phase,
                s.phases,
                s.bytes_planned,
                s.bytes_done,
                s.blocks_done
            ),
            (42, 0, PHASE_COUNT, 1000, 0, 0)
        );
        assert_eq!(phase("proof.start"), Some(0));
        for _ in 0..5 {
            tick();
            add_bytes(200);
        }
        assert_eq!(phase("advice.done"), Some(4));
        assert_eq!(
            phase("advice.synthesized"),
            Some(2),
            "a recurring mark is recorded"
        );
        assert_eq!(snapshot().phase, 4, "but the phase is monotone");
        assert_eq!(
            phase("quotient.extended.inputs"),
            None,
            "the resident prover's extra mark is not a phase"
        );
        assert_eq!(snapshot().phase, 4);
        assert_eq!(phase("proof.done"), Some(PHASE_DONE));
        assert!(
            snapshot().running,
            "the last mark does not end the proof; the host does"
        );
        add_bytes(24);
        finish();
        let s = snapshot();
        assert!(!s.running);
        assert_eq!(
            (s.phase, s.bytes_done, s.blocks_done),
            (PHASE_DONE, 1024, 5)
        );
        assert_eq!(s.phase_name(), "proof.done");
        // The events: four phase marks, in order, with the mark count.
        let mut out = [Event::default(); 8];
        let n = drain_events(&mut out);
        assert_eq!(n, 4);
        assert_eq!(
            out[..4]
                .iter()
                .map(|e| (e.kind, e.a, e.b))
                .collect::<Vec<_>>(),
            vec![(5, 0, 1), (5, 4, 2), (5, 2, 3), (5, PHASE_DONE as u64, 5)]
        );
        assert_eq!(drain_events(&mut out), 0);
        // A second proof without a plan reads 0, not the last one's.
        begin();
        assert_eq!(snapshot().bytes_planned, 0);
        assert_eq!(snapshot().blocks_done, 0);
        finish();
    }

    #[test]
    fn the_ring_is_bounded_and_counts_what_it_drops() {
        let _serial = SERIAL.lock().unwrap();
        set_sink(None);
        set_event_sink(None);
        clear_events();
        let dropped0 = events_dropped();
        begin();
        for i in 0..(RING_CAPACITY as u64 + 10) {
            event(EventKind::TierSpilled, i, 0);
        }
        assert_eq!(events_pending(), RING_CAPACITY);
        assert_eq!(events_dropped() - dropped0, 10);
        let mut out = vec![Event::default(); RING_CAPACITY + 5];
        assert_eq!(drain_events(&mut out), RING_CAPACITY);
        assert_eq!(out[0].a, 10, "the oldest ten were dropped");
        assert_eq!(out[RING_CAPACITY - 1].a, RING_CAPACITY as u64 + 9);
        finish();
    }

    #[test]
    fn sinks_see_every_event_and_ticks_under_the_throttle() {
        let _serial = SERIAL.lock().unwrap();
        clear_events();
        SEEN.lock().unwrap().clear();
        SEEN_EVENTS.lock().unwrap().clear();
        set_sink(Some(sink));
        set_event_sink(Some(event_sink));
        set_min_interval_ms(1_000_000);
        begin();
        phase("proof.start");
        for _ in 0..100 {
            tick();
        }
        phase("advice.start");
        finish();
        set_sink(None);
        set_event_sink(None);
        set_min_interval_ms(100);
        let seen = SEEN.lock().unwrap().clone();
        let events = SEEN_EVENTS.lock().unwrap().clone();
        // Two phase events, both delivered; the ticks throttled away under a
        // 1000 s interval; the finish forced one.
        assert_eq!(events.iter().map(|e| e.a).collect::<Vec<_>>(), vec![0, 1]);
        assert_eq!(
            seen.len(),
            3,
            "two events and the finish, no throttled tick: {seen:?}"
        );
        assert!(seen.iter().all(|s| s.phases == PHASE_COUNT));
        assert_eq!(seen[2].blocks_done, 100);
        assert!(!seen[2].running);
        // With the throttle at 0 every tick reaches the sink.
        SEEN.lock().unwrap().clear();
        set_sink(Some(sink));
        set_min_interval_ms(0);
        begin();
        for _ in 0..10 {
            tick();
        }
        set_sink(None);
        set_min_interval_ms(100);
        assert_eq!(SEEN.lock().unwrap().len(), 10);
        finish();
    }

    #[test]
    fn pauses_are_accounted_and_a_resume_from_a_checkpoint_sets_the_phase() {
        let _serial = SERIAL.lock().unwrap();
        set_sink(None);
        set_event_sink(None);
        clear_events();
        begin();
        phase("proof.start");
        paused();
        paused();
        assert!(snapshot().paused);
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(
            snapshot().ms_paused >= 25,
            "a running pause is counted: {:?}",
            snapshot()
        );
        resumed();
        resumed();
        let s = snapshot();
        assert!(!s.paused);
        assert!(s.ms_paused >= 25 && s.ms_paused <= s.ms_elapsed, "{s:?}");
        resumed_from_phase(9);
        assert_eq!(snapshot().phase, 9);
        let mut out = [Event::default(); 8];
        let n = drain_events(&mut out);
        assert_eq!(
            out[..n].iter().map(|e| e.kind).collect::<Vec<_>>(),
            vec![5, 6, 7, 8]
        );
        assert!(out[2].b >= 25, "the resume carries the pause's length");
        finish();
        let frozen = snapshot().ms_elapsed;
        std::thread::sleep(std::time::Duration::from_millis(15));
        assert_eq!(snapshot().ms_elapsed, frozen, "elapsed freezes at the end");
    }

    #[test]
    fn a_sub_stage_mark_is_an_event_and_moves_no_phase() {
        let _serial = SERIAL.lock().unwrap();
        set_sink(None);
        set_event_sink(None);
        begin();
        phase("advice.done");
        assert_eq!(mark("numerator.windows", 3), Some(4));
        assert_eq!(mark("no.such.mark", 0), None);
        let mut ev = [Event::default(); RING_CAPACITY];
        let n = drain_events(&mut ev);
        let m = ev[..n]
            .iter()
            .filter(|e| e.kind == EventKind::Mark as u32)
            .collect::<Vec<_>>();
        assert_eq!(m.len(), 1);
        assert_eq!((m[0].a, m[0].b), (4, 3));
        assert_eq!(snapshot().phase_name(), "advice.done");
        assert_eq!(SUB_MARKS[m[0].a as usize], "numerator.windows");
        finish();
    }

    #[test]
    fn event_kinds_round_trip_their_wire_values() {
        // 1..=8 are the per-proof events; 9 (`tx_proof`) is the transaction
        // walk's; 10 (`mark`) the sub-stage marks.
        for v in 1..=10 {
            let k = EventKind::from_u32(v).unwrap();
            assert_eq!(k as u32, v);
            assert!(!k.name().is_empty());
        }
        assert_eq!(EventKind::from_u32(9), Some(EventKind::TxProof));
        assert_eq!(EventKind::TxProof.name(), "tx_proof");
        assert_eq!(EventKind::from_u32(10), Some(EventKind::Mark));
        assert_eq!(EventKind::Mark.name(), "mark");
        assert_eq!(EventKind::from_u32(0), None);
        assert_eq!(EventKind::from_u32(11), None);
        assert_eq!(PHASES[PHASE_DONE as usize], "proof.done");
        assert_eq!(PHASE_COUNT, 14);
    }
}
