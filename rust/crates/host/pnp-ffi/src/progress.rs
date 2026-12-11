//! Progress and events: what an application can read of a proof while it
//! runs.
//!
//! `pnp_accel::progress` keeps one snapshot of the proof, which gives its
//! progress in bytes moved and not only as a phase number. [`pnp_progress`]
//! reads the snapshot from any thread. The callback set with
//! [`pnp_set_progress_callback`] receives it on the proving thread.
//! [`pnp_events`] drains the events.
//!
//! None of these take the runtime lock. A proof holds that lock for as long
//! as it runs, and an application asks for progress during a proof, so the
//! entries read the atomics that the prover writes. The counters of the GPU
//! backend are behind the lock. The share of the GPU in the proof
//! (`gpu_blocks_done`, and the `gpu_refused` and `gpu_fallback` events) is
//! therefore read from those counters around the proving call, outside the
//! lock. It reaches the snapshot and the event ring as the call returns.

use super::*;
use pnp_accel::progress as core;
use pnp_store::Budget;
use std::ffi::c_void;
use std::sync::Mutex;

/// The progress of the running proof, or of the last one.
///
/// The struct is 10 `uint64_t`, a 32-byte name and the two counters of the
/// transaction, which were appended under the struct-size rule of the
/// header. That is 12 `uint64_t` and 32 bytes: 128 bytes, no padding. The
/// first 112 bytes keep their offsets. `layout_matches_header` pins the
/// size.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PnpProgress {
    /// The largest phase index reached, `0..phases`.
    pub phase: u64,
    /// How many phases there are (`PNP_PROGRESS_PHASES`).
    pub phases: u64,
    /// Bytes the scratch store has moved (reads + writes, RAM and disk).
    pub bytes_done: u64,
    /// The bytes the model of the split expects it to move. 0 when nothing
    /// was planned.
    pub bytes_planned: u64,
    /// Blocks the store's passes have completed.
    pub blocks_done: u64,
    /// MSM blocks the GPU computed (filled as the proof returns).
    pub gpu_blocks_done: u64,
    /// Wall milliseconds since the proof began, paused time included.
    pub ms_elapsed: u64,
    /// Of those, milliseconds spent parked.
    pub ms_paused: u64,
    /// `PNP_PROGRESS_IDLE` / `_RUNNING` / `_PAUSED`.
    pub state: u64,
    /// The context handle the proof runs (ran) under; 0 for a fixture.
    pub job: u64,
    /// The phase's name, NUL-terminated ASCII.
    pub phase_name: [u8; 32],
    /// Proofs of the running (or last) transaction completed so
    /// far; 0 outside a `pnp_prove_tx`.
    pub proofs_done: u64,
    /// The proofs that transaction's walk yields; 0 outside one.
    pub proofs_total: u64,
}

/// `PnpEvent`: one event of the proof. 4 `uint64_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PnpEvent {
    /// `PNP_EVENT_*`.
    pub kind: u64,
    pub a: u64,
    pub b: u64,
    /// Milliseconds since the proof began.
    pub ms: u64,
}

/// No proof has run, or the last one ended.
pub const PNP_PROGRESS_IDLE: u64 = 0;
/// A proof is between its first and its last phase mark.
pub const PNP_PROGRESS_RUNNING: u64 = 1;
/// The proof is parked at a checkpoint (`pnp_pause`).
pub const PNP_PROGRESS_PAUSED: u64 = 2;
/// `PnpProgress.phases`.
pub const PNP_PROGRESS_PHASES: u64 = core::PHASE_COUNT as u64;

/// `PnpEvent.kind`, as `pnp_accel::progress::EventKind` numbers them.
pub const PNP_EVENT_ROUTE: u64 = core::EventKind::Route as u64;
pub const PNP_EVENT_TIER_SPILLED: u64 = core::EventKind::TierSpilled as u64;
pub const PNP_EVENT_GPU_REFUSED: u64 = core::EventKind::GpuRefused as u64;
pub const PNP_EVENT_GPU_FALLBACK: u64 = core::EventKind::GpuFallback as u64;
pub const PNP_EVENT_PHASE: u64 = core::EventKind::Phase as u64;
pub const PNP_EVENT_PAUSED: u64 = core::EventKind::Paused as u64;
pub const PNP_EVENT_RESUMED: u64 = core::EventKind::Resumed as u64;
pub const PNP_EVENT_RESUMED_FROM_PHASE: u64 = core::EventKind::ResumedFromPhase as u64;

/// The application's callback: `user` as given, the snapshot, and the
/// event that caused the call or NULL for a throttled tick.
pub type PnpProgressCallback = Option<
    unsafe extern "C" fn(user: *mut c_void, progress: *const PnpProgress, event: *const PnpEvent),
>;

/// The callback and its `user` pointer, behind the lock that serialises a
/// call against the removal of the callback.
///
/// `pnp_set_progress_callback(NULL, …)` returns only once no call is in
/// flight, so an application may free `user` after it. The lock is held
/// across the call, which is why the callback must not call
/// `pnp_set_progress_callback`.
static CALLBACK: Mutex<(PnpProgressCallback, usize)> = Mutex::new((None, 0));

fn fill(out: &mut PnpProgress, s: &core::Snapshot) {
    *out = PnpProgress {
        phase: s.phase as u64,
        phases: s.phases as u64,
        bytes_done: s.bytes_done,
        bytes_planned: s.bytes_planned,
        blocks_done: s.blocks_done,
        gpu_blocks_done: s.gpu_blocks_done,
        ms_elapsed: s.ms_elapsed,
        ms_paused: s.ms_paused,
        state: if s.paused {
            PNP_PROGRESS_PAUSED
        } else if s.running {
            PNP_PROGRESS_RUNNING
        } else {
            PNP_PROGRESS_IDLE
        },
        job: s.job,
        phase_name: [0; 32],
        proofs_done: 0,
        proofs_total: 0,
    };
    (out.proofs_done, out.proofs_total) = crate::tx::proofs();
    let name = s.phase_name().as_bytes();
    let n = name.len().min(31);
    out.phase_name[..n].copy_from_slice(&name[..n]);
}

fn deliver(s: &core::Snapshot, e: Option<&core::Event>) {
    let guard = CALLBACK.lock().unwrap_or_else(|p| p.into_inner());
    let (Some(cb), user) = *guard else { return };
    let mut p = PnpProgress::default();
    fill(&mut p, s);
    let ev = e.map(|e| PnpEvent {
        kind: e.kind as u64,
        a: e.a,
        b: e.b,
        ms: e.ms,
    });
    let ev_ptr = ev
        .as_ref()
        .map_or(std::ptr::null(), |e| e as *const PnpEvent);
    // SAFETY: the application registered `cb` and `user` together and
    // keeps `user` alive until it clears the callback, which waits on this
    // lock; the snapshot and the event are stack-local for the call.
    unsafe { cb(user as *mut c_void, &p, ev_ptr) };
}

fn on_snapshot(s: &core::Snapshot) {
    deliver(s, None);
}

fn on_event(e: &core::Event, s: &core::Snapshot) {
    deliver(s, Some(e));
}

/// Whether `handle` may read the snapshot: any handle when no proof runs
/// (the snapshot is the last proof's), else 0 or the running job's.
fn admits(handle: u64, s: &core::Snapshot) -> bool {
    !s.running || handle == 0 || handle == s.job
}

/// Reads the progress of the running proof, or of the last one. It can be
/// called from any thread and does not take the runtime lock.
///
/// # Safety
/// `out` points to writable `PnpProgress` storage.
#[no_mangle]
pub unsafe extern "C" fn pnp_progress(handle: u64, out: *mut PnpProgress) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    let s = core::snapshot();
    if !admits(handle, &s) {
        return PNP_ERR_HANDLE;
    }
    let mut p = PnpProgress::default();
    fill(&mut p, &s);
    out.write(p);
    PNP_OK
}

/// Sets the progress callback `cb`, or clears it with NULL.
///
/// The callback is called on the proving thread with the snapshot. It is
/// called at every event, and every phase boundary is an event. It is also
/// called on the block ticks of the store, at most once per
/// `min_interval_ms` (0 = every block).
///
/// Clearing waits for a call in flight to return, so `user` may be freed
/// afterwards. The callback must not call this entry, or any `pnp_*` entry
/// that takes the runtime lock, which the proof holds. `min_interval_ms`
/// applies to the whole process, whichever sink reads it.
///
/// # Safety
/// `cb`, when non-NULL, must be callable with `user` from any thread
/// until this entry is called again.
#[no_mangle]
pub unsafe extern "C" fn pnp_set_progress_callback(
    cb: PnpProgressCallback,
    user: *mut c_void,
    min_interval_ms: u64,
) -> i32 {
    core::set_min_interval_ms(min_interval_ms);
    {
        let mut guard = CALLBACK.lock().unwrap_or_else(|p| p.into_inner());
        *guard = (cb, user as usize);
    }
    if cb.is_some() {
        core::set_sink(Some(on_snapshot));
        core::set_event_sink(Some(on_event));
    } else {
        core::set_sink(None);
        core::set_event_sink(None);
    }
    PNP_OK
}

/// Drains up to `cap` events into `out`, oldest first.
///
/// Returns the count (0 when none wait), or an error. The event ring keeps
/// the last 64 events. Events that are not read are dropped, and
/// `pnp_events_dropped` counts them. The handle rule is that of
/// `pnp_progress`.
///
/// # Safety
/// `out` points to `cap` writable `PnpEvent` elements.
#[no_mangle]
pub unsafe extern "C" fn pnp_events(handle: u64, out: *mut PnpEvent, cap: u32) -> i32 {
    if out.is_null() && cap != 0 {
        return PNP_ERR_NULL_ARG;
    }
    if !admits(handle, &core::snapshot()) {
        return PNP_ERR_HANDLE;
    }
    let cap = (cap as usize).min(core::RING_CAPACITY * 4);
    let mut buf = vec![core::Event::default(); cap];
    let n = core::drain_events(&mut buf);
    for (i, e) in buf[..n].iter().enumerate() {
        out.add(i).write(PnpEvent {
            kind: e.kind as u64,
            a: e.a,
            b: e.b,
            ms: e.ms,
        });
    }
    n as i32
}

/// Events the ring dropped unread since the process started.
#[no_mangle]
pub extern "C" fn pnp_events_dropped() -> u64 {
    core::events_dropped()
}

// ---------------------------------------------------------------------------
// The seams the context calls
// ---------------------------------------------------------------------------

/// `pnp_admit::Shape` for the [`paged::Shape`] of this crate. It is the
/// mapping that `context::admitted_floor` uses, kept here so that the plan
/// and the memory floor read the same counts.
pub(crate) fn progress_admit_shape(shape: &paged::Shape) -> pnp_admit::Shape {
    pnp_admit::Shape {
        advice: shape.advice as u32,
        instance: shape.instance as u32,
        fixed: shape.fixed as u32,
        selectors: 0,
        permutation: shape.perm_cols as u32,
        fixed_gates_only: shape.fixed_gates_only as u32,
        lookups: shape.lookups as u32,
        trashcans: shape.trash as u32,
        degree: shape.degree as u32,
        blinding_factors: shape.blinding_factors as u32,
        max_query_rotation: shape.reach as u32,
        point_sets: shape.points as u32,
        source: pnp_admit::shape::ShapeSource::Arch,
    }
}

/// The bytes the stores of a proof (the scratch and the key index) are
/// expected to move for `shape` under `budget`.
///
/// It is the `io_bytes` of the plan's model at the blocks the budget buys
/// (`PagedForecast` of pnp-admit, native calibration), less the SRS bases
/// that the model prices beside them. The bases are three volumes per
/// commitment, and they are read from the published file, not from a store.
/// Measured against the counters of the stores on the golden proofs,
/// `bytes_done / bytes_planned` ends at 0.92–0.99 at block = n (k=13..15)
/// and at 0.77–1.05 on a 1 MiB budget.
pub(crate) fn planned_io_bytes(
    shape: &paged::Shape,
    budget: &Budget,
    forms: pnp_admit::IndexForms,
) -> u64 {
    let model = pnp_admit::PagedForecast::with_forms(
        &progress_admit_shape(shape),
        shape.k,
        budget.resident_bytes,
        budget.threads.max(1) as u32,
        &pnp_admit::Calibration::native(),
        forms,
    );
    store_bytes(&model.io, shape.k)
}

/// The volumes of [`pnp_admit::paged::Io`] that go through a store, in
/// bytes: the total less the three volumes of bases out of the four of each
/// commitment.
pub(crate) fn store_bytes(io: &pnp_admit::paged::Io, k: u32) -> u64 {
    let n = 1u64 << k.min(40);
    ((io.total_volumes - io.commitments * 0.75).max(0.0) * (32 * n) as f64) as u64
}

/// Records, before a proof, the planned bytes and the route the proof is
/// about to take. `route` is coded as in `PnpPagedStats.route`, and
/// `ram_tier` is the cap of the RAM tier.
pub(crate) fn plan(
    shape: &paged::Shape,
    budget: &Budget,
    route: u64,
    ram_tier: u64,
    forms: pnp_admit::IndexForms,
) {
    core::set_planned(planned_io_bytes(shape, budget, forms));
    core::event(core::EventKind::Route, route, ram_tier);
}

/// The counters of the GPU backend before a proving call. They are sampled
/// before the job takes the runtime lock, because reading them takes that
/// lock. `None` on the CPU, or when the runtime is busy.
pub(crate) fn gpu_sample() -> Option<(u64, u64, u64)> {
    let g = crate::runtime::lock().ok()?.gpu.stats();
    if g.backend == 0 {
        return None;
    }
    Some((g.gpu_calls, g.cpu_calls, g.recovered_calls))
}

/// Writes the share of the GPU into the snapshot and the event ring, after
/// the proving call.
///
/// `gpu_blocks_done` is the number of calls the GPU computed. A
/// `gpu_fallback` event is raised when blst on the CPU computed calls
/// beside the GPU, or in its place after a fault. A `gpu_refused` event is
/// raised when a GPU backend was selected and the GPU computed none.
pub(crate) fn gpu_report(before: Option<(u64, u64, u64)>) {
    let Some((gpu0, cpu0, rec0)) = before else {
        return;
    };
    let Some((gpu1, cpu1, rec1)) = gpu_sample() else {
        return;
    };
    let (gpu, cpu, recovered) = (
        gpu1.saturating_sub(gpu0),
        cpu1.saturating_sub(cpu0),
        rec1.saturating_sub(rec0),
    );
    core::set_gpu_blocks(gpu);
    if gpu == 0 && (cpu > 0 || recovered > 0) {
        core::event(core::EventKind::GpuRefused, cpu + recovered, 0);
    } else if cpu > 0 || recovered > 0 {
        core::event(core::EventKind::GpuFallback, cpu + recovered, gpu);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn layout_matches_header() {
        assert_eq!(std::mem::size_of::<PnpProgress>(), 12 * 8 + 32);
        assert_eq!(std::mem::offset_of!(PnpProgress, phase_name), 10 * 8);
        assert_eq!(std::mem::offset_of!(PnpProgress, proofs_done), 10 * 8 + 32);
        assert_eq!(std::mem::align_of::<PnpProgress>(), 8);
        assert_eq!(std::mem::offset_of!(PnpProgress, phase_name), 80);
        assert_eq!(std::mem::size_of::<PnpEvent>(), 4 * 8);
        assert_eq!(PNP_PROGRESS_PHASES, 14);
        assert_eq!((PNP_EVENT_ROUTE, PNP_EVENT_RESUMED_FROM_PHASE), (1, 8));
    }

    static CALLS: AtomicU64 = AtomicU64::new(0);
    static EVENTS: AtomicU64 = AtomicU64::new(0);
    static LAST_USER: AtomicU64 = AtomicU64::new(0);

    unsafe extern "C" fn cb(user: *mut c_void, p: *const PnpProgress, e: *const PnpEvent) {
        CALLS.fetch_add(1, Ordering::Relaxed);
        LAST_USER.store(user as u64, Ordering::Relaxed);
        assert_eq!((*p).phases, 14);
        if !e.is_null() {
            EVENTS.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn the_callback_sees_events_and_the_snapshot_reads_without_the_lock() {
        let _serial = runtime::TESTS.lock().unwrap();
        // The ring is process-wide and drains oldest first: the context
        // tests' proofs leave their events in it, and eight slots of those
        // would never hold this test's "proof.done".
        core::clear_events();
        unsafe {
            assert_eq!(
                pnp_set_progress_callback(Some(cb), 0x5150 as *mut c_void, 0),
                PNP_OK
            );
            core::begin();
            core::set_job(77);
            core::phase("proof.start");
            core::tick();
            core::add_bytes(4096);
            let mut p = PnpProgress::default();
            assert_eq!(pnp_progress(77, &mut p), PNP_OK);
            assert_eq!(pnp_progress(0, &mut p), PNP_OK);
            assert_eq!(
                pnp_progress(78, &mut p),
                PNP_ERR_HANDLE,
                "another handle while a proof runs"
            );
            assert_eq!(
                (p.state, p.job, p.bytes_done, p.blocks_done, p.phase),
                (PNP_PROGRESS_RUNNING, 77, 4096, 1, 0)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(p.phase_name.as_ptr() as *const _)
                    .to_str()
                    .unwrap(),
                "proof.start"
            );
            core::phase("proof.done");
            core::finish();
            assert_eq!(
                pnp_progress(78, &mut p),
                PNP_OK,
                "any handle once it is over"
            );
            assert_eq!(p.state, PNP_PROGRESS_IDLE);
            assert_eq!(
                std::ffi::CStr::from_ptr(p.phase_name.as_ptr() as *const _)
                    .to_str()
                    .unwrap(),
                "proof.done"
            );
            assert!(
                CALLS.load(Ordering::Relaxed) >= 3,
                "two phase events, the tick, the finish"
            );
            assert_eq!(EVENTS.load(Ordering::Relaxed), 2);
            assert_eq!(LAST_USER.load(Ordering::Relaxed), 0x5150);
            let mut ev = [PnpEvent::default(); 8];
            let n = pnp_events(0, ev.as_mut_ptr(), 8);
            assert!(n >= 2, "{n}");
            assert!(ev[..n as usize]
                .iter()
                .any(|e| e.kind == PNP_EVENT_PHASE && e.a == 13));
            assert_eq!(pnp_events(0, ev.as_mut_ptr(), 8), 0);
            assert_eq!(pnp_events(0, std::ptr::null_mut(), 1), PNP_ERR_NULL_ARG);
            assert_eq!(
                pnp_set_progress_callback(None, std::ptr::null_mut(), 100),
                PNP_OK
            );
            let before = CALLS.load(Ordering::Relaxed);
            core::event(core::EventKind::Route, 1, 0);
            assert_eq!(CALLS.load(Ordering::Relaxed), before, "cleared");
            core::clear_events();
        }
    }
}
