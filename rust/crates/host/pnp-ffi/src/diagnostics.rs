//! Opt-in snapshots at stage boundaries, for a library built with the
//! `bench` feature.
//!
//! Neither the process peak nor the allocator peak is a per-stage peak. The
//! field names keep that distinction across the ABI.
use super::*;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PnpStageSample {
    pub proof_id: u64,
    pub process_bytes: u64,
    pub process_peak_bytes: u64,
    pub allocator_live_bytes: u64,
    pub allocator_peak_bytes: u64,
    /// Presence bits: 1 process, 2 process peak, 4 allocator live, 8 allocator peak.
    pub present: u64,
    pub stage: [u8; 48],
}
#[no_mangle]
pub extern "C" fn pnp_stage_diagnostics(enabled: u32) -> i32 {
    runtime::boundary(|| {
        let _r = runtime::lock()?;
        pnp_prover::diagnostics::clear();
        pnp_prover::diagnostics::set_enabled(enabled != 0);
        Ok(PNP_OK)
    })
}
/// Consumes at most 128 recorded snapshots and returns the count.
///
/// `capacity` must be at least 128, so that too small an output cannot
/// silently discard samples.
///
/// # Safety
/// `out` points to `capacity` writable PnpStageSample elements.
#[no_mangle]
pub unsafe extern "C" fn pnp_take_stage_samples(out: *mut PnpStageSample, capacity: u32) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    if capacity < 128 {
        return PNP_ERR_BUDGET;
    }
    runtime::boundary(|| {
        let _r = runtime::lock()?;
        let samples = pnp_prover::diagnostics::take();
        let len = samples.len();
        for (index, s) in samples.into_iter().enumerate() {
            let mut sample = PnpStageSample {
                proof_id: s.proof_id,
                process_bytes: s.process_bytes.unwrap_or(0),
                process_peak_bytes: s.process_peak_bytes.unwrap_or(0),
                allocator_live_bytes: s.live_bytes.unwrap_or(0),
                allocator_peak_bytes: s.allocator_peak_bytes.unwrap_or(0),
                present: (s.process_bytes.is_some() as u64)
                    | ((s.process_peak_bytes.is_some() as u64) << 1)
                    | ((s.live_bytes.is_some() as u64) << 2)
                    | ((s.allocator_peak_bytes.is_some() as u64) << 3),
                stage: [0; 48],
            };
            let n = s.stage.len().min(47);
            sample.stage[..n].copy_from_slice(&s.stage.as_bytes()[..n]);
            out.add(index).write(sample);
        }
        Ok(len as i32)
    })
}
