//! `pnpw_estimate`: the paged model's estimate with a band for an installed
//! key on this host.
//!
//! The same numbers `pnpw_budget_split` derives — the prover's budget, the
//! floor, the tier, the route — plus what the split does not say: the
//! scratch volumes and bytes, the wall, and the band the calibration's rows
//! put around it (`pnp-admit/tests/estimate.rs`), as
//! `pnp_admit::PagedEstimate::auto` on the wasm calibration. The scratch is
//! sealed on this host, so the disk half is priced as such; the
//! I/O rate is the calibration's OPFS assumption (1 GB/s; `unmeasured` in
//! the JSON names it, and the box the rows were taken on ran 2.1 GB/s).
//!
//! A GPU backend here is the WebGPU ring, which was never timed
//! apart from the CPU: the estimate uses the native Metal ratio and the wasm
//! CPU band and says so (`band_assumed`, `unmeasured`).

use pnp_admit::{Backend, Calibration, PagedEstimate};
use pnp_keygen::v2::KeyHead;

use crate::paged::key_of;
use crate::{err, lock};

/// The admission model's shape from the head's lowered circuit — the
/// counts `paged::phase_shape` reads, in `pnp_admit::Shape`'s words (the
/// mapping `pnp-ffi`'s `admitted_floor` makes: fixed columns after selector
/// conversion, no selectors, the row-local reach as the query rotation).
fn admit_shape(head: &KeyHead) -> pnp_admit::Shape {
    let c = &head.circuit;
    let degree = c.degree.max(2);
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
        degree: degree as u32,
        blinding_factors: c.blinding_factors as u32,
        max_query_rotation: reach as u32,
        point_sets: rots.len() as u32,
        source: pnp_admit::shape::ShapeSource::Arch,
    }
}

/// The estimate for the key behind `key` on `total_bytes` of linear memory
/// split as [`pnpw_budget_split`](crate::paged::pnpw_budget_split) splits
/// it (the accelerator's share already off the total, as the loader
/// passes it), `threads` inside a block (0: the pool the module has), and
/// the backend (`gpu` 0: the CPU; else the ring). JSON in the result buffer —
/// `pnp_admit::PagedEstimate`'s fields: `floor_bytes`, `tier_bytes`,
/// `block_rows`, `volumes`, `io_bytes`, `disk_io_bytes`, `route`,
/// `wall_ms`, `wall_ms_lo`, `wall_ms_hi`, `band`, `band_lo`, `band_hi`,
/// `band_assumed`, `backend`, `regime`, `fits`, `unmeasured`, the forecast
/// whole. Returns its length; [`err::BAD_HANDLE`] for a released key,
/// [`err::BAD_JSON`] for a total that is not a finite non-negative number.
/// Byte counts cross as `f64`, exact to 2^53 (the `pnpw_store_stats`
/// convention).
#[no_mangle]
pub extern "C" fn pnpw_estimate(key: i32, total_bytes: f64, threads: u32, gpu: u32) -> i32 {
    let Some(entry) = key_of(key) else {
        return err::BAD_HANDLE;
    };
    if !(total_bytes.is_finite() && total_bytes >= 0.0) {
        return err::BAD_JSON;
    }
    let threads = if threads == 0 {
        crate::threads::pnpw_threads().max(1)
    } else {
        threads
    };
    let backend = if gpu != 0 { Backend::Gpu } else { Backend::Cpu };
    let shape = admit_shape(&entry.head);
    let e = PagedEstimate::auto(
        &shape,
        entry.head.k,
        total_bytes as u64,
        0,
        threads,
        backend,
        true,
        &Calibration::wasm(),
    );
    crate::publish(e.to_json());
    lock(&crate::RESULT).len() as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_released_or_unknown_key_is_a_bad_handle() {
        // The handle is checked before the total: a NaN on a dead handle is
        // still the handle's error.
        assert_eq!(pnpw_estimate(i32::MAX, 1024.0, 1, 0), err::BAD_HANDLE);
        assert_eq!(pnpw_estimate(i32::MAX, f64::NAN, 1, 1), err::BAD_HANDLE);
    }
}
