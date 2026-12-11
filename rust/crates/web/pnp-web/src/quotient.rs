//! A workload with the quotient evaluator's *memory access pattern*, so the
//! spill cost curve can be measured on a host where the real prover cannot yet
//! be routed through the pager.
//!
//! # What this is and is not
//!
//! It is **not** the quotient polynomial. It does not compute anything a
//! verifier would accept. It reproduces the one property that produced the
//! native cliff: `evaluate_numerator` walks the rows of the base domain and,
//! for each row, reads a *band* of every column at a set of rotations. That
//! makes the working set `columns × one row's worth of cache line`, and the
//! residency floor therefore tracks the number of columns, not the size of the
//! circuit — which is exactly what the native measurement found
//! (~32 base-domain columns, at k = 13, 15, 16, 17 and 18 alike).
//!
//! It is stated this way because the alternative would be dishonest. On
//! `wasm32` the pager cannot be a global allocator (no faults, no signals), so
//! the real prover cannot be spilled without editing `midnight-proofs` itself.
//! What can be measured today is the cost of the *mechanism* under the real
//! *shape*, and that is what this is for. The arithmetic is a cheap 64-bit mix
//! chosen so the compiler cannot delete the loads.

use crate::host::{Blob, Result};
use crate::pager::{Pager, RegionId};

pub struct Shape {
    /// Rows in the base domain: `n = 2^k`.
    pub rows: usize,
    /// Columns read per row. The production circuit is 8 advice + 41 fixed +
    /// 9 permutation at degree 5; the native residency floor settled at ~32.
    pub cols: usize,
    /// Bytes per field element. BLS12-381 scalars are 32.
    pub elem_bytes: usize,
    /// How many consecutive rows are processed per column visit. 1 is the
    /// harshest shape (one pin per column per row); larger values amortise the
    /// pin without changing the working set, which is the point — the cliff is
    /// a property of the *set*, not of the pin cost.
    pub rows_per_chunk: usize,
    /// Residue classes of the extended domain. Class-major evaluates one at a
    /// time, so this is the outer loop and each class re-reads every column.
    pub classes: usize,
}

impl Shape {
    /// One base-domain column, in bytes: `2^k · 32`.
    pub fn column_bytes(&self) -> usize {
        self.rows * self.elem_bytes
    }
    pub fn live_bytes(&self) -> usize {
        self.column_bytes() * self.cols
    }
}

/// Allocate the columns and fill them, so the run starts from a state the
/// pager had to write.
pub fn allocate<B: Blob>(p: &mut Pager<B>, shape: &Shape) -> Result<Vec<RegionId>> {
    let mut ids = Vec::with_capacity(shape.cols);
    for c in 0..shape.cols {
        let id = p.alloc(shape.column_bytes())?;
        let seed = (c as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        p.with(id, |b| {
            for (i, chunk) in b.chunks_mut(8).enumerate() {
                let v = seed.wrapping_add(i as u64).wrapping_mul(0x1000_0001B3);
                let n = chunk.len();
                chunk.copy_from_slice(&v.to_le_bytes()[..n]);
            }
        })?;
        p.mark_dirty(id);
        ids.push(id);
    }
    Ok(ids)
}

/// One class-major pass over every column, chunk by chunk. Returns a checksum
/// that depends on every byte read, so nothing can be elided.
pub fn run<B: Blob>(p: &mut Pager<B>, shape: &Shape, cols: &[RegionId]) -> Result<u64> {
    let mut acc: u64 = 0x243F_6A88_85A3_08D3;
    let stride = shape.elem_bytes;
    let chunk_rows = shape.rows_per_chunk.max(1);

    for class in 0..shape.classes {
        acc = acc.wrapping_add(class as u64).rotate_left(7);
        let mut row = 0usize;
        while row < shape.rows {
            let hi = (row + chunk_rows).min(shape.rows);
            // The band: every column, at this row range. This is the working
            // set the residency budget has to hold, and it is why the floor
            // tracks the column count.
            for &id in cols {
                let slot = p.pin(id)?;
                let bytes = p.slot(slot);
                let mut local = acc;
                for r in row..hi {
                    let off = r * stride;
                    // Two of the rotations the evaluator uses, wrapped inside
                    // the class exactly as `get_rotation_idx` does.
                    let off2 = ((r + 1) % shape.rows) * stride;
                    let w0 = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                    let w1 = u64::from_le_bytes(bytes[off2..off2 + 8].try_into().unwrap());
                    local = local
                        .wrapping_mul(0x1000_0001B3)
                        .wrapping_add(w0 ^ w1.rotate_left(13));
                }
                acc = local;
                p.unpin(id);
            }
            row = hi;
        }
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::MemBlob;

    fn shape(cols: usize) -> Shape {
        Shape {
            rows: 256,
            cols,
            elem_bytes: 32,
            rows_per_chunk: 64,
            classes: 2,
        }
    }

    #[test]
    fn the_checksum_does_not_depend_on_the_residency_budget() {
        let s = shape(8);
        let col = s.column_bytes();

        let mut wide = Pager::new(MemBlob::default(), col, col * 16);
        let ids = allocate(&mut wide, &s).unwrap();
        let a = run(&mut wide, &s, &ids).unwrap();

        let mut narrow = Pager::new(MemBlob::default(), col, col * 2);
        let ids = allocate(&mut narrow, &s).unwrap();
        let b = run(&mut narrow, &s, &ids).unwrap();

        assert_eq!(
            a, b,
            "spilling must change where bytes live, never what they are"
        );
        assert_eq!(
            wide.stats().faults,
            0,
            "a budget above the working set must not fault"
        );
        assert!(narrow.stats().faults > 0, "a budget below it must");
    }

    #[test]
    fn the_fault_count_shows_the_cliff() {
        let s = shape(8);
        let col = s.column_bytes();
        // One slot short of the working set: every chunk re-reads everything.
        let mut tight = Pager::new(MemBlob::default(), col, col * 7);
        let ids = allocate(&mut tight, &s).unwrap();
        run(&mut tight, &s, &ids).unwrap();
        let tight_faults = tight.stats().faults;

        let mut fits = Pager::new(MemBlob::default(), col, col * 8);
        let ids = allocate(&mut fits, &s).unwrap();
        run(&mut fits, &s, &ids).unwrap();

        assert_eq!(fits.stats().faults, 0);
        assert!(
            tight_faults > 0,
            "one slot below the column count must fall off the cliff, saw {tight_faults}"
        );
    }
}
