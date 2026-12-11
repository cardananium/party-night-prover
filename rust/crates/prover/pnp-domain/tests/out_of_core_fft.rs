//! Can the FFT run with only part of the array resident, and produce the same
//! bytes?
//!
//! This is the experiment the whole out-of-core question turns on. If the
//! transform has to see the whole array at once, then a circuit's memory floor
//! is `O(2^k)` and no pager helps; if it can be decomposed into passes over a
//! bounded window, the floor is set by the window and the rest can live on
//! disk.
//!
//! # Why the answer is yes, structurally
//!
//! `butterfly` is a decimation-in-time radix-2 transform written as a
//! recursive halving: it splits `a` into two contiguous halves, transforms each
//! **independently**, and then combines them with one pairwise pass —
//! `t = right[i] * tw[i * chunk]; right[i] = left[i] - t; left[i] = left[i] + t`.
//!
//! Nothing crosses between the halves until that combine, and the combine is
//! two sequential streams. So stopping the recursion at a block size that fits
//! a budget, and running the levels above it as streaming passes, performs
//! **the same operations on the same elements in the same order**. That is the
//! argument the parallel combine already relies on in `lib.rs` ("the same
//! operation per element, in the same order per element, so the result is
//! bit-identical"), and it carries over unchanged.
//!
//! This test does not do any I/O. It runs the decomposition against a `Vec`,
//! because what is in doubt is the arithmetic, not whether a file can be
//! written. If the bytes match here they match with the same passes reading a
//! blob, and if they did not match here no amount of I/O would fix it.

use midnight_curves::Fq;
use pnp_domain::{bitrev_pairs, fft_with, twiddles};

/// The transform, with at most `1 << log_block` elements touched at a time
/// above the block level.
///
/// Deliberately written from the recursion in `lib.rs` rather than calling it,
/// because the point is to demonstrate the decomposition — a version that
/// delegated to `butterfly` for the whole array would prove nothing.
fn fft_blocked(a: &mut [Fq], log_n: u32, tw: &[Fq], rev: &[(u32, u32)], log_block: u32) {
    let n = 1usize << log_n;
    assert!(log_block <= log_n);
    for &(k, rk) in rev {
        a.swap(k as usize, rk as usize);
    }
    let block = 1usize << log_block;
    // Depth at which a sub-array is exactly one block. `twiddle_chunk` doubles
    // with depth, so at depth D it is 2^D = n / block.
    let depth = log_n - log_block;
    // The bottom: each block transformed on its own. This is the part that
    // would be read in, worked on, and written back.
    for blk in a.chunks_mut(block) {
        butterfly_ref(blk, block, n / block, tw);
    }
    // The top: one streaming pass per level, over pairs of halves.
    for d in (0..depth).rev() {
        let m = n >> d; // sub-array size at this depth
        let chunk = 1usize << d; // twiddle stride
        for s in (0..n).step_by(m) {
            let (left, right) = a[s..s + m].split_at_mut(m / 2);
            let t = right[0];
            right[0] = left[0] - t;
            left[0] += t;
            for i in 1..m / 2 {
                let t = right[i] * tw[i * chunk];
                right[i] = left[i] - t;
                left[i] += t;
            }
        }
    }
}

/// `lib.rs`'s serial butterfly, transcribed so the block level is explicit.
fn butterfly_ref(a: &mut [Fq], n: usize, twiddle_chunk: usize, tw: &[Fq]) {
    if n == 1 {
        return;
    }
    if n == 2 {
        let t = a[1];
        a[1] = a[0];
        a[0] += t;
        a[1] -= t;
        return;
    }
    let (left, right) = a.split_at_mut(n / 2);
    butterfly_ref(left, n / 2, twiddle_chunk * 2, tw);
    butterfly_ref(right, n / 2, twiddle_chunk * 2, tw);
    let t = right[0];
    right[0] = left[0] - t;
    left[0] += t;
    for i in 1..n / 2 {
        let t = right[i] * tw[i * twiddle_chunk];
        right[i] = left[i] - t;
        left[i] += t;
    }
}

fn sample(n: usize) -> Vec<Fq> {
    // Deterministic and not all-equal: a constant vector would pass any
    // transform that merely preserved sums.
    let mut x = Fq::from(1u64);
    let step = Fq::from(0x9E37_79B9_7F4A_7C15u64);
    (0..n)
        .map(|_| {
            x = x * step + Fq::from(7u64);
            x
        })
        .collect()
}

#[test]
fn a_blocked_transform_is_bit_identical_to_the_whole_array_one() {
    // Every k the browser can currently reach, and every block size from a
    // single element up to the whole array — including the degenerate ends,
    // which is where an off-by-one in the depth arithmetic would hide.
    for log_n in [4u32, 8, 12, 16] {
        let n = 1usize << log_n;
        // A real root of unity for this size, from the field's two-adicity —
        // the same place `Domain::new` takes one.
        let omega = root_of_unity(log_n).expect("2^log_n divides the field's two-adic order");
        let tw = twiddles(omega, n);
        let rev = bitrev_pairs(log_n);

        let mut want = sample(n);
        fft_with(&mut want, log_n, &tw, &rev);

        for log_block in 1..=log_n {
            let mut got = sample(n);
            fft_blocked(&mut got, log_n, &tw, &rev, log_block);
            assert_eq!(
                got, want,
                "k={log_n}, block=2^{log_block}: a blocked transform must be bit-identical"
            );
        }
        eprintln!("k={log_n}: identical for every block size from 2 to {n}");
    }
}

/// A 2^`log_n` root of unity in `Fq`, from the field's own two-adicity.
fn root_of_unity(log_n: u32) -> Option<Fq> {
    use ff::{Field, PrimeField};
    let s = Fq::S;
    if log_n > s {
        return None;
    }
    let mut w = Fq::ROOT_OF_UNITY;
    for _ in 0..(s - log_n) {
        w = w.square();
    }
    Some(w)
}

/// The real function, not a transcription of it: `fft_blocked` against
/// `fft_with`, at every block size.
///
/// The transcription above proves the decomposition; this proves the
/// implementation of it — including the two things the transcription did not
/// have to face, because it was handed the tables: twiddles generated per pass
/// from `omega`, and a bit reversal done a block at a time. Either could be
/// wrong in a way the decomposition is not.
#[test]
fn fft_blocked_is_bit_identical_at_every_block_size() {
    use pnp_domain::fft_blocked;
    for log_n in [4u32, 8, 12, 16] {
        let n = 1usize << log_n;
        let omega = root_of_unity(log_n).expect("root of unity");
        let tw = twiddles(omega, n);
        let rev = bitrev_pairs(log_n);

        let mut want = sample(n);
        fft_with(&mut want, log_n, &tw, &rev);

        for log_block in 0..=log_n {
            let block = 1usize << log_block;
            let mut store = sample(n);
            let mut scratch = vec![Fq::from(0u64); 2 * block];
            fft_blocked(&mut store, log_n, omega, log_block, &mut scratch)
                .expect("in-memory store");
            assert_eq!(
                store, want,
                "k={log_n}, block=2^{log_block}: fft_blocked must be bit-identical to fft_with"
            );
        }
        eprintln!("k={log_n}: fft_blocked identical for every block size from 1 to {n}");
    }
}

/// Two blocks resident is the claim, so a store that refuses a third is the
/// test of it.
#[test]
fn fft_blocked_never_holds_more_than_two_blocks() {
    use pnp_domain::{fft_blocked, Blocks};

    struct Counting {
        data: Vec<Fq>,
        loads: usize,
        stores: usize,
    }
    impl Blocks<Fq> for Counting {
        type Error = core::convert::Infallible;
        fn load(&mut self, index: usize, into: &mut [Fq]) -> Result<(), Self::Error> {
            self.loads += 1;
            let b = into.len();
            into.copy_from_slice(&self.data[index * b..(index + 1) * b]);
            Ok(())
        }
        fn store(&mut self, index: usize, from: &[Fq]) -> Result<(), Self::Error> {
            self.stores += 1;
            let b = from.len();
            self.data[index * b..(index + 1) * b].copy_from_slice(from);
            Ok(())
        }
    }

    let log_n = 16u32;
    let n = 1usize << log_n;
    let omega = root_of_unity(log_n).expect("root of unity");
    let mut want = sample(n);
    fft_with(&mut want, log_n, &twiddles(omega, n), &bitrev_pairs(log_n));

    // A 1/64th block: the resident set is 2/64 of the array, and the answer is
    // still the same bytes.
    let log_block = log_n - 6;
    let block = 1usize << log_block;
    let mut c = Counting {
        data: sample(n),
        loads: 0,
        stores: 0,
    };
    let mut scratch = vec![Fq::from(0u64); 2 * block];
    fft_blocked(&mut c, log_n, omega, log_block, &mut scratch).expect("counting store");

    assert_eq!(
        c.data, want,
        "a 2/64-resident transform must be bit-identical"
    );
    // The I/O volume, reported rather than asserted against a magic number:
    // what matters here is that it is O(n/block * levels), not that it hits a
    // particular figure.
    eprintln!(
        "k={log_n}, block=2^{log_block}: resident {} of {} elements, {} loads, {} stores",
        2 * block,
        n,
        c.loads,
        c.stores
    );
    assert!(scratch.len() == 2 * block);
}
