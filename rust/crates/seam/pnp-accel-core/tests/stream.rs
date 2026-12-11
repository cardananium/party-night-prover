//! The streamed MSM is the whole-slice MSM at every block size.
//!
//! Every assertion here is on a group element or a counter, never a timing.
//! The block size is a cost knob; if any block size changed the element it
//! would change a proof byte, so the sweep is over every power of two from a
//! single row to the whole slice, plus sizes that do not divide the length.

use std::ptr;

use pnp_accel_core::{
    count_zero_scalars, msm_g1_block_into, msm_g1_block_many_into, msm_g1_blocks,
    msm_g1_cached_affine, reset_stream_counters, stream_counters, to_affine_vec, MsmBlocks, MsmJob,
    Point, PointAffine, Scalar, SliceBlocks,
};
use rand::{RngCore, SeedableRng};

fn random_fr(rng: &mut impl RngCore) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    let mut scalar = blst::blst_scalar::default();
    let mut out = blst::blst_fr::default();
    unsafe {
        blst::blst_scalar_from_be_bytes(&mut scalar, wide.as_ptr(), 64);
        blst::blst_fr_from_scalar(&mut out, &scalar);
    }
    out
}

fn random_point(rng: &mut impl RngCore) -> Point {
    let mut msg = [0u8; 32];
    rng.fill_bytes(&mut msg);
    let mut p = blst::blst_p1::default();
    unsafe {
        blst::blst_hash_to_g1(
            &mut p,
            msg.as_ptr(),
            msg.len(),
            ptr::null(),
            0,
            ptr::null(),
            0,
        )
    };
    p
}

/// `n` scalars of which `zeros` are zero (spread evenly), and `n` bases.
fn setup(seed: u64, n: usize, zeros: usize) -> (Vec<Scalar>, Vec<PointAffine>) {
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let mut scalars: Vec<Scalar> = (0..n).map(|_| random_fr(&mut rng)).collect();
    if zeros > 0 {
        let step = n as f64 / zeros as f64;
        for i in 0..zeros {
            scalars[((i as f64 * step) as usize).min(n - 1)] = Scalar::default();
        }
    }
    let proj: Vec<Point> = (0..n).map(|_| random_point(&mut rng)).collect();
    (scalars, to_affine_vec(&proj))
}

fn eq(a: &Point, b: &Point) -> bool {
    unsafe { blst::blst_p1_is_equal(a, b) }
}

/// The stream counters are process-global and cargo runs these tests on many
/// threads in one process; every test here takes this first so the one that
/// asserts on the counters sees only its own blocks.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Every block size a caller could reasonably pick, and some it would not:
/// powers of two through `n`, `n` itself, and sizes that leave a short tail.
fn block_sizes(n: usize) -> Vec<usize> {
    let mut sizes: Vec<usize> = (0..).map(|i| 1usize << i).take_while(|&b| b < n).collect();
    sizes.extend([n, n + 1, 3, 7, 1000, n / 3 + 1]);
    sizes.sort_unstable();
    sizes.dedup();
    sizes.retain(|&b| b > 0);
    sizes
}

#[test]
fn the_streamed_msm_is_the_whole_slice_msm_at_every_block_size() {
    let _serial = serial();
    for (n, zeros) in [
        (1usize, 0usize),
        (2, 0),
        (17, 0),
        (1000, 0),
        (4096, 1),
        (9000, 3000),
        (9000, 8999),
    ] {
        let (scalars, bases) = setup(1 + n as u64, n, zeros);
        let whole = msm_g1_cached_affine(&scalars, &bases);
        for block in block_sizes(n) {
            let mut src = SliceBlocks::new(&scalars, &bases, block);
            let streamed = msm_g1_blocks(&mut src);
            assert!(
                eq(&streamed, &whole),
                "n={n} zeros={zeros} block={block}: streamed != whole"
            );
        }
    }
}

#[test]
fn the_step_is_the_driver() {
    let _serial = serial();
    // `msm_g1_blocks` is a fold over `msm_g1_block_into`; a caller driving
    // the step from its own loop (pnp-keygen does) gets the same element.
    let n = 5000;
    let (scalars, bases) = setup(21, n, 0);
    let whole = msm_g1_cached_affine(&scalars, &bases);
    for block in [1usize, 64, 4096, n, 2 * n] {
        let mut acc = pnp_accel_core::identity();
        let mut pos = 0;
        while pos < n {
            let end = (pos + block).min(n);
            msm_g1_block_into(&mut acc, &scalars[pos..end], &bases[pos..end]);
            pos = end;
        }
        assert!(eq(&acc, &whole), "block={block}");
    }
}

#[test]
fn a_prefix_streams_against_the_prefix_of_the_table() {
    let _serial = serial();
    // A polynomial shorter than the table commits against the first
    // `len` bases — what `Srs::commit_lagrange`'s length assert allows today.
    let (scalars, bases) = setup(33, 3000, 0);
    let short = &scalars[..1234];
    let whole = msm_g1_cached_affine(short, &bases[..1234]);
    for block in [1usize, 100, 1024, 1234, 4096] {
        let mut src = SliceBlocks::new(short, &bases, block);
        assert!(eq(&msm_g1_blocks(&mut src), &whole), "block={block}");
    }
}

#[test]
fn all_zero_blocks_are_skipped_and_counted() {
    let _serial = serial();
    let n = 8192;
    let (mut scalars, bases) = setup(44, n, 0);
    // Zero out everything but five entries, all inside block 3 of 1024.
    let keep = [
        3 * 1024 + 5,
        3 * 1024 + 17,
        3 * 1024 + 500,
        3 * 1024 + 1000,
        3 * 1024 + 1023,
    ];
    for (i, s) in scalars.iter_mut().enumerate() {
        if !keep.contains(&i) {
            *s = Scalar::default();
        }
    }
    assert_eq!(count_zero_scalars(&scalars), n - 5);
    let whole = msm_g1_cached_affine(&scalars, &bases);

    reset_stream_counters();
    let mut src = SliceBlocks::new(&scalars, &bases, 1024);
    let streamed = msm_g1_blocks(&mut src);
    assert!(eq(&streamed, &whole));
    let (blocks, zero_blocks) = stream_counters();
    assert_eq!(
        (blocks, zero_blocks),
        (8, 7),
        "seven of eight blocks are all zero"
    );

    // Entirely zero: the identity, with every block skipped.
    let zeros = vec![Scalar::default(); n];
    reset_stream_counters();
    let mut src = SliceBlocks::new(&zeros, &bases, 1000);
    assert!(eq(&msm_g1_blocks(&mut src), &pnp_accel_core::identity()));
    assert_eq!(stream_counters(), (9, 9));

    // Empty: the identity, no blocks.
    reset_stream_counters();
    let mut src = SliceBlocks::new(&[], &bases, 16);
    assert!(eq(&msm_g1_blocks(&mut src), &pnp_accel_core::identity()));
    assert_eq!(stream_counters(), (0, 0));
}

#[test]
fn many_polynomials_over_one_base_block_agree_with_single_streams() {
    let _serial = serial();
    // K polynomials, one shared base block per step: each accumulator ends
    // at its own whole-slice commitment. Includes an all-zero polynomial and
    // one that is zero except in a single block.
    let n = 6000;
    let k = 5;
    let mut polys: Vec<Vec<Scalar>> = (0..k).map(|j| setup(100 + j as u64, n, 0).0).collect();
    let (_, bases) = setup(7, n, 0);
    polys[2].fill(Scalar::default());
    for (i, s) in polys[4].iter_mut().enumerate() {
        if !(2048..2100).contains(&i) {
            *s = Scalar::default();
        }
    }
    let wholes: Vec<Point> = polys
        .iter()
        .map(|p| msm_g1_cached_affine(p, &bases))
        .collect();

    for block in [1usize, 512, 1024, 4096, n] {
        let mut acc = vec![pnp_accel_core::identity(); k];
        let mut pos = 0;
        while pos < n {
            let end = (pos + block).min(n);
            let base_block = &bases[pos..end];
            let jobs: Vec<MsmJob<'_>> = polys
                .iter()
                .map(|p| MsmJob {
                    scalars: &p[pos..end],
                    bases: base_block,
                })
                .collect();
            msm_g1_block_many_into(&mut acc, &jobs);
            pos = end;
        }
        for (j, (got, want)) in acc.iter().zip(&wholes).enumerate() {
            assert!(eq(got, want), "block={block} poly {j}");
        }
        assert!(eq(&acc[2], &pnp_accel_core::identity()));
    }
}

/// A source that refills one buffer pair per block, as a paged caller does,
/// so the lending contract of [`MsmBlocks`] is exercised and not only the
/// resident `SliceBlocks`.
struct Refilling<'a> {
    scalars: &'a [Scalar],
    bases: &'a [PointAffine],
    block: usize,
    pos: usize,
    s_buf: Vec<Scalar>,
    b_buf: Vec<PointAffine>,
}

impl MsmBlocks for Refilling<'_> {
    fn next_block(&mut self) -> Option<MsmJob<'_>> {
        if self.pos >= self.scalars.len() {
            return None;
        }
        let end = (self.pos + self.block).min(self.scalars.len());
        self.s_buf.clear();
        self.s_buf.extend_from_slice(&self.scalars[self.pos..end]);
        self.b_buf.clear();
        self.b_buf.extend_from_slice(&self.bases[self.pos..end]);
        self.pos = end;
        Some(MsmJob {
            scalars: &self.s_buf,
            bases: &self.b_buf,
        })
    }
}

#[test]
fn a_refilling_source_lends_each_block_until_the_next() {
    let _serial = serial();
    let n = 3001;
    let (scalars, bases) = setup(55, n, 100);
    let whole = msm_g1_cached_affine(&scalars, &bases);
    for block in [1usize, 7, 256, 1000, n] {
        let mut src = Refilling {
            scalars: &scalars,
            bases: &bases,
            block,
            pos: 0,
            s_buf: Vec::new(),
            b_buf: Vec::new(),
        };
        assert!(eq(&msm_g1_blocks(&mut src), &whole), "block={block}");
    }
}
