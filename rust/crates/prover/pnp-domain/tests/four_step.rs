//! The four-step out-of-core transform against the in-memory one, against
//! `fft_blocked`, and against its own I/O claim.
//!
//! `fft_with` is the reference every prover byte rests on; `fft_blocked`
//! is the blocked transform the four-step replaces above four blocks. Both
//! comparisons are `Vec` equality — bytes — at every block size the scheme
//! is legal at (`B ≥ √n`) for k ∈ {4, 8, 12, 14, 16}, on both curve lines,
//! with and without the twist and the scale it folds into its passes, in
//! place and from a source. Then the I/O: a counting store holds the
//! transform — the column and its spare together — to exactly three reads
//! and three writes of the array (one read and one write at a single
//! block, the spare untouched), with every run at least the `B / N_b` the
//! design says.

use ff::{Field, PrimeField, WithSmallOrderMulGroup};
use pnp_domain::{
    bitrev_pairs, fft_blocked, fft_four_step, fft_four_step_from, fft_four_step_strips_from,
    fft_four_step_tiles_from, fft_with, four_step_fits, strip_row, tile_row, twiddles, Rows,
    Scalings,
};
use pnp_store::ColLayout;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

/// A `2^log_n` root of unity from the field's two-adicity, as `Domain::new`.
fn root_of_unity<F: PrimeField>(log_n: u32) -> F {
    assert!(log_n <= F::S);
    let mut w = F::ROOT_OF_UNITY;
    for _ in 0..(F::S - log_n) {
        w = w.square();
    }
    w
}

fn random<F: Field>(rng: &mut ChaCha20Rng, n: usize) -> Vec<F> {
    (0..n).map(|_| F::random(&mut *rng)).collect()
}

/// The reference: twist, `fft_with`, scale — the resident prover's own
/// operations in the resident order.
fn reference<F: PrimeField>(input: &[F], log_n: u32, omega: F, scalings: Scalings<F>) -> Vec<F> {
    let n = input.len();
    let mut a = input.to_vec();
    if let Some(p) = scalings.pre {
        let mut g = F::ONE;
        for v in a.iter_mut() {
            *v *= g;
            g *= p;
        }
    }
    fft_with(&mut a, log_n, &twiddles(omega, n), &bitrev_pairs(log_n));
    if let Some(s) = scalings.post {
        for v in a.iter_mut() {
            *v *= s;
        }
    }
    a
}

/// Every legal block size for `k`: `⌈k/2⌉ ..= k`.
fn legal_blocks(k: u32) -> Vec<u32> {
    (0..=k).filter(|&b| four_step_fits(k, b)).collect()
}

fn check_line<F: WithSmallOrderMulGroup<3>>(ks: &[u32], seed: u8) {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    for &k in ks {
        let n = 1usize << k;
        let omega: F = root_of_unity(k);
        let omega_inv = omega.invert().unwrap();
        let input: Vec<F> = random(&mut rng, n);
        let twist = F::random(&mut rng);
        let scale = F::from(n as u64).invert().unwrap();
        let variants: [(&str, F, Scalings<F>); 4] = [
            ("plain", omega, Scalings::NONE),
            ("twist", omega, Scalings::twist(twist)),
            ("inverse, 1/n", omega_inv, Scalings::scale(scale)),
            (
                "twist + scale",
                omega_inv,
                Scalings {
                    pre: Some(twist),
                    post: Some(scale),
                },
            ),
        ];
        let blocks = legal_blocks(k);
        assert_eq!(blocks[0], k.div_ceil(2));
        assert!(!four_step_fits(k, blocks[0].saturating_sub(1)) || blocks[0] == 0);
        for (name, w, scalings) in variants {
            let want = reference(&input, k, w, scalings);
            for &log_block in &blocks {
                let mut scratch = vec![F::ZERO; 2 << log_block];
                let mut spare = vec![F::ZERO; n];
                let mut a = input.clone();
                fft_four_step(&mut a, &mut spare, k, w, log_block, &mut scratch, scalings).unwrap();
                assert_eq!(a, want, "fft_four_step {name}: k={k}, block=2^{log_block}");

                let mut src = input.clone();
                let mut dst = vec![F::ZERO; n];
                fft_four_step_from(
                    &mut src,
                    &mut dst,
                    &mut spare,
                    k,
                    w,
                    log_block,
                    &mut scratch,
                    scalings,
                )
                .unwrap();
                assert_eq!(
                    dst, want,
                    "fft_four_step_from {name}: k={k}, block=2^{log_block}"
                );
                assert_eq!(
                    src, input,
                    "fft_four_step_from {name}: the source was written"
                );

                // Without the transpose: row `t` at `strip_row(t)`, which is
                // the store's `ColLayout::pos(t)`.
                if log_block < k {
                    let mut strips = vec![F::ZERO; n];
                    fft_four_step_strips_from(
                        &mut src,
                        &mut strips,
                        k,
                        w,
                        log_block,
                        &mut scratch,
                        scalings,
                    )
                    .unwrap();
                    let layout = ColLayout::Strips { log_block };
                    let got: Vec<F> = (0..n).map(|t| strips[strip_row(k, log_block, t)]).collect();
                    assert_eq!(
                        got, want,
                        "fft_four_step_strips_from {name}: k={k}, block=2^{log_block}"
                    );
                    assert!(
                        (0..n).all(|t| strip_row(k, log_block, t) == layout.pos(n, t)),
                        "k={k}, block=2^{log_block}: the store's restatement"
                    );
                    assert_eq!(
                        src, input,
                        "fft_four_step_strips_from {name}: the source was written"
                    );

                    // In tiles: row `t` at `tile_row(t)`, the store's
                    // `ColLayout::pos(t)` — at every tile from `N_b` rows
                    // to the column (the least, the middle one and the
                    // column from k=14 up), the block pass's outputs
                    // written one, two and three at a time (three: a last
                    // group that is not whole). A tile of two blocks is
                    // the strips.
                    let all: Vec<u32> = (k - log_block..=k).collect();
                    let mut tiles = if k <= 12 {
                        all.clone()
                    } else {
                        vec![all[0], all[all.len() / 2], all[all.len() - 1]]
                    };
                    tiles.dedup();
                    for log_tile in tiles {
                        let layout = ColLayout::Tiles {
                            log_block,
                            log_tile,
                        };
                        assert!((0..n).all(|t| tile_row(k, log_block, log_tile, t) == layout.pos(n, t)), "k={k}, block=2^{log_block}, tile=2^{log_tile}: the store's restatement");
                        let mut seen = vec![false; n];
                        (0..n).for_each(|t| seen[tile_row(k, log_block, log_tile, t)] = true);
                        assert!(seen.iter().all(|&s| s), "k={k}, block=2^{log_block}, tile=2^{log_tile}: every row of the store is a row of the column");
                        for group in [1usize, 2, 3] {
                            let mut wide = vec![F::ZERO; (group + 1) << log_block];
                            let mut laid = vec![F::ZERO; n];
                            fft_four_step_tiles_from(
                                &mut src, &mut spare, &mut laid, k, w, log_block, log_tile, group,
                                &mut wide, scalings,
                            )
                            .unwrap();
                            let got: Vec<F> = (0..n)
                                .map(|t| laid[tile_row(k, log_block, log_tile, t)])
                                .collect();
                            assert_eq!(got, want, "fft_four_step_tiles_from {name}: k={k}, block=2^{log_block}, tile=2^{log_tile}, {group} at a time");
                            assert_eq!(
                                src, input,
                                "fft_four_step_tiles_from {name}: the source was written"
                            );
                        }
                    }
                    assert!(
                        (0..n).all(|t| tile_row(k, log_block, log_block + 1, t)
                            == strip_row(k, log_block, t)),
                        "k={k}, block=2^{log_block}: a tile of two blocks is the strips"
                    );
                }
            }
        }
        eprintln!("k={k}: four-step identical to fft_with at blocks 2^{blocks:?}, four variants, in place and from a source");
    }
}

#[test]
fn four_step_equals_fft_with_on_0_8() {
    check_line::<midnight_curves::Fq>(&[4, 8, 12, 14, 16], 31);
}

#[test]
fn four_step_equals_fft_with_on_0_7() {
    check_line::<midnight_curves_v1::Fq>(&[4, 8, 12, 14, 16], 37);
}

/// Against the transform it replaces, from the same input, at every block
/// size both are legal at.
#[test]
fn four_step_equals_fft_blocked() {
    type F = midnight_curves::Fq;
    let mut rng = ChaCha20Rng::from_seed([41; 32]);
    for k in [4u32, 8, 12, 14, 16] {
        let n = 1usize << k;
        let omega: F = root_of_unity(k);
        let input: Vec<F> = random(&mut rng, n);
        for log_block in legal_blocks(k) {
            let mut scratch = vec![F::ZERO; 2 << log_block];
            let mut blocked = input.clone();
            fft_blocked(&mut blocked, k, omega, log_block, &mut scratch).unwrap();
            let mut four = input.clone();
            let mut spare = vec![F::ZERO; n];
            fft_four_step(
                &mut four,
                &mut spare,
                k,
                omega,
                log_block,
                &mut scratch,
                Scalings::NONE,
            )
            .unwrap();
            assert_eq!(
                four, blocked,
                "k={k}, block=2^{log_block}: four-step vs fft_blocked"
            );
        }
    }
}

/// Rows over a `Vec` that counts what crosses, and the shortest run.
#[derive(Default)]
struct Counting<F> {
    data: Vec<F>,
    read: usize,
    written: usize,
    reads: usize,
    writes: usize,
    shortest: usize,
}

impl<F: Copy> Rows<F> for Counting<F> {
    type Error = core::convert::Infallible;
    fn read(&mut self, start: usize, into: &mut [F]) -> Result<(), Self::Error> {
        self.read += into.len();
        self.reads += 1;
        self.shortest = self.shortest.min(into.len());
        into.copy_from_slice(&self.data[start..start + into.len()]);
        Ok(())
    }
    fn write(&mut self, start: usize, from: &[F]) -> Result<(), Self::Error> {
        self.written += from.len();
        self.writes += 1;
        self.shortest = self.shortest.min(from.len());
        self.data[start..start + from.len()].copy_from_slice(from);
        Ok(())
    }
}

/// Six volumes — three reads, three writes, column and spare together —
/// at every block count above one, two at one with the spare untouched;
/// no run shorter than the transpose strip `B / N_b`. The pattern per
/// pass is pinned too: the column is read once (pass 1) and written once
/// (pass 3), the spare written twice and read twice.
#[test]
fn four_step_moves_six_volumes_whatever_the_block_count() {
    type F = midnight_curves::Fq;
    let mut rng = ChaCha20Rng::from_seed([43; 32]);
    for k in [8u32, 12, 16, 18] {
        let n = 1usize << k;
        let omega: F = root_of_unity(k);
        let input: Vec<F> = random(&mut rng, n);
        let want = reference(&input, k, omega, Scalings::NONE);
        for log_block in legal_blocks(k) {
            let block = 1usize << log_block;
            let nb = n / block;
            let mut c = Counting {
                data: input.clone(),
                shortest: usize::MAX,
                ..Default::default()
            };
            let mut x = Counting {
                data: vec![F::ZERO; n],
                shortest: usize::MAX,
                ..Default::default()
            };
            let mut scratch = vec![F::ZERO; 2 * block];
            fft_four_step(
                &mut c,
                &mut x,
                k,
                omega,
                log_block,
                &mut scratch,
                Scalings::NONE,
            )
            .unwrap();
            assert_eq!(c.data, want, "k={k}, block=2^{log_block}");
            assert_eq!(
                (c.read, c.written),
                (n, n),
                "k={k}, N_b={nb}: the column is read once and written once"
            );
            let spare = if nb == 1 { 0 } else { 2 * n };
            assert_eq!(
                (x.read, x.written),
                (spare, spare),
                "k={k}, N_b={nb}: the spare is read twice and written twice"
            );
            let strip = block / nb;
            let shortest = c.shortest.min(x.shortest);
            assert!(
                shortest >= strip,
                "k={k}, N_b={nb}: a run of {shortest} rows, strip is {strip}"
            );
            // Without the transpose: four volumes, the source read once and
            // the strips written twice and read once.
            if nb > 1 {
                let mut src = Counting {
                    data: input.clone(),
                    shortest: usize::MAX,
                    ..Default::default()
                };
                let mut strips = Counting {
                    data: vec![F::ZERO; n],
                    shortest: usize::MAX,
                    ..Default::default()
                };
                fft_four_step_strips_from(
                    &mut src,
                    &mut strips,
                    k,
                    omega,
                    log_block,
                    &mut scratch,
                    Scalings::NONE,
                )
                .unwrap();
                assert_eq!(
                    (src.read, src.written, strips.read, strips.written),
                    (n, 0, n, 2 * n),
                    "k={k}, N_b={nb}: four volumes"
                );
                assert!(
                    (0..n).all(|t| strips.data[strip_row(k, log_block, t)] == want[t]),
                    "k={k}, N_b={nb}"
                );
            }
            eprintln!(
                "k={k}, block=2^{log_block} (N_b={nb}): {} reads + {} writes, {:.0}x the array, shortest run {shortest} rows",
                c.reads + x.reads,
                c.writes + x.writes,
                (c.read + c.written + x.read + x.written) as f64 / n as f64,
            );
        }
    }
}

thread_local! {
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static PASSES: std::cell::RefCell<Vec<u32>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn record_pass(pass: u32) {
    PASSES.with(|p| p.borrow_mut().push(pass));
}

/// The passes a host's observer sees (the browser's sub-stage marks count
/// transforms by their pass 3): the same 0, 1, 2, 3 whether the transform
/// transposes or leaves strips. The observer is called on the calling
/// thread, so another test's transforms do not reach this one's record.
#[test]
fn a_transform_that_leaves_strips_ends_with_pass_3_too() {
    type F = midnight_curves::Fq;
    assert!(
        pnp_domain::device::observe_passes(record_pass),
        "one observer per process"
    );
    let mut rng = ChaCha20Rng::from_seed([44; 32]);
    let k = 12u32;
    let n = 1usize << k;
    let omega: F = root_of_unity(k);
    let input: Vec<F> = random(&mut rng, n);
    for log_block in legal_blocks(k).into_iter().filter(|&b| b < k) {
        let mut scratch = vec![F::ZERO; 2 << log_block];
        let mut spare = vec![F::ZERO; n];
        let mut src = input.clone();
        let mut dst = vec![F::ZERO; n];
        PASSES.with(|p| p.borrow_mut().clear());
        fft_four_step_from(
            &mut src,
            &mut dst,
            &mut spare,
            k,
            omega,
            log_block,
            &mut scratch,
            Scalings::NONE,
        )
        .unwrap();
        assert_eq!(
            PASSES.with(|p| p.take()),
            [0, 1, 2, 3],
            "fft_four_step_from, block=2^{log_block}"
        );
        let mut strips = vec![F::ZERO; n];
        fft_four_step_strips_from(
            &mut src,
            &mut strips,
            k,
            omega,
            log_block,
            &mut scratch,
            Scalings::NONE,
        )
        .unwrap();
        assert_eq!(
            PASSES.with(|p| p.take()),
            [0, 1, 2, 3],
            "fft_four_step_strips_from, block=2^{log_block}"
        );
    }
}

#[test]
#[should_panic(expected = "block below the square root")]
fn a_block_below_the_square_root_is_refused() {
    type F = midnight_curves::Fq;
    let mut a = vec![F::ONE; 1 << 8];
    let mut spare = vec![F::ZERO; 1 << 8];
    let mut scratch = vec![F::ZERO; 2 << 3];
    let _ = fft_four_step(
        &mut a,
        &mut spare,
        8,
        root_of_unity::<F>(8),
        3,
        &mut scratch,
        Scalings::NONE,
    );
}

#[test]
fn legality_is_the_square_root() {
    for k in 0..=30u32 {
        for b in 0..=k {
            assert_eq!(
                four_step_fits(k, b),
                (1u64 << k) <= (1u64 << b) * (1u64 << b),
                "k={k}, block=2^{b}"
            );
        }
        assert!(!four_step_fits(k, k + 1));
    }
}
