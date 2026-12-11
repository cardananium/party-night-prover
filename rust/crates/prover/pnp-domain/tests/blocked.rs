//! The blocked transforms over a store column against their resident twins,
//! at every block size from two rows to the whole column.
//!
//! What is in doubt is not the FFT — `tests/out_of_core_fft.rs` settled
//! that — but everything wrapped around it: the per-block scalings and
//! twists restarted from geometric sequences, the store adapter's row
//! arithmetic, and above all `classes_to_limbs`, which replaces the
//! resident prover's `c·n` extended IFFT + truncate + split with `c`
//! class transforms and a row pass whose formula has three ways to be wrong
//! that a degree-5 circuit cannot see (module doc of `blocked.rs`). So the
//! quotient cases include `c ≥ 4`, `qd ≠ c` and both parities of `k`; the
//! reference is built by placing the class data into the interleaved
//! layout exactly as `numerator_class_major` does and running the resident
//! functions on it, and the comparison is `Vec` equality — bytes.

use ff::{Field, WithSmallOrderMulGroup};
use pnp_domain::{
    fft, four_step_fits, lagrange_selectors_class, lagrange_selectors_window, Domain,
};
use pnp_store::{ColId, ColLayout, Element, MemBlob, Store};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

fn store<F: Element>() -> Store<F> {
    Store::new(Box::new(MemBlob::new()))
}

fn random<F: WithSmallOrderMulGroup<3>>(rng: &mut ChaCha20Rng, n: usize) -> Vec<F> {
    (0..n).map(|_| F::random(&mut *rng)).collect()
}

/// The resident twin of `class_ifft_col`: the raw transform on `omega_inv`,
/// no `1/n`.
fn class_ifft_ref<F: WithSmallOrderMulGroup<3>>(domain: &Domain<F>, mut a: Vec<F>) -> Vec<F> {
    fft(&mut a, domain.omega_inv(), domain.k());
    a
}

/// Every block size from 2 to `n`, as `log_block`.
fn block_sizes(k: u32) -> Vec<u32> {
    (1..=k).collect()
}

fn check_transforms<F: WithSmallOrderMulGroup<3> + Element>(cases: &[(u32, Vec<u32>)], seed: u8) {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    for (k, log_blocks) in cases {
        let k = *k;
        let domain = Domain::<F>::new(5, k);
        let n = domain.n();
        let input: Vec<F> = random(&mut rng, n);
        let want_l2c = domain.lagrange_to_coeff(input.clone());
        let want_c2l = domain.coeff_to_lagrange(input.clone());
        let want_ifft = class_ifft_ref(&domain, input.clone());
        let classes = domain.extended_classes();
        let want_class: Vec<Vec<F>> = (0..classes)
            .map(|s| {
                let mut out = vec![F::ONE; n];
                domain.coeff_to_class_into(&input, s, &mut out);
                out
            })
            .collect();

        let st = store::<F>();
        for &log_block in log_blocks {
            let mut scratch = vec![F::ZERO; 2 << log_block];

            let col = st.create_from(&input).unwrap();
            domain
                .lagrange_to_coeff_col(&st, col, log_block, &mut scratch)
                .unwrap();
            assert_eq!(
                st.to_vec(col).unwrap(),
                want_l2c,
                "lagrange_to_coeff_col, k={k}, block=2^{log_block}"
            );
            st.release(col);

            let col = st.create_from(&input).unwrap();
            domain
                .coeff_to_lagrange_col(&st, col, log_block, &mut scratch)
                .unwrap();
            assert_eq!(
                st.to_vec(col).unwrap(),
                want_c2l,
                "coeff_to_lagrange_col, k={k}, block=2^{log_block}"
            );
            st.release(col);

            let col = st.create_from(&input).unwrap();
            domain
                .class_ifft_col(&st, col, log_block, &mut scratch)
                .unwrap();
            assert_eq!(
                st.to_vec(col).unwrap(),
                want_ifft,
                "class_ifft_col, k={k}, block=2^{log_block}"
            );
            st.release(col);

            let src = st.create_from(&input).unwrap();
            for (s, want) in want_class.iter().enumerate() {
                // Into another column, and — for the last class — in place.
                let dst = if s + 1 == classes {
                    src
                } else {
                    st.create(n).unwrap()
                };
                domain
                    .coeff_to_class_col(&st, src, s, dst, log_block, &mut scratch)
                    .unwrap();
                assert_eq!(
                    &st.to_vec(dst).unwrap(),
                    want,
                    "coeff_to_class_col, k={k}, class={s}, block=2^{log_block}"
                );
                if dst != src {
                    st.release(dst);
                }
            }
            st.release(src);
            // Without the transpose: the same elements, each where the
            // layout says, from two blocks up on the four-step.
            let src = st.create_from(&input).unwrap();
            for (s, want) in want_class.iter().enumerate() {
                let dst = st.create(n).unwrap();
                let layout = domain
                    .coeff_to_class_col_strips((&st, src), s, (&st, dst), log_block, &mut scratch)
                    .unwrap();
                let strips = log_block < k && four_step_fits(k, log_block);
                assert_eq!(
                    layout,
                    if strips {
                        ColLayout::Strips { log_block }
                    } else {
                        ColLayout::Natural
                    },
                    "k={k}, block=2^{log_block}"
                );
                let laid = st.to_vec(dst).unwrap();
                let got: Vec<F> = (0..n).map(|t| laid[layout.pos(n, t)]).collect();
                assert_eq!(
                    &got, want,
                    "coeff_to_class_col_strips, k={k}, class={s}, block=2^{log_block} ({layout:?})"
                );
                st.release(dst);
            }
            st.release(src);
        }
        eprintln!("k={k}: every *_col transform identical at blocks 2^{log_blocks:?} of {n}");
    }
}

fn every_block(ks: &[u32]) -> Vec<(u32, Vec<u32>)> {
    ks.iter().map(|&k| (k, block_sizes(k))).collect()
}

/// Every block size from 2 to `n` — including every `B < N_b = n/B` (at
/// k=14 the block of 2 has `N_b = 2^13`), the regime the bit-reversal pass
/// is quadratic in, so "legal at every block size" is tested, not argued.
#[test]
fn col_transforms_equal_the_resident_ones_on_0_8() {
    check_transforms::<midnight_curves::Fq>(&every_block(&[4, 8, 12, 14]), 7);
}

#[test]
fn col_transforms_equal_the_resident_ones_on_0_7() {
    check_transforms::<midnight_curves_v1::Fq>(&every_block(&[4, 8, 10]), 9);
}

/// One larger case: the smallest block (the blocked path, `N_b ≫ B`), then
/// every block the four-step is legal at — from the `B = N_b = 2^8`
/// crossover to the whole column. (Every size below the crossover at k=16
/// is 80 s through `MemBlob` in a debug build — each store op is a lock, a
/// stage buffer and a decode — for no regime k=14 does not already cover.)
#[test]
fn col_transforms_at_k_16() {
    check_transforms::<midnight_curves::Fq>(&[(16, vec![1, 8, 9, 10, 11, 12, 13, 14, 15, 16])], 11);
}

/// k=18 at the four-step's crossover, at the production-shaped `N_b` of
/// 64 and 8, and at two blocks (the four-step from
/// `FOUR_STEP_MIN_LOG_BLOCKS = 1` on; the blocked path kept it before).
#[test]
fn col_transforms_at_k_18() {
    check_transforms::<midnight_curves::Fq>(&[(18, vec![9, 12, 15, 17])], 29);
}

/// `coeff_to_class_cols_across` with no device (this binary installs no
/// hook, so every list takes the per-column route): lists of 0 to 21 at
/// the blocks given and every class, across two stores and in place, equal
/// to one `coeff_to_class_col_across` each and to the resident twin.
fn check_class_lists<F: WithSmallOrderMulGroup<3> + Element>(cases: &[(u32, Vec<u32>)], seed: u8) {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    for (k, log_blocks) in cases {
        let k = *k;
        let domain = Domain::<F>::new(5, k);
        let n = domain.n();
        let inputs: Vec<Vec<F>> = (0..21).map(|_| random(&mut rng, n)).collect();
        for &log_block in log_blocks {
            let mut scratch = vec![F::ZERO; 2 << log_block];
            for s in 0..domain.extended_classes() {
                for len in [0usize, 1, 2, 3, 5, 21] {
                    for in_place in [false, true] {
                        let what = format!("k={k}, block=2^{log_block}, class={s}, list of {len}, in place {in_place}");
                        let (a, b, one) = (store::<F>(), store::<F>(), store::<F>());
                        let srcs: Vec<ColId> = inputs[..len]
                            .iter()
                            .map(|v| a.create_from(v).unwrap())
                            .collect();
                        let dsts: Vec<(&Store<F>, ColId)> = srcs
                            .iter()
                            .map(|&c| {
                                if in_place {
                                    (&a, c)
                                } else {
                                    (&b, b.create(n).unwrap())
                                }
                            })
                            .collect();
                        let pairs: Vec<pnp_domain::blocked::ColPair<'_, F>> = srcs
                            .iter()
                            .zip(&dsts)
                            .map(|(&c, &d)| ((&a, c), d))
                            .collect();
                        // The single-column twin first: in place, the list
                        // overwrites its sources.
                        let singles: Vec<Vec<F>> = inputs[..len]
                            .iter()
                            .map(|v| {
                                let (src, dst) =
                                    (one.create_from(v).unwrap(), one.create(n).unwrap());
                                domain
                                    .coeff_to_class_col_across(
                                        (&one, src),
                                        s,
                                        (&one, dst),
                                        log_block,
                                        &mut scratch,
                                    )
                                    .unwrap();
                                let got = one.to_vec(dst).unwrap();
                                one.release(src);
                                one.release(dst);
                                got
                            })
                            .collect();
                        domain
                            .coeff_to_class_cols_across(&pairs, s, log_block, &mut scratch)
                            .unwrap();
                        for (j, &(st, col)) in dsts.iter().enumerate() {
                            let mut want = vec![F::ONE; n];
                            domain.coeff_to_class_into(&inputs[j], s, &mut want);
                            let got = st.to_vec(col).unwrap();
                            assert_eq!(
                                got, singles[j],
                                "{what}: entry {j} against coeff_to_class_col_across"
                            );
                            assert_eq!(got, want, "{what}: entry {j} against coeff_to_class_into");
                        }
                        if !in_place {
                            for (j, &c) in srcs.iter().enumerate() {
                                assert_eq!(
                                    a.to_vec(c).unwrap(),
                                    inputs[j],
                                    "{what}: source {j} written"
                                );
                            }
                        }
                    }
                }
            }
        }
        eprintln!("k={k}: every class list identical at blocks 2^{log_blocks:?} of {n}");
    }
}

#[test]
fn class_lists_equal_one_transform_each_on_0_8() {
    let mut cases = every_block(&[4, 8]);
    cases.push((12, vec![1, 6, 11, 12]));
    check_class_lists::<midnight_curves::Fq>(&cases, 53);
}

#[test]
fn class_lists_equal_one_transform_each_on_0_7() {
    check_class_lists::<midnight_curves_v1::Fq>(&every_block(&[4, 9]), 59);
}

/// A list whose entry writes a column another entry reads is refused on the
/// per-column route as on the device's, so a caller tested natively meets
/// the browser's contract.
#[test]
#[should_panic(expected = "entry 0 writes a column entry 1 reads or writes")]
fn a_class_list_that_aliases_is_refused_without_a_device() {
    let domain = Domain::<midnight_curves::Fq>::new(5, 6);
    let st = store::<midnight_curves::Fq>();
    let mut rng = ChaCha20Rng::from_seed([61; 32]);
    let (a, b, c) = (
        st.create_from(&random(&mut rng, 64)).unwrap(),
        st.create(64).unwrap(),
        st.create(64).unwrap(),
    );
    let mut scratch = vec![midnight_curves::Fq::ZERO; 2 << 3];
    let _ = domain.coeff_to_class_cols_across(
        &[((&st, a), (&st, b)), ((&st, b), (&st, c))],
        0,
        3,
        &mut scratch,
    );
}

/// The four-step's spare column is the store's for the transform's
/// duration and nobody else's: nothing is live after a transform beyond
/// the column, and nothing after a transform that failed because the
/// store could not hold the spare.
#[test]
fn the_spare_column_is_released_after_a_transform_and_after_a_failed_one() {
    use pnp_store::Blob;
    use std::sync::Mutex;

    /// A blob that refuses to grow past `cap` bytes.
    struct Capped {
        data: Mutex<Vec<u8>>,
        cap: u64,
    }
    impl Blob for Capped {
        fn len(&self) -> u64 {
            self.data.lock().unwrap().len() as u64
        }
        fn set_len(&self, len: u64) -> std::io::Result<()> {
            if len > self.cap {
                return Err(std::io::Error::other("capped blob is full"));
            }
            self.data.lock().unwrap().resize(len as usize, 0);
            Ok(())
        }
        fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
            let d = self.data.lock().unwrap();
            let end = off as usize + into.len();
            if end > d.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "read past the capped blob",
                ));
            }
            into.copy_from_slice(&d[off as usize..end]);
            Ok(())
        }
        fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
            let end = off + from.len() as u64;
            if end > self.cap {
                return Err(std::io::Error::other("capped blob is full"));
            }
            let mut d = self.data.lock().unwrap();
            if end as usize > d.len() {
                d.resize(end as usize, 0);
            }
            d[off as usize..end as usize].copy_from_slice(from);
            Ok(())
        }
    }

    type F = midnight_curves::Fq;
    let mut rng = ChaCha20Rng::from_seed([53; 32]);
    let domain = Domain::<F>::new(5, 12);
    let n = domain.n();
    let input: Vec<F> = random(&mut rng, n);
    let want = domain.lagrange_to_coeff(input.clone());
    let log_block = 8; // N_b = 16: the four-step, with a spare

    // Room for the column and the spare (columns are 64 KiB-aligned).
    let st = Store::<F>::new(Box::new(Capped {
        data: Mutex::new(Vec::new()),
        cap: 4 * 32 * n as u64,
    }));
    let col = st.create_from(&input).unwrap();
    let mut scratch = vec![F::ZERO; 2 << log_block];
    let live = st.bytes();
    domain
        .lagrange_to_coeff_col(&st, col, log_block, &mut scratch)
        .unwrap();
    assert_eq!(st.to_vec(col).unwrap(), want);
    assert_eq!(
        st.bytes(),
        live,
        "the spare is released after the transform"
    );
    assert!(st.high_water() >= 2 * live, "the spare was live during it");
    let again = st.create(n).unwrap();
    assert_eq!(
        st.reserved(),
        st.high_water(),
        "the released spare's region is what the next column reuses"
    );
    st.release(again);
    st.release(col);
    assert_eq!(st.bytes(), 0);

    // Room for the column alone: the spare cannot be created, the transform
    // fails with the store's error, and nothing is live but the column,
    // whose rows are untouched.
    let st = Store::<F>::new(Box::new(Capped {
        data: Mutex::new(Vec::new()),
        cap: 32 * n as u64 + 65536,
    }));
    let col = st.create_from(&input).unwrap();
    let live = st.bytes();
    let err = domain
        .lagrange_to_coeff_col(&st, col, log_block, &mut scratch)
        .unwrap_err();
    eprintln!("a store with no room for the spare: {err}");
    assert_eq!(
        st.bytes(),
        live,
        "a failed transform leaves only the column live"
    );
    assert_eq!(st.to_vec(col).unwrap(), input, "and its rows as they were");
    st.release(col);
    assert_eq!(st.bytes(), 0);
}

/// The class strips create no spare: the column they are written into is
/// the one passes 1 and 2 write, so a store with room for the source and
/// the class column alone holds the transform the transpose could not
/// (its spare is a third column); a store that refuses the class column's
/// rows part way fails the transform with its error and leaves nothing
/// live but the two columns. In place is refused.
#[test]
fn class_strips_create_no_spare_and_a_failed_one_leaves_none() {
    use pnp_store::Blob;
    use std::sync::Mutex;

    struct Capped {
        data: Mutex<Vec<u8>>,
        cap: u64,
    }
    impl Blob for Capped {
        fn len(&self) -> u64 {
            self.data.lock().unwrap().len() as u64
        }
        fn set_len(&self, len: u64) -> std::io::Result<()> {
            if len > self.cap {
                return Err(std::io::Error::other("capped blob is full"));
            }
            self.data.lock().unwrap().resize(len as usize, 0);
            Ok(())
        }
        fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
            let d = self.data.lock().unwrap();
            let end = off as usize + into.len();
            if end > d.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "read past the capped blob",
                ));
            }
            into.copy_from_slice(&d[off as usize..end]);
            Ok(())
        }
        fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
            let end = off + from.len() as u64;
            if end > self.cap {
                return Err(std::io::Error::other("capped blob is full"));
            }
            let mut d = self.data.lock().unwrap();
            if end as usize > d.len() {
                d.resize(end as usize, 0);
            }
            d[off as usize..end as usize].copy_from_slice(from);
            Ok(())
        }
    }

    type F = midnight_curves::Fq;
    let mut rng = ChaCha20Rng::from_seed([59; 32]);
    let domain = Domain::<F>::new(5, 12);
    let n = domain.n();
    let input: Vec<F> = random(&mut rng, n);
    let mut want = vec![F::ZERO; n];
    domain.coeff_to_class_into(&input, 1, &mut want);
    let log_block = 8; // N_b = 16
    let mut scratch = vec![F::ZERO; 2 << log_block];
    let column = 32 * n as u64;

    // Two columns' room: the transpose's spare does not fit, the strips do.
    let st = Store::<F>::new(Box::new(Capped {
        data: Mutex::new(Vec::new()),
        cap: 2 * column,
    }));
    let src = st.create_from(&input).unwrap();
    let dst = st.create(n).unwrap();
    assert!(
        domain
            .coeff_to_class_col_across((&st, src), 1, (&st, dst), log_block, &mut scratch)
            .is_err(),
        "the spare is a third column"
    );
    assert_eq!(st.bytes(), 2 * column, "and it was released");
    let layout = domain
        .coeff_to_class_col_strips((&st, src), 1, (&st, dst), log_block, &mut scratch)
        .unwrap();
    assert_eq!(layout, ColLayout::Strips { log_block });
    assert_eq!(st.bytes(), 2 * column, "no column but the two");
    let laid = st.to_vec(dst).unwrap();
    assert_eq!(
        (0..n).map(|t| laid[layout.pos(n, t)]).collect::<Vec<F>>(),
        want
    );

    // Room for the source and half the class column: pass 1 fails part way.
    let st = Store::<F>::new(Box::new(Capped {
        data: Mutex::new(Vec::new()),
        cap: column + column / 2,
    }));
    let src = st.create_from(&input).unwrap();
    let dst = st.create(n).unwrap();
    let err = domain
        .coeff_to_class_col_strips((&st, src), 1, (&st, dst), log_block, &mut scratch)
        .unwrap_err();
    eprintln!("a store with no room for the class column: {err}");
    assert_eq!(
        st.bytes(),
        2 * column,
        "a failed transform leaves only the two columns live"
    );
    assert_eq!(st.high_water(), 2 * column, "and created no other");
    assert_eq!(st.to_vec(src).unwrap(), input, "and the source as it was");

    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        domain.coeff_to_class_col_strips((&st, src), 1, (&st, src), log_block, &mut scratch)
    }));
    assert!(r.is_err(), "in place is refused");
}

/// The resident quotient from class-major data: interleave as
/// `numerator_class_major` does (`values[s + c·t]`), divide, transform,
/// truncate, split — `line.rs` "h(X): divide, split, blind, commit" up to
/// the blinding.
fn limbs_ref<F: WithSmallOrderMulGroup<3>>(domain: &Domain<F>, classes: &[Vec<F>]) -> Vec<Vec<F>> {
    let n = domain.n();
    let c = domain.extended_classes();
    let mut values = vec![F::ZERO; domain.extended_len()];
    for (s, class) in classes.iter().enumerate() {
        for (t, v) in class.iter().enumerate() {
            values[s + c * t] = *v;
        }
    }
    domain.divide_by_vanishing_poly(&mut values);
    let mut h = domain.extended_to_coeff(values);
    h.truncate((n - 1) * domain.quotient_poly_degree());
    let limb_len = n - 1;
    let count = h.len() / limb_len;
    let mut limbs: Vec<Vec<F>> = Vec::with_capacity(count);
    for i in (0..count).rev() {
        limbs.push(h.split_off(i * limb_len));
    }
    limbs.reverse();
    limbs
}

fn check_limbs<F: WithSmallOrderMulGroup<3> + Element>(cases: &[(u32, u32)], seed: u8) {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    for &(degree, k) in cases {
        let domain = Domain::<F>::new(degree, k);
        let n = domain.n();
        let c = domain.extended_classes();
        let qd = domain.quotient_poly_degree();
        let data: Vec<Vec<F>> = (0..c).map(|_| random(&mut rng, n)).collect();
        let want = limbs_ref(&domain, &data);
        assert_eq!(want.len(), qd);

        let st = store::<F>();
        for log_block in block_sizes(k) {
            let mut scratch = vec![F::ZERO; 2 << log_block];
            let classes: Vec<ColId> = data.iter().map(|d| st.create_from(d).unwrap()).collect();
            let limbs: Vec<ColId> = (0..qd).map(|_| st.create(n).unwrap()).collect();
            domain
                .classes_to_limbs(&st, &classes, &limbs, log_block, &mut scratch)
                .unwrap();
            for (t, (&limb, want)) in limbs.iter().zip(&want).enumerate() {
                let got = st.to_vec(limb).unwrap();
                assert_eq!(got.len(), n);
                assert_eq!(
                    got[n - 1],
                    F::ZERO,
                    "limb {t} row n−1 is the blinding's slot, zero"
                );
                assert_eq!(
                    &got[..n - 1],
                    want.as_slice(),
                    "classes_to_limbs: degree={degree} (c={c}, qd={qd}), k={k}, block=2^{log_block}, limb {t}"
                );
            }
            for col in classes.into_iter().chain(limbs) {
                st.release(col);
            }
        }
        eprintln!("degree={degree} (c={c}, qd={qd}), k={k}: limbs identical at every block size from 2 to {n}");
    }
}

/// `c ≥ 4` (degree 5, 9) catches a forward size-`c` DFT where `c = 2`
/// cannot; `qd ≠ c` (degree 4: 3 of 4, degree 6: 5 of 8) catches `c` limbs
/// for `qd`; odd `k` (`n ≡ 2 mod 3`) catches the coset factor indexed by
/// `i1` instead of the global coefficient; degree 2 (`c = qd = 1`) and
/// degree 3 (`c = qd = 2`) are the degenerate ends.
#[test]
fn classes_to_limbs_equals_the_resident_quotient_on_0_8() {
    check_limbs::<midnight_curves::Fq>(
        &[
            (2, 4),
            (3, 5),
            (4, 4),
            (4, 7),
            (5, 4),
            (5, 5),
            (5, 8),
            (6, 5),
            (6, 6),
            (9, 4),
            (9, 7),
            (5, 12),
            (6, 11),
        ],
        13,
    );
}

#[test]
fn classes_to_limbs_equals_the_resident_quotient_on_0_7() {
    check_limbs::<midnight_curves_v1::Fq>(&[(4, 5), (5, 6), (6, 5), (9, 4), (5, 10)], 17);
}

/// The production shape's degree at a size where `N_b` is large.
#[test]
fn classes_to_limbs_at_k_14() {
    check_limbs::<midnight_curves::Fq>(&[(5, 14)], 19);
}

/// The row pass alone on a scratch of its own size: `classes_to_limbs`
/// hands it the transforms' two blocks, which at every case above is at
/// most 4096 rows of every column — one task a block. A larger and odd
/// scratch makes a block several tasks, each restarting the twist at its
/// own first row, a short last block, and (one element) the pass's own
/// allocation of a row.
fn check_row_pass<F: WithSmallOrderMulGroup<3> + Element>(cases: &[(u32, u32, usize)], seed: u8) {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    for &(degree, k, row_scratch) in cases {
        let domain = Domain::<F>::new(degree, k);
        let n = domain.n();
        let c = domain.extended_classes();
        let qd = domain.quotient_poly_degree();
        let data: Vec<Vec<F>> = (0..c).map(|_| random(&mut rng, n)).collect();
        let want = limbs_ref(&domain, &data);

        let st = store::<F>();
        let classes: Vec<ColId> = data.iter().map(|d| st.create_from(d).unwrap()).collect();
        let limbs: Vec<ColId> = (0..qd).map(|_| st.create(n).unwrap()).collect();
        let mut scratch = vec![F::ZERO; 2 << k];
        for &cls in &classes {
            domain.class_ifft_col(&st, cls, k, &mut scratch).unwrap();
        }
        let mut rows = vec![F::ZERO; row_scratch];
        domain
            .limbs_from_ifft_classes(&st, &classes, &limbs, &mut rows)
            .unwrap();
        for (t, (&limb, want)) in limbs.iter().zip(&want).enumerate() {
            let got = st.to_vec(limb).unwrap();
            assert_eq!(
                got[n - 1],
                F::ZERO,
                "limb {t} row n−1 is the blinding's slot, zero"
            );
            assert_eq!(
                &got[..n - 1],
                want.as_slice(),
                "the row pass: degree={degree} (c={c}, qd={qd}), k={k}, a scratch of {row_scratch}, limb {t}"
            );
        }
        eprintln!("degree={degree} (c={c}, qd={qd}), k={k}: limbs identical on a row-pass scratch of {row_scratch} ({} rows a block)", (row_scratch / (c + qd)).max(1));
    }
}

/// Blocks of 20 000, 9 001, 12 345 and 5 000 rows — over the 4096 of a
/// task, odd, not dividing `n` — at `c` = 4, 8 and 16 with `qd` = `c` and
/// below it, and one row at a time.
#[test]
fn the_row_pass_restarts_its_twist_inside_a_block_on_0_8() {
    check_row_pass::<midnight_curves::Fq>(
        &[
            (5, 16, 8 * 20_000 + 3),
            (6, 15, 13 * 9_001),
            (9, 15, 16 * 12_345 + 7),
            (4, 16, 7 * 70_000),
            (17, 13, 32 * 5_000 + 5),
            (9, 6, 1),
        ],
        29,
    );
}

#[test]
fn the_row_pass_restarts_its_twist_inside_a_block_on_0_7() {
    check_row_pass::<midnight_curves_v1::Fq>(&[(5, 15, 8 * 9_001)], 31);
}

fn check_windows<F: WithSmallOrderMulGroup<3> + Element>() {
    for (degree, k, bf) in [(2, 4, 0), (3, 4, 15), (5, 10, 5), (9, 13, 8)] {
        let domain = Domain::<F>::new(degree, k);
        let n = domain.n();
        for s in 0..domain.extended_classes() {
            let class = lagrange_selectors_class(&domain, bf, s);
            // Aligned and unaligned starts, lengths from one row to the whole
            // class, the tail, and a window across the closed form's own
            // 1 024-row chunk boundary.
            let windows: Vec<(usize, usize)> = [
                (0, n),
                (0, 1),
                (n - 1, 1),
                (0, n / 2),
                (n / 2, n / 2),
                (3, 5),
                (n / 3, n / 4 + 1),
                (n - 7, 7),
                (1000.min(n - 1), 100.min(n - 1000.min(n - 1))),
            ]
            .into_iter()
            .filter(|&(start, len)| len > 0 && start + len <= n)
            .collect();
            for (start, len) in windows {
                let window = lagrange_selectors_window(&domain, bf, s, start, len);
                for (which, (got, class)) in window.iter().zip(&class).enumerate() {
                    assert_eq!(got.len(), len);
                    assert_eq!(
                        got.as_slice(),
                        &class[start..start + len],
                        "degree={degree}, k={k}, bf={bf}, class={s}, selector={which}, window {start}+{len}"
                    );
                }
            }
        }
    }
}

#[test]
fn window_selectors_equal_the_class_slices_on_0_8() {
    check_windows::<midnight_curves::Fq>();
}

#[test]
fn window_selectors_equal_the_class_slices_on_0_7() {
    check_windows::<midnight_curves_v1::Fq>();
}

#[test]
#[should_panic(expected = "selector window is outside the class")]
fn a_window_past_the_class_is_rejected() {
    let domain = Domain::<midnight_curves::Fq>::new(5, 4);
    lagrange_selectors_window(&domain, 5, 0, 10, 7);
}

/// The paged path's reason to exist: a fresh domain, every blocked
/// transform, the quotient and the window selectors, and no table built.
/// Then one resident transform, to show the accessor sees one.
#[test]
fn the_blocked_path_builds_no_fft_cache() {
    type F = midnight_curves::Fq;
    let mut rng = ChaCha20Rng::from_seed([23; 32]);
    let domain = Domain::<F>::new(5, 10);
    let n = domain.n();
    let c = domain.extended_classes();
    let qd = domain.quotient_poly_degree();
    assert!(!domain.fft_cache_built());

    let st = store::<F>();
    let log_block = 6;
    let mut scratch = vec![F::ZERO; 2 << log_block];
    let col = st.create_from(&random::<F>(&mut rng, n)).unwrap();
    domain
        .lagrange_to_coeff_col(&st, col, log_block, &mut scratch)
        .unwrap();
    domain
        .coeff_to_lagrange_col(&st, col, log_block, &mut scratch)
        .unwrap();
    domain
        .class_ifft_col(&st, col, log_block, &mut scratch)
        .unwrap();
    let classes: Vec<ColId> = (0..c).map(|_| st.create(n).unwrap()).collect();
    for (s, &cls) in classes.iter().enumerate() {
        domain
            .coeff_to_class_col(&st, col, s, cls, log_block, &mut scratch)
            .unwrap();
    }
    let limbs: Vec<ColId> = (0..qd).map(|_| st.create(n).unwrap()).collect();
    domain
        .classes_to_limbs(&st, &classes, &limbs, log_block, &mut scratch)
        .unwrap();
    let _ = lagrange_selectors_window(&domain, 6, 1, 100, 64);
    assert!(
        !domain.fft_cache_built(),
        "the blocked path must never build a twiddle or bit-reversal table"
    );

    let _ = domain.lagrange_to_coeff(vec![F::ONE; n]);
    assert!(
        domain.fft_cache_built(),
        "the resident path builds one, and the accessor sees it"
    );
}

/// A one-block column (`N_b = 1`, the in-core transform of a wallet's
/// k ≤ 15 under any budget that holds the column) runs on the domain's
/// cached tables up to `FFT_CACHE_MAX_LOG_N` — the resident path's — and
/// the same bytes come out; at two blocks the same domain builds nothing.
#[test]
fn a_one_block_column_shares_the_resident_tables() {
    type F = midnight_curves::Fq;
    let mut rng = ChaCha20Rng::from_seed([29; 32]);
    let k = 10;
    assert!(k <= pnp_domain::FFT_CACHE_MAX_LOG_N);
    let domain = Domain::<F>::new(5, k);
    let n = domain.n();
    let input: Vec<F> = random(&mut rng, n);
    let st = store::<F>();

    // Two blocks: no table.
    let mut scratch = vec![F::ZERO; 2 << (k - 1)];
    let col = st.create_from(&input).unwrap();
    domain
        .lagrange_to_coeff_col(&st, col, k - 1, &mut scratch)
        .unwrap();
    assert!(!domain.fft_cache_built(), "two blocks must build no table");
    st.release(col);

    // One block: the cached `omega_inv` table and the swaps, the same bytes
    // as the resident transform and as the per-call path.
    let mut scratch = vec![F::ZERO; 2 << k];
    let col = st.create_from(&input).unwrap();
    domain
        .lagrange_to_coeff_col(&st, col, k, &mut scratch)
        .unwrap();
    assert!(
        domain.fft_cache_built(),
        "one block shares the resident tables"
    );
    let want = Domain::<F>::new(5, k).lagrange_to_coeff(input.clone());
    assert_eq!(
        st.to_vec(col).unwrap(),
        want,
        "lagrange_to_coeff_col at one block on the cached tables"
    );
    st.release(col);
    let col = st.create_from(&input).unwrap();
    domain
        .coeff_to_lagrange_col(&st, col, k, &mut scratch)
        .unwrap();
    assert_eq!(
        st.to_vec(col).unwrap(),
        Domain::<F>::new(5, k).coeff_to_lagrange(input.clone()),
        "coeff_to_lagrange_col at one block on the cached tables"
    );
    st.release(col);
    // A class transform is on `omega` with a twist: the same table.
    let src = st.create_from(&input).unwrap();
    let dst = st.create(n).unwrap();
    domain
        .coeff_to_class_col(&st, src, 1, dst, k, &mut scratch)
        .unwrap();
    let mut want = vec![F::ONE; n];
    Domain::<F>::new(5, k).coeff_to_class_into(&input, 1, &mut want);
    assert_eq!(
        st.to_vec(dst).unwrap(),
        want,
        "coeff_to_class_col at one block on the cached tables"
    );
}

/// `ColBlocks` addresses rows by block index, and a column of the wrong
/// length is refused before any I/O.
#[test]
#[should_panic(expected = "column is not 2^k rows")]
fn a_column_of_another_length_is_rejected() {
    type F = midnight_curves::Fq;
    let domain = Domain::<F>::new(5, 4);
    let st = store::<F>();
    let col = st.create(15).unwrap();
    let mut scratch = vec![F::ZERO; 4];
    let _ = domain.coeff_to_lagrange_col(&st, col, 1, &mut scratch);
}
