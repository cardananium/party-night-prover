//! The transform's leaf is a function of the array and the pool (`leaf_len`
//! in the crate): a pool of eight splits a `2^13` transform into sixteen
//! leaves where a pool of one takes four, and the twist's chunks follow
//! the leaf. Where the work is split must not change an element. Every
//! entry that reaches the in-memory butterfly or the twist — the plain
//! transform, the twisted one (the class entry, the one- and two-block
//! columns with their input twist) and the scaled one (`1/n` folded in) —
//! is held here to
//! an iterative radix-2 transform written out below, at `2^3..2^16` under
//! pools of 1, 2, 3, 4, 8 and 12 threads, which between them take every
//! leaf from 512 to 4 096 and twist chunks that are not a power of two.
//! `Vec` equality: bytes.

use ff::{Field, PrimeField};
use midnight_curves::Fq;
use pnp_domain::{bitrev_pairs, fft, fft_four_step, fft_with, twiddles, Domain, Scalings};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

fn root_of_unity(log_n: u32) -> Fq {
    let mut w = Fq::ROOT_OF_UNITY;
    for _ in log_n..Fq::S {
        w = w.square();
    }
    w
}

/// The DFT on `omega` by the textbook iteration: bit reversal, then each
/// level's butterflies with `omega^(n / len · j)` — no recursion, no
/// rayon, nothing shared with the crate's transform.
fn dft(input: &[Fq], omega: Fq) -> Vec<Fq> {
    let n = input.len();
    let log_n = n.trailing_zeros();
    let mut a = input.to_vec();
    for k in 0..n {
        let rk = k.reverse_bits() >> (usize::BITS - log_n);
        if k < rk {
            a.swap(k, rk);
        }
    }
    let mut len = 2;
    while len <= n {
        let step = omega.pow_vartime([(n / len) as u64]);
        for s in (0..n).step_by(len) {
            let mut w = Fq::ONE;
            for j in 0..len / 2 {
                let t = if j == 0 {
                    a[s + len / 2]
                } else {
                    a[s + len / 2 + j] * w
                };
                a[s + len / 2 + j] = a[s + j] - t;
                a[s + j] += t;
                w *= step;
            }
        }
        len *= 2;
    }
    a
}

/// `a[i] · c · r^i`, element by element.
fn twisted(a: &[Fq], c: Fq, r: Fq) -> Vec<Fq> {
    let mut g = c;
    a.iter()
        .map(|v| {
            let t = *v * g;
            g *= r;
            t
        })
        .collect()
}

#[test]
fn every_leaf_and_pool_gives_the_same_elements() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x1eaf);
    let threads = [1usize, 2, 3, 4, 8, 12];
    let pools: Vec<rayon::ThreadPool> = threads
        .iter()
        .map(|&t| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(t)
                .build()
                .unwrap()
        })
        .collect();
    for log_n in 3..=16u32 {
        let n = 1usize << log_n;
        let input: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
        let omega = root_of_unity(log_n);
        let domain = Domain::<Fq>::new(3, log_n);
        let class = 1;
        let shift = domain.class_shift(class);
        let n_inv = Fq::from(n as u64).invert().unwrap();
        let pre = Fq::random(&mut rng);

        let plain = dft(&input, omega);
        let class_want = dft(&twisted(&input, Fq::ONE, shift), omega);
        let inverse_want: Vec<Fq> = dft(&input, domain.omega_inv())
            .iter()
            .map(|v| *v * n_inv)
            .collect();
        let both_want: Vec<Fq> = dft(&twisted(&input, Fq::ONE, pre), omega)
            .iter()
            .map(|v| *v * n_inv)
            .collect();

        let tw = twiddles(omega, n);
        let rev = bitrev_pairs(log_n);
        for (pool, threads) in pools.iter().zip(threads) {
            pool.install(|| {
                let at = format!("2^{log_n} on {threads} threads");

                let mut a = input.clone();
                fft(&mut a, omega, log_n);
                assert_eq!(a, plain, "fft at {at}");
                let mut a = input.clone();
                fft_with(&mut a, log_n, &tw, &rev);
                assert_eq!(a, plain, "fft_with at {at}");
                assert_eq!(
                    domain.coeff_to_lagrange(input.clone()),
                    plain,
                    "coeff_to_lagrange at {at}"
                );

                let mut out = vec![Fq::ZERO; n];
                domain.coeff_to_class_into(&input, class, &mut out);
                assert_eq!(out, class_want, "coeff_to_class_into at {at}");
                assert_eq!(
                    domain.lagrange_to_coeff(input.clone()),
                    inverse_want,
                    "lagrange_to_coeff at {at}"
                );

                // The one-block column — the in-memory transform with the
                // scalings as its input twist (`twist_in_place`) — and the
                // two-block one, whose block pass is that transform on each
                // half with its own twist.
                let scaled = plain.iter().map(|v| *v * n_inv).collect::<Vec<_>>();
                for (scalings, want, what) in [
                    (Scalings::twist(shift), &class_want, "twist"),
                    (Scalings::scale(n_inv), &scaled, "scale"),
                    (
                        Scalings {
                            pre: Some(pre),
                            post: Some(n_inv),
                        },
                        &both_want,
                        "twist and scale",
                    ),
                ] {
                    for log_block in [log_n, log_n - 1] {
                        if 2 * log_block < log_n {
                            continue;
                        }
                        let mut col = input.clone();
                        let mut spare = vec![Fq::ZERO; n];
                        let mut scratch = vec![Fq::ZERO; 2 << log_block];
                        fft_four_step(
                            &mut col,
                            &mut spare,
                            log_n,
                            omega,
                            log_block,
                            &mut scratch,
                            scalings,
                        )
                        .unwrap();
                        assert_eq!(
                            &col, want,
                            "column of 2^{log_block} blocks with the {what} at {at}"
                        );
                    }
                }
            });
        }
    }
}
