//! The device transform against the CPU's, byte for byte, at every size a
//! paged block takes — the one gate a transform on the device needs, since
//! a DFT is one function of its input — in every spelling of the field the
//! module can be built in, and the spellings timed against each other on
//! the paged block.
use ff::{Field, PrimeField};
use midnight_curves::Fq;
use pnp_webgpu::shaders::{Kernels, NttMul};
use pnp_webgpu::{Config, WebgpuBackend};
use rand::SeedableRng;

const MULS: [NttMul; 2] = [NttMul::Cios16, NttMul::Comba13];

fn backend() -> Option<WebgpuBackend> {
    match WebgpuBackend::with_config(Config::default()) {
        Ok(b) => Some(b),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    }
}

/// A primitive 2^log_n-th root of unity: the field's generator of its
/// 2-adic subgroup, raised to leave exactly `log_n` bits.
fn omega(log_n: u32) -> Fq {
    Fq::ROOT_OF_UNITY.pow_vartime([1u64 << (Fq::S - log_n)])
}

fn words(v: &[Fq]) -> Vec<u32> {
    // SAFETY: `Fq` is `#[repr(transparent)]` over `blst_fr`: 32 bytes, 8 words.
    unsafe { std::slice::from_raw_parts(v.as_ptr() as *const u32, v.len() * 8) }.to_vec()
}

// Chunk loop kept as written; `as_chunks` would only reshape it.
#[allow(clippy::chunks_exact_to_as_chunks)]
fn elements(w: &[u32]) -> Vec<Fq> {
    w.chunks_exact(8)
        .map(|c| unsafe { std::mem::transmute::<[u32; 8], Fq>(c.try_into().unwrap()) })
        .collect()
}

/// The device's transform of `a` on `w` equals the CPU's, or the message
/// says where it first differs.
fn check(b: &WebgpuBackend, a: &[Fq], w: Fq, log_n: u32, label: &str) {
    let mut cpu = a.to_vec();
    pnp_domain::fft(&mut cpu, w, log_n);
    let ow: [u32; 8] = unsafe { std::mem::transmute(w) };
    let got = b.ntt_words(&words(a), &ow, None).unwrap_or_else(|e| {
        panic!(
            "{label}: {e}; uncaptured: {:?}",
            pnp_webgpu::last_uncaptured_error()
        )
    });
    assert_eq!(got.len(), a.len() * 8, "{label}: result length");
    let got = elements(&got);
    let first_diff = cpu.iter().zip(got.iter()).position(|(x, y)| x != y);
    assert!(
        first_diff.is_none(),
        "{label}: element {} differs from the CPU transform",
        first_diff.unwrap()
    );
}

#[test]
fn the_device_transform_equals_the_cpu_transform_in_every_spelling() {
    let Some(b) = backend() else { return };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xf1);
    for mul in MULS {
        b.ntt_set_mul(mul);
        for log_n in [1u32, 2, 3, 5, 10, 12, 16, 17, 18, 20] {
            let n = 1usize << log_n;
            let a: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
            for (which, w) in [
                ("omega", omega(log_n)),
                ("omega_inv", omega(log_n).invert().unwrap()),
            ] {
                check(&b, &a, w, log_n, &format!("{mul:?} log_n={log_n} {which}"));
            }
        }
        eprintln!("{mul:?}: device == CPU at 2^1..2^20 on omega and omega_inv");
    }
    // The rolled field, the readable reference, on one size.
    let r = WebgpuBackend::with_kernels(Config::default(), Kernels::Rolled).unwrap();
    let log_n = 12u32;
    let a: Vec<Fq> = (0..1usize << log_n).map(|_| Fq::random(&mut rng)).collect();
    for (which, w) in [
        ("omega", omega(log_n)),
        ("omega_inv", omega(log_n).invert().unwrap()),
    ] {
        check(&r, &a, w, log_n, &format!("Rolled log_n={log_n} {which}"));
    }
}

/// The twisted transform — element `i` times `c · r^i`, then the DFT, as
/// the four-step transform hands its blocks over (the coset twist, the
/// decomposition's twiddle and the output scale in one sequence) — equals
/// the CPU's twist followed by its transform, byte for byte, in every
/// spelling, at odd and even sizes and at the paged block.
#[test]
fn a_twisted_transform_equals_the_cpu_twist_then_transform() {
    let Some(b) = backend() else { return };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xf4);
    for mul in MULS {
        b.ntt_set_mul(mul);
        for log_n in [1u32, 2, 3, 5, 11, 12, 17, 22] {
            let n = 1usize << log_n;
            let a: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
            let c = Fq::random(&mut rng);
            let r = Fq::random(&mut rng);
            let w = omega(log_n);
            let mut cpu = a.clone();
            let mut g = c;
            for v in cpu.iter_mut() {
                *v *= g;
                g *= r;
            }
            pnp_domain::fft(&mut cpu, w, log_n);
            let ow: [u32; 8] = unsafe { std::mem::transmute(w) };
            let cw: [u32; 8] = unsafe { std::mem::transmute(c) };
            let rw: [u32; 8] = unsafe { std::mem::transmute(r) };
            let (lo, tables) = pnp_webgpu::ntt::twist_tables(&cw, &rw, log_n);
            let twist = pnp_webgpu::ntt::NttTwist { lo, words: &tables };
            let label = format!("{mul:?} log_n={log_n} twisted");
            let got = b
                .ntt_words(&words(&a), &ow, Some(twist))
                .unwrap_or_else(|e| {
                    panic!(
                        "{label}: {e}; uncaptured: {:?}",
                        pnp_webgpu::last_uncaptured_error()
                    )
                });
            let got = elements(&got);
            let first_diff = cpu.iter().zip(got.iter()).position(|(x, y)| x != y);
            assert!(
                first_diff.is_none(),
                "{label}: element {} differs from the CPU twist + transform",
                first_diff.unwrap()
            );
            // And the untwisted transform right after is still the plain one.
            check(
                &b,
                &a,
                w,
                log_n,
                &format!("{mul:?} log_n={log_n} after a twist"),
            );
        }
        eprintln!("{mul:?}: twisted device == CPU twist + transform at 2^1..2^22");
    }
}

/// Every size from 2^1 to the paged block, on omega and on its inverse,
/// plain and twisted, in every spelling, against the CPU: the permutation
/// swaps in place, and a swap that touched an element twice or missed one
/// would show at the size whose pairs it got wrong. The rolled field on
/// the smaller sizes, as the reference spelling.
#[test]
fn every_size_to_the_paged_block_equals_the_cpu_plain_and_twisted() {
    let Some(b) = backend() else { return };
    let rolled = WebgpuBackend::with_kernels(Config::default(), Kernels::Rolled).unwrap();
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xf5);
    for log_n in 1u32..=22 {
        let n = 1usize << log_n;
        let a: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
        let (c, r) = (Fq::random(&mut rng), Fq::random(&mut rng));
        let mut twisted = a.clone();
        let mut g = c;
        for v in twisted.iter_mut() {
            *v *= g;
            g *= r;
        }
        let cw: [u32; 8] = unsafe { std::mem::transmute(c) };
        let rw: [u32; 8] = unsafe { std::mem::transmute(r) };
        let (lo, tables) = pnp_webgpu::ntt::twist_tables(&cw, &rw, log_n);
        let aw = words(&a);
        for (which, w) in [
            ("omega", omega(log_n)),
            ("omega_inv", omega(log_n).invert().unwrap()),
        ] {
            let mut plain = a.clone();
            pnp_domain::fft(&mut plain, w, log_n);
            let mut twist = twisted.clone();
            pnp_domain::fft(&mut twist, w, log_n);
            let ow: [u32; 8] = unsafe { std::mem::transmute(w) };
            let run = |dev: &WebgpuBackend, label: String| {
                for (t, want) in [
                    (None, &plain),
                    (
                        Some(pnp_webgpu::ntt::NttTwist { lo, words: &tables }),
                        &twist,
                    ),
                ] {
                    let label = format!("{label} {which} twisted={}", t.is_some());
                    let got = dev.ntt_words(&aw, &ow, t).unwrap_or_else(|e| {
                        panic!(
                            "{label}: {e}; uncaptured: {:?}",
                            pnp_webgpu::last_uncaptured_error()
                        )
                    });
                    let got = elements(&got);
                    assert_eq!(got.len(), n, "{label}: result length");
                    let first_diff = want.iter().zip(got.iter()).position(|(x, y)| x != y);
                    assert!(
                        first_diff.is_none(),
                        "{label}: element {} differs from the CPU",
                        first_diff.unwrap()
                    );
                }
            };
            for mul in MULS {
                b.ntt_set_mul(mul);
                run(&b, format!("{mul:?} log_n={log_n}"));
            }
            if log_n <= 14 {
                run(&rolled, format!("Rolled log_n={log_n}"));
            }
        }
    }
    eprintln!("device == CPU at 2^1..2^22 on omega and omega_inv, plain and twisted, every spelling (rolled to 2^14)");
}

/// The twiddle tables kept: a transform on a root and a size the device
/// holds a table for builds none — a proof's turns between `omega` and its
/// inverse, two sizes sharing the agent — where one table (the default)
/// builds at every turn, and a room too small for two tables keeps one.
/// The same elements whatever is kept.
#[test]
fn twiddle_tables_are_kept_across_roots_and_sizes() {
    let Some(b) = backend() else { return };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x7a);
    let cases: Vec<(u32, Fq)> = [10u32, 11]
        .into_iter()
        .flat_map(|k| {
            let w = omega(k);
            [(k, w), (k, w.invert().unwrap())]
        })
        .collect();
    let inputs: Vec<Vec<Fq>> = cases
        .iter()
        .map(|&(k, _)| (0..1usize << k).map(|_| Fq::random(&mut rng)).collect())
        .collect();
    // (tables, the device budget, builds over three rounds of the four cases)
    // A table of 2^11 rows is 32 KiB: a room of 40 KiB holds one.
    for (tables, budget, builds) in [
        (4u32, u64::MAX, 4u64),
        (1, u64::MAX, 12),
        (4, 16 * 40 * 1024, 12),
    ] {
        // The built transform goes, and its counters with it.
        b.ntt_set_mul(b.ntt_mul());
        b.ntt_set_twiddle_tables(tables);
        b.set_memory_budget(budget);
        for round in 0..3 {
            for (i, &(k, w)) in cases.iter().enumerate() {
                check(
                    &b,
                    &inputs[i],
                    w,
                    k,
                    &format!(
                        "{tables} table(s), budget {budget}, round {round}, case {i} at 2^{k}"
                    ),
                );
            }
        }
        assert_eq!(b.ntt_twiddle_stats().0, builds, "{tables} table(s) in a budget of {budget}: four (root, size) pairs by turns, three rounds");
    }
    b.set_memory_budget(u64::MAX);
    b.ntt_set_twiddle_tables(pnp_webgpu::NTT_TWIDDLE_TABLES);
}

/// Several columns in one request (`OP_NTT_MANY`): K columns of one size,
/// one root and one twist transformed together equal K transforms of each
/// column on the CPU, byte for byte, at every size to 2^16, plain and
/// twisted — K = 3 and 5 for a grid that is not a
/// power of two. Then a device budget that holds three columns of a
/// request of eight: the request runs as three submissions (3, 3, 2) and
/// is the same bytes; and a budget that holds none runs one column a
/// submission and is still the same bytes.
#[test]
fn k_columns_in_one_request_equal_k_transforms_plain_and_twisted() {
    let Some(b) = backend() else { return };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xc015);
    let cpu = |cols: &[Vec<Fq>], twist: Option<(Fq, Fq)>, w: Fq, log_n: u32| -> Vec<Fq> {
        cols.iter()
            .flat_map(|a| {
                let mut v = a.clone();
                if let Some((c, r)) = twist {
                    let mut g = c;
                    for x in v.iter_mut() {
                        *x *= g;
                        g *= r;
                    }
                }
                pnp_domain::fft(&mut v, w, log_n);
                v
            })
            .collect()
    };
    let run = |b: &WebgpuBackend,
               cols: &[Vec<Fq>],
               twist: Option<(Fq, Fq)>,
               w: Fq,
               log_n: u32,
               label: &str| {
        let want = cpu(cols, twist, w, log_n);
        let flat: Vec<Fq> = cols.iter().flatten().copied().collect();
        let ow: [u32; 8] = unsafe { std::mem::transmute(w) };
        let tables = twist.map(|(c, r)| {
            let cw: [u32; 8] = unsafe { std::mem::transmute(c) };
            let rw: [u32; 8] = unsafe { std::mem::transmute(r) };
            pnp_webgpu::ntt::twist_tables(&cw, &rw, log_n)
        });
        let t = tables
            .as_ref()
            .map(|(lo, words)| pnp_webgpu::ntt::NttTwist { lo: *lo, words });
        let got = b
            .ntt_cols_words(&words(&flat), cols.len(), &ow, t)
            .unwrap_or_else(|e| {
                panic!(
                    "{label}: {e}; uncaptured: {:?}",
                    pnp_webgpu::last_uncaptured_error()
                )
            });
        let got = elements(&got);
        assert_eq!(got.len(), want.len(), "{label}: result length");
        let n = 1usize << log_n;
        if let Some(i) = want.iter().zip(got.iter()).position(|(x, y)| x != y) {
            panic!(
                "{label}: column {} element {} differs from the CPU's transform of the column",
                i / n,
                i % n
            );
        }
    };
    for log_n in 1u32..=16 {
        let n = 1usize << log_n;
        let w = omega(log_n);
        for k in [1usize, 2, 3, 5, 8] {
            let cols: Vec<Vec<Fq>> = (0..k)
                .map(|_| (0..n).map(|_| Fq::random(&mut rng)).collect())
                .collect();
            let twist = (Fq::random(&mut rng), Fq::random(&mut rng));
            run(
                &b,
                &cols,
                None,
                w,
                log_n,
                &format!("log_n={log_n} K={k} plain"),
            );
            run(
                &b,
                &cols,
                Some(twist),
                w,
                log_n,
                &format!("log_n={log_n} K={k} twisted"),
            );
        }
    }
    eprintln!("K columns in one request == K CPU transforms at 2^1..2^16, K in 1, 2, 3, 5, 8, plain and twisted");

    // The split by the device budget. 2^12 elements a column, 128 KiB: the
    // buffers of three columns are 384 KiB each (`grow_to` adds nothing to
    // a multiple of an eighth of the power of two below), of four 512 KiB;
    // beside the two buffers the queue's upload copy of the columns is
    // charged (three columns: 2 × 3 + 3 = 9 of them; four: 2 × 4 + 4 = 12;
    // two: 2 × 2 + 2 = 6).
    let log_n = 12u32;
    let n = 1usize << log_n;
    let col = (n * 32) as u64;
    let w = omega(log_n);
    let cols: Vec<Vec<Fq>> = (0..8)
        .map(|_| (0..n).map(|_| Fq::random(&mut rng)).collect())
        .collect();
    let twist = (Fq::random(&mut rng), Fq::random(&mut rng));
    for (room, per) in [
        (2 * 3 * col + 3 * col + col / 2, 3usize),
        (2 * 3 * col + col / 2, 2),
        (0, 1),
    ] {
        // The transform's buffers go, so the budget meets what the device
        // holds before any of the request's.
        b.ntt_trim();
        let held = b.device_bytes_all();
        b.set_memory_budget(held + room);
        assert_eq!(
            b.ntt_cols_per_submission(n * 32, 8),
            per,
            "a room of {room} bytes over {held} held"
        );
        for t in [None, Some(twist)] {
            b.ntt_trim();
            let before = b.submission_stats().0;
            run(
                &b,
                &cols,
                t,
                w,
                log_n,
                &format!(
                    "split by a budget of {room} over {held}, {per} a submission, twisted={}",
                    t.is_some()
                ),
            );
            assert_eq!(
                b.submission_stats().0 - before,
                8usize.div_ceil(per),
                "{per} columns a submission"
            );
        }
    }
    b.set_memory_budget(u64::MAX);
    // Without a budget the eight go in one submission.
    assert_eq!(b.ntt_cols_per_submission(n * 32, 8), 8);
    let before = b.submission_stats().0;
    run(&b, &cols, Some(twist), w, log_n, "one submission");
    assert_eq!(b.submission_stats().0 - before, 1);
    // What each count sees after the request: `device_bytes` is the MSM's
    // buffers alone (as before); the transform's are in `device_bytes_all`.
    assert_eq!(
        b.device_bytes_all(),
        b.device_bytes() + b.ntt_resident_bytes() + b.window_resident_bytes()
    );
    assert!(
        b.ntt_resident_bytes() >= 2 * 8 * col,
        "data and staging hold the eight columns"
    );
    eprintln!(
        "after a request of 8 x 2^{log_n}: device_bytes {} (the MSM's), ntt_resident_bytes {}, window_resident_bytes {}, device_bytes_all {}",
        b.device_bytes(),
        b.ntt_resident_bytes(),
        b.window_resident_bytes(),
        b.device_bytes_all()
    );
}

#[test]
fn a_transform_and_its_inverse_round_trip() {
    let Some(b) = backend() else { return };
    let log_n = 14u32;
    let n = 1usize << log_n;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xf2);
    let a: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let w = omega(log_n);
    let ow: [u32; 8] = unsafe { std::mem::transmute(w) };
    let iw: [u32; 8] = unsafe { std::mem::transmute(w.invert().unwrap()) };
    let forward = b.ntt_words(&words(&a), &ow, None).unwrap();
    let back = elements(&b.ntt_words(&forward, &iw, None).unwrap());
    let n_inv = Fq::from(n as u64).invert().unwrap();
    for (i, (x, y)) in a.iter().zip(back.iter()).enumerate() {
        assert_eq!(*x, *y * n_inv, "element {i} after the round trip");
    }
}

#[test]
fn a_block_of_the_paged_size_transforms_on_the_device() {
    // 2^22 elements: the in-memory block of a k=22 column (128 MiB), the
    // size the paged body hands the hook at and above k=22. Every spelling,
    // timed: the first transform builds the twiddles, the warm ones do not.
    let Some(b) = backend() else { return };
    let log_n = 22u32;
    let n = 1usize << log_n;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xf3);
    let a: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let w = omega(log_n);
    let ow: [u32; 8] = unsafe { std::mem::transmute(w) };
    let aw = words(&a);
    let mut cpu = a.clone();
    let t = std::time::Instant::now();
    pnp_domain::fft(&mut cpu, w, log_n);
    let cpu_ms = t.elapsed().as_secs_f64() * 1e3;
    for mul in MULS {
        b.ntt_set_mul(mul);
        let t = std::time::Instant::now();
        let got = b.ntt_words(&aw, &ow, None).unwrap();
        let first = t.elapsed().as_secs_f64() * 1e3;
        let mut warm = Vec::new();
        for _ in 0..5 {
            let t = std::time::Instant::now();
            let again = b.ntt_words(&aw, &ow, None).unwrap();
            warm.push(t.elapsed().as_secs_f64() * 1e3);
            assert_eq!(
                got, again,
                "{mul:?}: two transforms of the same block differ"
            );
        }
        assert_eq!(elements(&got), cpu, "{mul:?} 2^22: device != CPU");
        // The block once in place, once in staging, and the twiddles
        // (half the block); the twist's placeholder.
        let block = (aw.len() * 4) as u64;
        assert_eq!(
            b.ntt_resident_bytes(),
            2 * block + block / 2 + 32,
            "{mul:?}: the transform holds more than its buffers"
        );
        warm.sort_by(|x, y| x.partial_cmp(y).unwrap());
        eprintln!(
            "2^22 {mul:?} on {}: device {first:.1} ms first (twiddles built), warm {:.1} / {:.1} / {:.1} ms (min / median / max of 5); CPU (rayon, {} threads) {cpu_ms:.1} ms; {} bytes resident",
            b.device_name(), warm[0], warm[2], warm[4], rayon::current_num_threads(), b.ntt_resident_bytes()
        );
    }
}
