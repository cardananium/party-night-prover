//! The streamed MSM on the sorted backend (commitments without resident
//! bases): buckets kept on the device across blocks, one
//! reduction at the end, and the SAME element as the whole-slice call —
//! compared as affine raw bytes, which are canonical, at every k from 12
//! to 20 and every block from 2^10 to 2^20. The bases are the published
//! `bls_midnight_2p20` Lagrange table through the paged reader, so the
//! points are real ones and no proof-shaped assumption is baked in.
//!
//! Mutation check (with the `fault-injection` feature): `PNP_METAL_NO_STREAM=1`
//! makes the backend answer the stream by the trait's per-block default, and
//! the stream counters this file asserts on stay at zero — so the assertions
//! cannot pass on the fallback (run last in the same test, since the variable
//! is process-wide).
#![cfg(target_vendor = "apple")]

use ff::Field;
use group::Group;
use midnight_curves::serde::SerdeObject;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmBlocks, SliceBlocks, WithTotal};
use pnp_keygen::v2::{Basis, PagedSrs};
use pnp_metal::sorted::SortedBackend;
use rand::{Rng, SeedableRng};

const K_MAX: u32 = 20;

fn bytes(p: G1Projective) -> [u8; 96] {
    let v = G1Affine::from(p).to_raw_bytes();
    v.try_into().expect("96 raw bytes")
}

/// The Lagrange table of the published SRS, the first `2^k` points.
fn bases(k: u32) -> Vec<G1Affine> {
    let path = pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{K_MAX}"));
    let srs = PagedSrs::open_file(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut out = vec![G1Affine::default(); 1 << k];
    srs.read_bases(Basis::Lagrange, 0, &mut out)
        .expect("read the table");
    out
}

/// Scalars with the shapes a proof issues: dense random rows, one all-zero
/// run of 2^12 rows (a zero block at the small block sizes, a partly zero
/// one at the large), a run of ones (the census's skew), and a zero tail.
fn scalars(k: u32, seed: u64) -> Vec<Fq> {
    let n = 1usize << k;
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let mut s: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let zero_at = n / 4;
    for x in s.iter_mut().skip(zero_at).take(1 << 12) {
        *x = Fq::ZERO;
    }
    for x in s.iter_mut().skip(n / 2).take(n / 8) {
        *x = Fq::ONE;
    }
    for x in s.iter_mut().skip(n - n / 16) {
        *x = Fq::ZERO;
    }
    s
}

fn backend_for(n: usize) -> Option<SortedBackend> {
    match SortedBackend::with_config(SortedBackend::window_for(n), true) {
        Ok(b) => Some(b),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    }
}

#[test]
fn a_streamed_msm_keeps_its_buckets_and_returns_the_whole_slice_element() {
    let table = bases(K_MAX);
    let cpu = CpuBackend::default();
    let mut backends: Vec<(u32, SortedBackend)> = Vec::new();
    let mut checked = 0usize;
    for k in 12..=K_MAX {
        let n = 1usize << k;
        let w = SortedBackend::window_for(n);
        if backends.last().map(|(bw, _)| *bw) != Some(w) {
            let Some(b) = backend_for(n) else { return };
            backends.push((w, b));
        }
        let (_, backend) = backends.last().unwrap();
        let bases = &table[..n];
        let scalars = scalars(k, 0x5EED_0000 + k as u64);

        let want_cpu = cpu.msm_g1(&scalars, bases);
        backend.reset_counts();
        let want_gpu = backend.msm_g1(&scalars, bases);
        assert_eq!(
            bytes(want_cpu),
            bytes(want_gpu),
            "k={k}: the whole-slice GPU call disagrees with blst"
        );
        let (gpu, _, recovered) = backend.call_counts();
        assert_eq!(
            (gpu, recovered),
            (1, 0),
            "k={k}: the whole-slice call must have run on the device"
        );

        let mut blocks: Vec<usize> = (10..=20)
            .step_by(2)
            .map(|b| 1usize << b)
            .filter(|&b| b <= n)
            .collect();
        blocks.push(n / 3 + 1);
        for &block in &blocks {
            backend.reset_counts();
            let mut src = SliceBlocks::new(&scalars, bases, block);
            let got = backend.msm_g1_blocks(&mut src);
            assert_eq!(
                bytes(got),
                bytes(want_gpu),
                "k={k} block={block}: the streamed element differs from the whole-slice one"
            );
            assert_eq!(
                got, want_cpu,
                "k={k} block={block}: group equality with blst"
            );
            let (streams_gpu, stream_blocks, streams_cpu) = backend.stream_counts();
            let expect_blocks = n.div_ceil(block);
            // Blocks that are entirely zero are dropped before upload.
            let zero_blocks = (0..expect_blocks)
                .filter(|&i| {
                    scalars[i * block..((i + 1) * block).min(n)]
                        .iter()
                        .all(|x| x.is_zero_vartime())
                })
                .count();
            // One block that is the whole column is not streamed: it is the
            // whole-slice call (`msm_g1_blocks_impl`), with no bucket kept.
            let want_stream = if block >= n {
                (0, 0, 0)
            } else {
                (1, expect_blocks - zero_blocks, 0)
            };
            assert_eq!(
                (streams_gpu, stream_blocks, streams_cpu),
                want_stream,
                "k={k} block={block}: a stream of several blocks is kept in device buckets, one of a single block is the plain call"
            );
            let (gpu, cpu_calls, recovered) = backend.call_counts();
            assert_eq!(
                (gpu, cpu_calls, recovered),
                (1, 0, 0),
                "k={k} block={block}: one GPU call, nothing recovered"
            );
            checked += 1;
        }
        println!(
            "k={k} window={w}: whole-slice == streamed at {} block sizes",
            blocks.len()
        );
    }
    assert!(
        checked >= 40,
        "only {checked} (k, block) pairs were checked"
    );

    // The route is decided once, at the start, on the length the source
    // announces: below the floor the whole stream is the CPU's, however
    // many blocks it has; at or above it the whole stream is the device's,
    // even when every block is below the floor. And a source that cannot
    // state its length is routed on its first block.
    let (_, backend) = &backends[0];
    let backend = SortedBackend::with_config(backend.window_bits(), true)
        .expect("a device")
        .with_min_points(1 << 14);
    let k = 16;
    let n = 1usize << k;
    let scalars = scalars(k, 77);
    let bases = &table[..n];
    let want = cpu.msm_g1(&scalars, bases);
    // Blocks that are entirely zero are dropped before upload; this shape
    // has an all-zero run and an all-zero tail of 2^12 rows each.
    let live_blocks = |block: usize| {
        (0..n.div_ceil(block))
            .filter(|&i| {
                !scalars[i * block..((i + 1) * block).min(n)]
                    .iter()
                    .all(|x| x.is_zero_vartime())
            })
            .count()
    };
    for block in [1usize << 10, 1 << 12, 1 << 13] {
        backend.reset_counts();
        let got = backend.msm_g1_blocks(&mut SliceBlocks::new(&scalars, bases, block));
        assert_eq!(bytes(got), bytes(want));
        assert_eq!(
            backend.stream_counts().0,
            1,
            "2^16 rows in 2^{} blocks: the device takes the stream",
            block.trailing_zeros()
        );
        assert_eq!(backend.stream_counts().2, 0);
    }
    // Same blocks, a source that hides its length: the first block decides.
    struct Mute<'a>(SliceBlocks<'a>);
    impl MsmBlocks for Mute<'_> {
        fn next_block(&mut self) -> Option<pnp_accel::MsmJob<'_>> {
            self.0.next_block()
        }
    }
    backend.reset_counts();
    let got = backend.msm_g1_blocks(&mut Mute(SliceBlocks::new(&scalars, bases, 1 << 12)));
    assert_eq!(bytes(got), bytes(want));
    assert_eq!(
        backend.stream_counts(),
        (0, 0, 1),
        "a 2^12 first block of an unannounced stream routes to the CPU"
    );
    // ... unless the caller announces the length around it.
    backend.reset_counts();
    let mut inner = Mute(SliceBlocks::new(&scalars, bases, 1 << 12));
    let got = backend.msm_g1_blocks(&mut WithTotal::new(&mut inner, n));
    assert_eq!(bytes(got), bytes(want));
    assert_eq!(
        backend.stream_counts(),
        (1, live_blocks(1 << 12), 0),
        "WithTotal puts the same stream on the device"
    );
    // A short stream stays on the CPU whole.
    let short = &scalars[..1 << 13];
    let want_short = cpu.msm_g1(short, &bases[..1 << 13]);
    backend.reset_counts();
    let got = backend.msm_g1_blocks(&mut SliceBlocks::new(short, &bases[..1 << 13], 1 << 10));
    assert_eq!(bytes(got), bytes(want_short));
    assert_eq!(backend.stream_counts(), (0, 0, 1));
    assert_eq!(
        backend.call_counts(),
        (0, 1, 0),
        "a CPU-routed stream is one CPU call"
    );
    // An empty stream is the identity and touches nothing.
    backend.reset_counts();
    let got = backend.msm_g1_blocks(&mut SliceBlocks::new(&[], &[], 1 << 10));
    assert_eq!(got, G1Projective::identity());
    assert_eq!(backend.stream_counts(), (0, 0, 0));

    // Mutation (under `fault-injection`, where the switch is compiled in):
    // the per-block default does not touch the stream counters.
    #[cfg(feature = "fault-injection")]
    {
        std::env::set_var("PNP_METAL_NO_STREAM", "1");
        backend.reset_counts();
        let got = backend.msm_g1_blocks(&mut SliceBlocks::new(&scalars, bases, 1 << 14));
        std::env::remove_var("PNP_METAL_NO_STREAM");
        assert_eq!(bytes(got), bytes(want));
        assert_eq!(
            backend.stream_counts(),
            (0, 0, 0),
            "under PNP_METAL_NO_STREAM the default ran, block by block"
        );
        // And the default flips: every block is one `msm_g1` of its own, routed
        // on its own length AFTER the seam's guarded zero filter — the two
        // blocks holding a 2^12-row zero run compact to 12 288 rows, below the
        // 16 384 floor, and go to the CPU while their neighbours go to the
        // device. Same element, four calls on two devices; the streamed path
        // above made one decision for the whole commitment.
        let (gpu, cpu_calls, _) = backend.call_counts();
        assert_eq!(
            gpu + cpu_calls,
            live_blocks(1 << 14),
            "one call per live block under the default"
        );
        assert_eq!(
            (gpu, cpu_calls),
            (2, 2),
            "the default routes the compacted blocks to the CPU mid-stream"
        );
    }
}

/// The bucket arrays on the host: `reduce_buckets_on_host` is the oracle
/// the fold kernel is held to, so it is itself held to blst here on a
/// bucket array built on the host from the same digits.
#[test]
fn the_host_reduction_is_the_msm() {
    let Some(backend) = backend_for(1 << 13) else {
        return;
    };
    let w = backend.window_bits() as usize;
    assert!(backend.is_signed());
    let nwindows = 256usize.div_ceil(w);
    let nb = 1usize << (w - 1);
    let n = 1usize << 13;
    let table = bases(13);
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(3);
    let scalars: Vec<Fq> = (0..n)
        .map(|_| {
            if r.gen_bool(0.1) {
                Fq::ZERO
            } else {
                Fq::random(&mut r)
            }
        })
        .collect();
    // Signed digits, radix 2^w, from the canonical integer, with carries.
    // NOT the shader's digit vector: `get_digit` in msm.metal is the
    // carry-free Booth form, which places some points in different buckets
    // (2^(w-1) as +2^(w-1) here, as -2^(w-1) with a carry there). Both are
    // signed-digit expansions of the same integer, so the reduction below
    // must give the same element from either — which is exactly what makes
    // the reduction, and not the digit convention, the thing this pins.
    let mut buckets = vec![G1Projective::identity(); nwindows * nb];
    for (s, b) in scalars.iter().zip(&table) {
        let le = s.to_bytes_le();
        let mut carry = 0i64;
        for win in 0..nwindows {
            let mut u = 0u64;
            for bit in 0..w {
                let i = win * w + bit;
                if i < 256 && (le[i / 8] >> (i % 8)) & 1 == 1 {
                    u |= 1 << bit;
                }
            }
            let d = u as i64 + carry;
            let (mag, neg) = if d > (1 << (w - 1)) {
                carry = 1;
                ((1i64 << w) - d, true)
            } else {
                carry = 0;
                (d, false)
            };
            if mag == 0 {
                continue;
            }
            let p = G1Projective::from(*b);
            buckets[win * nb + (mag as usize - 1)] += if neg { -p } else { p };
        }
        assert_eq!(
            carry, 0,
            "a canonical scalar never carries out of the top window"
        );
    }
    let got = backend.reduce_buckets_on_host(&buckets);
    let want = CpuBackend::default().msm_g1(&scalars, &table);
    assert_eq!(bytes(got), bytes(want));
}
