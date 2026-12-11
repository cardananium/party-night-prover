//! The device's numerator window against a CPU interpretation of the same
//! program, element for element: random straight-line programs over
//! random bands, locals and constants — every op code, every rotation
//! slot, a wrapped window — at the shapes a paged window takes. The
//! program's meaning is `pnp_prover::window`'s (the op table is repeated
//! here so this crate's gate stands without that crate); `pnp-prover`'s
//! own window test holds the program to the row loop.
use ff::{Field, PrimeField};
use midnight_curves::Fq;
use pnp_webgpu::window::WindowShape;
use pnp_webgpu::{Config, WebgpuBackend};
use rand::{Rng, SeedableRng};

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

const OP_CONST: u32 = 0;
const OP_BAND: u32 = 1;
const OP_LOCAL: u32 = 2;
const OP_NEG: u32 = 3;
const OP_ADD: u32 = 4;
const OP_SUB: u32 = 5;

struct Program {
    /// `[code, dst, a, b, c]` per op.
    ops: Vec<[u32; 5]>,
    rotations: Vec<i32>,
    consts: Vec<Fq>,
    regs: u32,
    out: u32,
}

impl Program {
    /// Ops then rotations, as the device takes them.
    fn words(&self) -> Vec<u32> {
        let mut w: Vec<u32> = self
            .ops
            .iter()
            .flat_map(|o| [o[0], o[1], o[2] | o[3] << 16, o[4]])
            .collect();
        w.extend(self.rotations.iter().map(|r| *r as u32));
        w
    }
}

/// A random program of `n_ops` ops over `regs` registers: loads first so
/// every register holds something, then arithmetic over them.
fn program(
    rng: &mut impl Rng,
    n_ops: usize,
    regs: u32,
    bands: usize,
    rotations: Vec<i32>,
    consts: usize,
) -> Program {
    let consts_v: Vec<Fq> = (0..consts).map(|_| Fq::random(&mut *rng)).collect();
    let mut ops = Vec::with_capacity(n_ops);
    for r in 0..regs {
        let code = rng.gen_range(0..3);
        let op = match code {
            0 => [OP_CONST, r, 0, 0, rng.gen_range(0..consts as u32)],
            1 => [
                OP_BAND,
                r,
                rng.gen_range(0..rotations.len() as u32),
                0,
                rng.gen_range(0..bands as u32),
            ],
            _ => [OP_LOCAL, r, 0, 0, rng.gen_range(0..4)],
        };
        ops.push(op);
    }
    while ops.len() < n_ops {
        let code = rng.gen_range(0..7);
        let dst = rng.gen_range(0..regs);
        let a = rng.gen_range(0..regs);
        let b = rng.gen_range(0..regs);
        let op = match code {
            OP_CONST => [OP_CONST, dst, 0, 0, rng.gen_range(0..consts as u32)],
            OP_BAND => [
                OP_BAND,
                dst,
                rng.gen_range(0..rotations.len() as u32),
                0,
                rng.gen_range(0..bands as u32),
            ],
            OP_LOCAL => [OP_LOCAL, dst, 0, 0, rng.gen_range(0..4)],
            OP_NEG => [OP_NEG, dst, a, 0, 0],
            c => [c, dst, a, b, 0],
        };
        ops.push(op);
    }
    let out = rng.gen_range(0..regs);
    Program {
        ops,
        rotations,
        consts: consts_v,
        regs,
        out,
    }
}

/// The program over the window on the CPU: `pnp_prover::window::eval_window`'s
/// semantics, spelled again.
fn cpu(
    p: &Program,
    bands: &[Vec<Fq>],
    locals: &[Vec<Fq>; 4],
    base: usize,
    n: usize,
    start: usize,
    rows: usize,
) -> Vec<Fq> {
    let mask = n - 1;
    let mut out = vec![Fq::ZERO; rows];
    let mut regs = vec![Fq::ZERO; p.regs as usize];
    for (i, o) in out.iter_mut().enumerate() {
        let t = start + i;
        let offs: Vec<usize> = p
            .rotations
            .iter()
            .map(|r| {
                ((t as i64 + *r as i64).rem_euclid(n as i64) as usize).wrapping_sub(base) & mask
            })
            .collect();
        for op in &p.ops {
            let [code, dst, a, b, c] = *op;
            let v = match code {
                OP_CONST => p.consts[c as usize],
                OP_BAND => bands[c as usize][offs[a as usize]],
                OP_LOCAL => locals[c as usize][i],
                OP_NEG => -regs[a as usize],
                OP_ADD => regs[a as usize] + regs[b as usize],
                OP_SUB => regs[a as usize] - regs[b as usize],
                _ => regs[a as usize] * regs[b as usize],
            };
            regs[dst as usize] = v;
        }
        *o = regs[p.out as usize];
    }
    out
}

// Each argument is an independent input; a parameter struct would change the signature.
#[allow(clippy::too_many_arguments)]
fn check(
    b: &WebgpuBackend,
    rng: &mut impl Rng,
    label: &str,
    n_ops: usize,
    regs: u32,
    n_bands: usize,
    rotations: Vec<i32>,
    log_n: u32,
    rows: usize,
    start: usize,
) {
    let n = 1usize << log_n;
    let reach = rotations
        .iter()
        .map(|r| r.unsigned_abs() as usize)
        .max()
        .unwrap_or(0);
    let band_rows = rows + 2 * reach;
    let base = (start + n - reach % n) % n;
    let p = program(rng, n_ops, regs, n_bands, rotations, 5);
    let bands: Vec<Vec<Fq>> = (0..n_bands)
        .map(|_| (0..band_rows).map(|_| Fq::random(&mut *rng)).collect())
        .collect();
    let locals: [Vec<Fq>; 4] =
        std::array::from_fn(|_| (0..rows).map(|_| Fq::random(&mut *rng)).collect());
    let expect = cpu(&p, &bands, &locals, base, n, start, rows);
    let shape = WindowShape {
        ops: p.ops.len(),
        consts: p.consts.len(),
        rotations: p.rotations.len(),
        bands: n_bands,
        band_rows,
        rows,
        base: base as u32,
        start: start as u32,
        mask: (n - 1) as u32,
        regs: p.regs,
        out_reg: p.out,
    };
    let band_words: Vec<u32> = bands.iter().flat_map(|b| words(b)).collect();
    let local_words: Vec<u32> = locals.iter().flat_map(|l| words(l)).collect();
    let got = b
        .window_words(
            &shape,
            &p.words(),
            &words(&p.consts),
            &band_words,
            &local_words,
        )
        .unwrap_or_else(|e| {
            panic!(
                "{label}: {e}; uncaptured: {:?}",
                pnp_webgpu::last_uncaptured_error()
            )
        });
    assert_eq!(got.len(), rows * 8, "{label}: result length");
    let got = elements(&got);
    let first_diff = expect.iter().zip(got.iter()).position(|(x, y)| x != y);
    assert!(
        first_diff.is_none(),
        "{label}: row {} differs from the CPU interpretation",
        first_diff.unwrap()
    );
}

#[test]
fn the_device_window_equals_the_cpu_interpretation() {
    let Some(b) = backend() else { return };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x3a);
    // Small shapes, every op, a wrapped window at the end of the column.
    check(
        &b,
        &mut rng,
        "small",
        64,
        8,
        3,
        vec![0, 1, -1, -7],
        10,
        300,
        1024 - 100,
    );
    // The deployed circuits' shape: zswap's 1 034 ops over 80 registers and
    // 72 bands, a window of 2^12 rows.
    check(
        &b,
        &mut rng,
        "zswap-shaped",
        1034,
        80,
        72,
        vec![0, 1, -1, -7],
        16,
        1 << 12,
        1 << 12,
    );
    // The kernel's register file, full.
    check(
        &b,
        &mut rng,
        "full-file",
        300,
        pnp_webgpu::window::WINDOW_REGS,
        4,
        vec![0, 2],
        12,
        777,
        0,
    );
    // A window of one row.
    check(&b, &mut rng, "one-row", 16, 4, 2, vec![0, -1], 8, 1, 255);
}

/// Two pieces in flight (`window_submit_async` ×2, then the finishes in
/// order) give the rows the one-shot call gives, a third submit before a
/// finish is refused, and the slots come back after the finishes.
#[test]
fn two_pieces_in_flight_equal_two_windows() {
    let Some(b) = backend() else { return };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x3b);
    let (log_n, rows, n_bands) = (12u32, 1000usize, 5usize);
    let n = 1usize << log_n;
    let rotations = vec![0, 1, -1, -3];
    let reach = 3usize;
    let band_rows = rows + 2 * reach;
    let p = program(&mut rng, 200, 24, n_bands, rotations, 5);
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    let pieces: Vec<(WindowShape, Vec<u32>, Vec<u32>, Vec<Fq>)> = (0..3)
        .map(|i| {
            let start = (i * rows) % n;
            let base = (start + n - reach % n) % n;
            let bands: Vec<Vec<Fq>> = (0..n_bands)
                .map(|_| (0..band_rows).map(|_| Fq::random(&mut rng)).collect())
                .collect();
            let locals: [Vec<Fq>; 4] =
                std::array::from_fn(|_| (0..rows).map(|_| Fq::random(&mut rng)).collect());
            let expect = cpu(&p, &bands, &locals, base, n, start, rows);
            let shape = WindowShape {
                ops: p.ops.len(),
                consts: p.consts.len(),
                rotations: p.rotations.len(),
                bands: n_bands,
                band_rows,
                rows,
                base: base as u32,
                start: start as u32,
                mask: (n - 1) as u32,
                regs: p.regs,
                out_reg: p.out,
            };
            (
                shape,
                bands.iter().flat_map(|b| words(b)).collect(),
                locals.iter().flat_map(|l| words(l)).collect(),
                expect,
            )
        })
        .collect();
    let (pw, cw) = (p.words(), words(&p.consts));
    pollster::block_on(async {
        let submit = |i: usize| {
            let (shape, bw, lw, _) = &pieces[i];
            b.window_submit_async(
                shape,
                &pw,
                &cw,
                |v| v.copy_from_slice(pnp_webgpu::gpu::bytes_of_u32(bw)),
                |v| v.copy_from_slice(pnp_webgpu::gpu::bytes_of_u32(lw)),
            )
        };
        let t0 = submit(0).await.expect("first piece submits");
        let t1 = submit(1)
            .await
            .expect("second piece submits while the first is in flight");
        let third = submit(2).await;
        assert!(
            third.is_err(),
            "a third piece with two in flight is refused"
        );
        for (t, i) in [(t0, 0usize), (t1, 1)] {
            let mut got = Vec::new();
            b.window_finish_async(t, |src| got = pnp_webgpu::gpu::u32_of_bytes(src))
                .await
                .unwrap_or_else(|e| panic!("piece {i}: {e}"));
            assert_eq!(
                elements(&got),
                pieces[i].3,
                "piece {i} in flight equals its CPU interpretation"
            );
        }
        let t2 = submit(2)
            .await
            .expect("the slots come back after the finishes");
        let mut got = Vec::new();
        b.window_finish_async(t2, |src| got = pnp_webgpu::gpu::u32_of_bytes(src))
            .await
            .expect("third piece");
        assert_eq!(elements(&got), pieces[2].3);
    });
}

#[test]
fn a_program_past_the_register_file_is_refused() {
    let Some(b) = backend() else { return };
    let shape = WindowShape {
        ops: 1,
        consts: 1,
        rotations: 1,
        bands: 1,
        band_rows: 4,
        rows: 4,
        base: 0,
        start: 0,
        mask: 15,
        regs: pnp_webgpu::window::WINDOW_REGS + 1,
        out_reg: 0,
    };
    assert!(!b.window_fits(&shape));
    let ok = WindowShape { regs: 1, ..shape };
    assert!(b.window_fits(&ok));
}

/// The time of a zswap-shaped window at the paged sizes, for the trace.
#[test]
#[ignore = "timing; run with --ignored on a quiet box"]
fn time_a_zswap_shaped_window() {
    let Some(b) = backend() else { return };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x3b);
    for log_rows in [12u32, 14, 15, 16] {
        let rows = 1usize << log_rows;
        let reach = 7;
        let band_rows = rows + 2 * reach;
        let p = program(&mut rng, 1034, 80, 72, vec![0, 1, -1, -7], 87);
        let bands: Vec<Fq> = (0..72 * band_rows).map(|_| Fq::random(&mut rng)).collect();
        let locals: Vec<Fq> = (0..4 * rows).map(|_| Fq::random(&mut rng)).collect();
        let shape = WindowShape {
            ops: 1034,
            consts: 87,
            rotations: 4,
            bands: 72,
            band_rows,
            rows,
            base: (1 << 20) - reach as u32,
            start: 1 << 20,
            mask: (1u32 << 22) - 1,
            regs: 80,
            out_reg: p.out,
        };
        let (bw, lw, pw, cw) = (words(&bands), words(&locals), p.words(), words(&p.consts));
        let t0 = std::time::Instant::now();
        b.window_words(&shape, &pw, &cw, &bw, &lw).unwrap();
        let first_ms = t0.elapsed().as_secs_f64() * 1e3;
        let mut ms = Vec::new();
        for _ in 0..5 {
            let t0 = std::time::Instant::now();
            b.window_words(&shape, &pw, &cw, &bw, &lw).unwrap();
            ms.push(t0.elapsed().as_secs_f64() * 1e3);
        }
        ms.sort_by(|a, b| a.total_cmp(b));
        let mean = ms.iter().sum::<f64>() / ms.len() as f64;
        println!(
            "rows 2^{log_rows}: {:.1} MiB of bands; {mean:.1} ms mean, {:.1} median, {:.1}..{:.1}; first call {first_ms:.1} ms",
            (72 * band_rows * 32) as f64 / 1048576.0,
            ms[2],
            ms[0],
            ms[4]
        );
    }
}

/// `trim_async` lets go of the transform's and the window's device buffers
/// with the MSM's — everything the backend holds between requests — except
/// a window with a piece in flight, whose buffers the device still uses:
/// that one is left, and goes at the next trim. What was freed is built
/// again by the next request, which answers as before.
#[test]
fn trim_frees_the_transform_and_the_window_unless_a_piece_is_in_flight() {
    let Some(b) = backend() else { return };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x3c);
    let (log_n, rows, n_bands) = (10u32, 300usize, 3usize);
    let n = 1usize << log_n;
    let rotations = vec![0, 1, -1, -7];
    let reach = 7usize;
    let band_rows = rows + 2 * reach;
    let p = program(&mut rng, 64, 8, n_bands, rotations, 3);
    let (start, base) = (0usize, (n - reach) % n);
    let bands: Vec<Vec<Fq>> = (0..n_bands)
        .map(|_| (0..band_rows).map(|_| Fq::random(&mut rng)).collect())
        .collect();
    let locals: [Vec<Fq>; 4] =
        std::array::from_fn(|_| (0..rows).map(|_| Fq::random(&mut rng)).collect());
    let expect = cpu(&p, &bands, &locals, base, n, start, rows);
    let shape = WindowShape {
        ops: p.ops.len(),
        consts: p.consts.len(),
        rotations: p.rotations.len(),
        bands: n_bands,
        band_rows,
        rows,
        base: base as u32,
        start: start as u32,
        mask: (n - 1) as u32,
        regs: p.regs,
        out_reg: p.out,
    };
    let (pw, cw) = (p.words(), words(&p.consts));
    let (bw, lw): (Vec<u32>, Vec<u32>) = (
        bands.iter().flat_map(|b| words(b)).collect(),
        locals.iter().flat_map(|l| words(l)).collect(),
    );
    let window = || {
        elements(
            &b.window_words(&shape, &pw, &cw, &bw, &lw)
                .expect("the window"),
        )
    };
    // A transform of 2^10 elements.
    let omega = Fq::ROOT_OF_UNITY.pow_vartime([1u64 << (Fq::S - log_n)]);
    let data: Vec<Fq> = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let transform = || {
        b.ntt_words(&words(&data), &words(&[omega]).try_into().unwrap(), None)
            .expect("the transform")
    };

    assert_eq!(window(), expect);
    let transformed = transform();
    assert!(
        b.ntt_resident_bytes() > 0 && b.window_resident_bytes() > 0,
        "both hold buffers after a request"
    );
    pollster::block_on(b.trim_async());
    assert_eq!(
        (
            b.device_bytes(),
            b.ntt_resident_bytes(),
            b.window_resident_bytes()
        ),
        (0, 0, 0),
        "a trim leaves no buffer"
    );
    assert_eq!(window(), expect, "the window after a trim");
    assert_eq!(transform(), transformed, "the transform after a trim");

    // A piece in flight keeps the window's buffers through a trim.
    pollster::block_on(async {
        let t = b
            .window_submit_async(
                &shape,
                &pw,
                &cw,
                |v| v.copy_from_slice(pnp_webgpu::gpu::bytes_of_u32(&bw)),
                |v| v.copy_from_slice(pnp_webgpu::gpu::bytes_of_u32(&lw)),
            )
            .await
            .expect("a piece submits");
        b.trim_async().await;
        assert_eq!(b.ntt_resident_bytes(), 0, "the transform's go");
        assert!(
            b.window_resident_bytes() > 0,
            "the window's stay while its piece is in flight"
        );
        let mut got = Vec::new();
        b.window_finish_async(t, |src| got = pnp_webgpu::gpu::u32_of_bytes(src))
            .await
            .expect("the piece in flight finishes after the trim");
        assert_eq!(elements(&got), expect);
        b.trim_async().await;
        assert_eq!(b.window_resident_bytes(), 0, "and go at the next trim");
    });
}
