//! The numerator window against a device: exact results on rotated, aliased
//! and wrapping programs, refusal under a memory cap, and refusal of
//! programs that are not valid.

use crate::window::Inputs;
use ff::Field;
use midnight_curves::Fq;
use pnp_domain::window::*;
use rand::SeedableRng;

/// Runs window programs through a backend and holds each result to the exact
/// CPU interpreter ([`Inputs::reference`]).
///
/// `run` offers a call to the backend and returns whether the device took it
/// (writing the call's output); `cap` sets the backend's memory budget in
/// bytes. The program mixes all seven operations at the register pressure of
/// the deployed circuits (81 live registers, destinations aliasing both
/// operands) over three geometries, one of which crosses the end of the
/// domain. Besides the exact result it asserts that a GPU memory budget too small
/// for the call is refused with the output untouched, and that an
/// out-of-range register or constant is refused.
///
/// Forces `PNP_NATIVE_WINDOW=force` for the process, so a test binary that
/// calls this should run nothing that depends on the probe.
pub fn exercise_window(run: impl Fn(&WindowCall<'_>) -> bool, cap: impl Fn(u64)) {
    std::env::set_var("PNP_NATIVE_WINDOW", "force");
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x67617465);
    let n = 1024;
    let columns: Vec<Vec<_>> = (0..2)
        .map(|_| (0..n).map(|_| Fq::random(&mut rng)).collect())
        .collect();
    let consts = [Fq::random(&mut rng), -Fq::ONE];
    let rotations = [0, -7, 1];
    let mut ops = vec![
        WOp {
            code: OP_BAND,
            dst: 0,
            a: 1,
            b: 0,
            c: 0,
        },
        WOp {
            code: OP_LOCAL,
            dst: 1,
            a: 0,
            b: 0,
            c: 0,
        },
        WOp {
            code: OP_MUL,
            dst: 0,
            a: 0,
            b: 1,
            c: 0,
        },
        WOp {
            code: OP_CONST,
            dst: 2,
            a: 0,
            b: 0,
            c: 0,
        },
        WOp {
            code: OP_ADD,
            dst: 0,
            a: 0,
            b: 2,
            c: 0,
        },
        WOp {
            code: OP_BAND,
            dst: 1,
            a: 2,
            b: 0,
            c: 1,
        },
        WOp {
            code: OP_SUB,
            dst: 1,
            a: 1,
            b: 0,
            c: 0,
        },
        WOp {
            code: OP_NEG,
            dst: 2,
            a: 1,
            b: 0,
            c: 0,
        },
        WOp {
            code: OP_MUL,
            dst: 0,
            a: 2,
            b: 1,
            c: 0,
        },
        WOp {
            code: OP_LOCAL,
            dst: 2,
            a: 0,
            b: 0,
            c: 3,
        },
        WOp {
            code: OP_ADD,
            dst: 0,
            a: 0,
            b: 2,
            c: 0,
        },
    ];
    // Exercise the private register file at deployed-circuit pressure, not
    // only the three-register arithmetic above. All 81 registers are live
    // before the mixing sequence, with destinations aliasing both operands.
    for dst in 3..81 {
        ops.push(WOp {
            code: OP_LOCAL,
            dst,
            a: 0,
            b: 0,
            c: (dst % 4) as u32,
        });
    }
    for i in 0..600 {
        ops.push(WOp {
            code: [OP_ADD, OP_SUB, OP_MUL, OP_NEG][i % 4],
            dst: ((i * 19) % 81) as u16,
            a: ((i * 7) % 81) as u16,
            b: ((i * 13 + 3) % 81) as u16,
            c: 0,
        });
    }
    for (base, start, rows, band_rows) in [(0, 0, n, n), (892, 900, 300, 316), (0, 8, 1, 32)] {
        let bands: Vec<Vec<_>> = columns
            .iter()
            .map(|c| (0..band_rows).map(|i| c[(base + i) & (n - 1)]).collect())
            .collect();
        let ptrs: Vec<_> = bands.iter().map(|b| (b.as_ptr().cast(), b.len())).collect();
        let locals: Vec<Vec<_>> = (0..LOCALS)
            .map(|_| (0..rows).map(|_| Fq::random(&mut rng)).collect())
            .collect();
        let mut actual = vec![Fq::ONE; rows];
        let mut call = WindowCall {
            ops: &ops,
            consts: consts.as_ptr().cast(),
            consts_len: consts.len(),
            rotations: &rotations,
            regs: 81,
            out_reg: 0,
            bands: &ptrs,
            locals: std::array::from_fn(|i| locals[i].as_ptr().cast()),
            base,
            n,
            start,
            rows,
            out: actual.as_mut_ptr().cast(),
        };
        let mut expected = vec![Fq::ZERO; rows];
        unsafe { Inputs::parse(&call).unwrap() }.reference(&mut expected);
        cap(512 << 20);
        assert!(run(&call));
        assert_eq!(actual, expected, "window start={start}, rows={rows}");
        actual.fill(Fq::ONE);
        cap(128);
        assert!(!run(&call), "accepted an insufficient memory cap");
        assert_eq!(actual, vec![Fq::ONE; rows]);
        cap(512 << 20);
        call.regs = 2;
        assert!(!run(&call), "accepted an out-of-range register");
        call.regs = 81;
        call.consts_len = 0;
        assert!(!run(&call), "accepted an out-of-range constant");
        assert_eq!(actual, vec![Fq::ONE; rows]);
    }
}
