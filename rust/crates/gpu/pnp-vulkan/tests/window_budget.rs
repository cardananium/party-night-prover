//! The native window against the device's memory budget: a window whose
//! packed inputs are over half the GPU memory budget and under it runs on the
//! device — its buffers are sized by the mebibyte, where a power of two
//! doubled them past the GPU memory budget (a window of 32 768 rows of a deployed
//! circuit: 73 MiB of inputs under the React Native package's 128 MiB,
//! refused when sized by powers of two) — and a window the GPU memory budget has no room for
//! is refused without costing the device the windows it has room for.
//!
//! Its own file: the windows here are forced (`PNP_NATIVE_WINDOW=force`), a
//! word the process's other tests would read.
use ff::Field;
use midnight_curves::Fq;
use pnp_domain::window::*;
use pnp_vulkan::window_common as common;
use rand::SeedableRng;

const ROWS: usize = 8192;

/// A window of `ROWS` rows over the first `bands` columns on `b`: the sum
/// of the columns, each times the one before, less a local — every band is
/// read, so every band is packed. `(taken, right)`: whether the device
/// took it, and whether the caller's rows are what they should be — the
/// reference's where it did, untouched where it did not.
fn window_on(
    b: &pnp_vulkan::VulkanBackend,
    bands: usize,
    columns: &[Vec<Fq>],
    locals: &[Vec<Fq>],
    consts: &[Fq],
) -> (bool, bool) {
    let rotations = [0];
    let mut ops = vec![WOp {
        code: OP_BAND,
        dst: 0,
        a: 0,
        b: 0,
        c: 0,
    }];
    for i in 1..bands {
        ops.push(WOp {
            code: OP_BAND,
            dst: 1,
            a: 0,
            b: 0,
            c: i as u32,
        });
        ops.push(WOp {
            code: if i % 2 == 0 { OP_ADD } else { OP_MUL },
            dst: 0,
            a: 0,
            b: 1,
            c: 0,
        });
    }
    ops.push(WOp {
        code: OP_LOCAL,
        dst: 1,
        a: 0,
        b: 0,
        c: 2,
    });
    ops.push(WOp {
        code: OP_SUB,
        dst: 0,
        a: 0,
        b: 1,
        c: 0,
    });
    let ptrs: Vec<(*const u8, usize)> = columns[..bands]
        .iter()
        .map(|c| (c.as_ptr().cast(), c.len()))
        .collect();
    let mut actual = vec![Fq::ONE; ROWS];
    let call = WindowCall {
        ops: &ops,
        consts: consts.as_ptr().cast(),
        consts_len: consts.len(),
        rotations: &rotations,
        regs: 2,
        out_reg: 0,
        bands: &ptrs,
        locals: std::array::from_fn(|i| locals[i].as_ptr().cast()),
        base: 0,
        n: ROWS,
        start: 0,
        rows: ROWS,
        out: actual.as_mut_ptr().cast(),
    };
    let input = unsafe { common::Inputs::parse(&call).unwrap() };
    assert_eq!(input.elements, consts.len() + (LOCALS + bands) * ROWS);
    let mut expected = vec![Fq::ZERO; ROWS];
    input.reference(&mut expected);
    let took = b.try_window(&call);
    (
        took,
        actual == if took { expected } else { vec![Fq::ONE; ROWS] },
    )
}

#[test]
fn a_window_over_half_the_gpu_memory_budget_fits_and_a_refusal_keeps_the_device() {
    for (k, v, _) in pnp_vulkan::recommended_env() {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
    std::env::set_var("PNP_NATIVE_WINDOW", "force");
    const MIB: u64 = 1 << 20;
    let b = pnp_vulkan::VulkanBackend::with_config(pnp_vulkan::Config {
        budget_ms: 0,
        ..Default::default()
    })
    .expect("real Vulkan GPU");
    b.set_memory_budget(pnp_vulkan::MemoryBudget {
        device_bytes: Some(8 * MIB),
        ..Default::default()
    })
    .unwrap();
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x77696e64);
    let columns: Vec<Vec<Fq>> = (0..26)
        .map(|_| (0..ROWS).map(|_| Fq::random(&mut rng)).collect())
        .collect();
    let locals: Vec<Vec<Fq>> = (0..LOCALS)
        .map(|_| (0..ROWS).map(|_| Fq::random(&mut rng)).collect())
        .collect();
    let consts = [Fq::random(&mut rng)];
    let run = |bands: usize| window_on(&b, bands, &columns, &locals, &consts);
    // Twenty bands and the four locals: 6.0 MiB of packed inputs — 8 MiB
    // as a power of two, the whole GPU memory budget before the output's quarter
    // of a megabyte; 7 MiB by the mebibyte.
    assert_eq!(
        run(20),
        (true, true),
        "6 MiB of inputs under a GPU memory budget of 8"
    );
    assert_eq!(b.window_stats().failures, 0);
    // Twenty-six: 7.5 MiB of inputs, which the policy's own sum lets
    // through (7.75 MiB with the output) and the allocation — 8 MiB and the
    // output — does not fit: refused, the caller's rows untouched.
    assert_eq!(
        run(26),
        (false, true),
        "7.5 MiB of inputs do not fit 8 with the output"
    );
    assert_eq!(
        b.window_stats().failures,
        1,
        "refused by the device's allocation, not declined before it"
    );
    // The device still has the window it has room for.
    assert_eq!(
        run(20),
        (true, true),
        "a refusal of one shape is not the device's end"
    );
    assert_eq!(run(4), (true, true));
    assert_eq!(b.window_stats().failures, 1);
    // With room for it, the larger one runs too.
    b.set_memory_budget(pnp_vulkan::MemoryBudget {
        device_bytes: Some(16 * MIB),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(run(26), (true, true));
    assert_eq!(b.window_stats().failures, 1);
}
