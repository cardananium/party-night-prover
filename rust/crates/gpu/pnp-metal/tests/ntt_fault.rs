#![cfg(all(target_vendor = "apple", feature = "fault-injection"))]
use ff::{Field, PrimeField};
use midnight_curves::Fq;
use pnp_metal::sorted::SortedBackend;

#[test]
fn failed_ntt_never_changes_cpu_input_and_retires_after_two_faults() {
    std::env::set_var("PNP_NATIVE_NTT", "force");
    std::env::set_var("PNP_METAL_FAULT", "report");
    std::env::set_var("PNP_HOST_BUDGET_MIB", "4096");
    for asynchronous in [false, true] {
        let b = match SortedBackend::with_config(4, true) {
            Ok(b) => b,
            Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
                eprintln!("SKIPPING (PNP_ALLOW_NO_GPU): {e}");
                return;
            }
            Err(e) => panic!("actual Metal device required: {e}"),
        };
        let k = 13;
        let mut w = Fq::ROOT_OF_UNITY;
        for _ in k..Fq::S {
            w = w.square();
        }
        let input: Vec<_> = (0..1usize << k).map(|n| Fq::from(n as u64)).collect();
        for _ in 0..3 {
            let mut actual = input.clone();
            if asynchronous {
                if let Some(ticket) = b.begin_ntt(&actual, k, w, Some([Fq::from(3), Fq::from(7)])) {
                    assert!(!b.land_ntt(ticket, &mut actual));
                } else {
                    assert!(b.is_dead());
                }
            } else {
                assert!(!b.try_ntt(&mut actual, k, w, Some([Fq::from(3), Fq::from(7)])));
            }
            assert_eq!(
                actual, input,
                "faulted NTT leaked its output into CPU input"
            );
        }
        assert!(b.is_dead());
        assert_eq!(b.call_counts().2, 2);
        assert_eq!(b.ntt_stats().calls, 0);
        assert_eq!(b.ntt_stats().failures, 2);
    }
}

#[test]
fn failed_window_never_changes_output_and_retires_after_two_faults() {
    use pnp_domain::window::*;
    std::env::set_var("PNP_NATIVE_WINDOW", "force");
    std::env::set_var("PNP_METAL_FAULT", "report");
    let b = SortedBackend::with_config(4, true).expect("real Metal GPU");
    b.set_memory_budget(128 << 20);
    let ops = [WOp {
        code: OP_CONST,
        dst: 0,
        a: 0,
        b: 0,
        c: 0,
    }];
    let consts = [Fq::ONE];
    let locals = vec![Fq::ONE; 1024];
    let mut out = vec![-Fq::ONE; 1024];
    let call = WindowCall {
        ops: &ops,
        consts: consts.as_ptr().cast(),
        consts_len: 1,
        rotations: &[],
        regs: 1,
        out_reg: 0,
        bands: &[],
        locals: [locals.as_ptr().cast(); LOCALS],
        base: 0,
        n: 1024,
        start: 0,
        rows: 1024,
        out: out.as_mut_ptr().cast(),
    };
    for _ in 0..3 {
        assert!(!b.try_window(&call));
        assert_eq!(out, vec![-Fq::ONE; 1024]);
    }
    assert!(b.is_dead());
    assert_eq!(b.window_stats().calls, 0);
    assert_eq!(b.window_stats().failures, 2);
}
