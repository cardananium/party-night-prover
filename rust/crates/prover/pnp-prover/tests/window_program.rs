//! The numerator row as a program (`pnp_prover::window`) against the row
//! loop it compiles (`numerator_class_window`), on the deployed circuits
//! over random bands: whole columns and a wrapped window, every rotation
//! of every row in range inside it. The same elements, or the device
//! would write a different proof.

use ff::Field;
use pnp_prover::core::{bands, Band, ClassBands, ClassRow, NumeratorPlans};
use pnp_prover::window::{beta_terms, eval_window, WindowProgram};
use rand::rngs::StdRng;
use rand::SeedableRng;

type F = midnight_curves_v1::Fq;

#[allow(clippy::too_many_arguments)]
fn native_check(
    prog: &WindowProgram<F>,
    flat: &[&[F]],
    locals: [&[F]; 4],
    base: usize,
    n: usize,
    start: usize,
    expected: &[F],
) {
    #[cfg(target_vendor = "apple")]
    if std::env::var("PNP_NATIVE_WINDOW_TEST").as_deref() == Ok("metal") {
        static GPU: std::sync::OnceLock<pnp_metal::sorted::SortedBackend> =
            std::sync::OnceLock::new();
        let b = GPU.get_or_init(|| {
            std::env::set_var("PNP_NATIVE_WINDOW", "force");
            let b = pnp_metal::sorted::SortedBackend::with_config(4, true).expect("real Metal GPU");
            b.set_memory_budget(512 << 20);
            b
        });
        let band_ptrs: Vec<_> = flat
            .iter()
            .map(|b| (b.as_ptr().cast::<u8>(), b.len()))
            .collect();
        let mut actual = vec![F::ZERO; expected.len()];
        let call = pnp_prover::window::WindowCall {
            ops: &prog.ops,
            consts: prog.consts.as_ptr().cast(),
            consts_len: prog.consts.len(),
            rotations: &prog.rotations,
            regs: prog.regs,
            out_reg: prog.out,
            bands: &band_ptrs,
            locals: locals.map(|l| l.as_ptr().cast()),
            base,
            n,
            start,
            rows: actual.len(),
            out: actual.as_mut_ptr().cast(),
        };
        assert!(b.try_window(&call), "native Metal window declined");
        assert_eq!(
            actual, expected,
            "native Metal numerator differs from row loop"
        );
        assert_eq!(b.window_stats().failures, 0);
    }
    let _ = (prog, flat, locals, base, n, start, expected);
}

fn deployed(loc: &'static str) -> Option<pnp_ir::Circuit<F>> {
    use midnight_proofs_v1::utils::SerdeFormat;
    use midnight_serialize::{Deserializable, Serializable};
    use midnight_transient_crypto::proofs::{KeyLocation, ProverKey, Resolver, Zkir};
    use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
    use midnight_zkir::IrSource;
    use std::borrow::Cow;
    use std::io::Read;
    let r = pnp_zk_params::CacheResolver::default();
    let Some(m) = pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc)))).expect("io")
    else {
        if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
            eprintln!("{loc}: not in the zk-params cache; skipped by PNP_ALLOW_NO_ARTEFACTS");
            return None;
        }
        panic!("{loc}: not in {}", pnp_zk_params::cache_dir().display());
    };
    let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source)).unwrap();
    let pk_wrapper: ProverKey<IrSource> =
        IrSource::load_prover_key_from_tagged(std::io::Cursor::new(&m.prover_key)).unwrap();
    let mut framed = Vec::new();
    Serializable::serialize(&pk_wrapper, &mut framed).unwrap();
    let gz = <Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0).unwrap();
    let mut payload = Vec::new();
    flate2::read::GzDecoder::new(&gz[..])
        .read_to_end(&mut payload)
        .unwrap();
    let mut cursor = &payload[2..];
    let _rel = <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();
    let key = pnp_keygen::v1::read_pk::<_, MidnightCircuit<'static, IrSource>>(
        &mut cursor,
        SerdeFormat::RawBytesUnchecked,
        ir.used_chips(),
    )
    .unwrap();
    Some(key.circuit)
}

fn column(rng: &mut StdRng, n: usize) -> Vec<F> {
    (0..n).map(|_| F::random(&mut *rng)).collect()
}

/// The nine sets' sizes for the circuit, in the row loop's order.
fn set_counts(cs: &pnp_ir::Circuit<F>) -> [usize; 9] {
    let chunk_len = cs.degree - 2;
    let n_perm = cs.permutation_columns.len();
    let n_products = cs.permutation_columns.chunks(chunk_len).count();
    [
        cs.num_fixed,
        cs.num_advice,
        cs.num_instance,
        n_perm,
        n_products,
        cs.lookups.len(),
        cs.lookups.len(),
        cs.lookups.len(),
        cs.trashcans.len(),
    ]
}

fn check(loc: &'static str) {
    let Some(cs) = deployed(loc) else { return };
    let mut rng = StdRng::seed_from_u64(0x771d ^ loc.len() as u64);
    let k = 10;
    let n = 1usize << k;
    let plans = NumeratorPlans::compile(&cs);
    let reach = plans.reach(cs.blinding_factors);
    let counts = set_counts(&cs);
    let n_bands: usize = counts.iter().sum();
    let cols: Vec<Vec<F>> = (0..n_bands).map(|_| column(&mut rng, n)).collect();
    let challenges: Vec<F> = (0..cs.num_challenges)
        .map(|_| F::random(&mut rng))
        .collect();
    // Any generators do: the row loop and the program only multiply by them.
    let omega = F::random(&mut rng);
    let extended_omega = F::random(&mut rng);
    let row = ClassRow {
        circuit: &cs,
        challenges: &challenges,
        y: F::random(&mut rng),
        beta: F::random(&mut rng),
        gamma: F::random(&mut rng),
        theta: F::random(&mut rng),
        trash_challenge: F::random(&mut rng),
        omega,
        extended_omega,
        g_coset: <F as ff::WithSmallOrderMulGroup<3>>::ZETA,
        n,
    };
    let prog = WindowProgram::compile(&row, &plans, &counts);
    println!(
        "{loc}: ops {} (muls {}), consts {}, rotations {:?}, regs {}, bands {}",
        prog.ops.len(),
        prog.muls(),
        prog.consts.len(),
        prog.rotations,
        prog.regs,
        prog.bands
    );
    assert_eq!(prog.bands, n_bands);
    let s = 2usize;
    let omega_s = extended_omega.pow_vartime([s as u64]);

    // Whole columns, the whole domain.
    let sel: Vec<Vec<F>> = (0..3).map(|_| column(&mut rng, n)).collect();
    let mut expect = vec![F::ZERO; n];
    {
        let all = bands(&cols);
        let mut it = all.iter().copied();
        let mut sets: [Vec<Band<'_, F>>; 9] = Default::default();
        for (set, &count) in sets.iter_mut().zip(counts.iter()) {
            set.extend(it.by_ref().take(count));
        }
        let [fixed, advice, instance, perm, products, lk_product, lk_input, lk_table, trash] = sets;
        let w = ClassBands {
            fixed,
            advice,
            instance,
            perm,
            products,
            lk_product,
            lk_input,
            lk_table,
            trash,
        };
        pnp_prover::core::numerator_class_window(
            &row,
            &plans,
            s,
            &w,
            [&sel[0], &sel[1], &sel[2]],
            0,
            &mut expect,
        );
    }
    let mut bt = vec![F::ZERO; n];
    beta_terms(omega, omega_s, 0, &mut bt);
    let flat: Vec<&[F]> = cols.iter().map(|c| &c[..]).collect();
    let mut got = vec![F::ZERO; n];
    eval_window(
        &prog,
        &flat,
        [&sel[0], &sel[1], &sel[2], &bt],
        0,
        n,
        0,
        &mut got,
    );
    assert_eq!(
        got, expect,
        "{loc}: the program's rows differ from the row loop's over whole columns"
    );
    native_check(
        &prog,
        &flat,
        [&sel[0], &sel[1], &sel[2], &bt],
        0,
        n,
        0,
        &expect,
    );

    // A wrapped window: rows `start .. start + len` from bands of `len + 2·reach`
    // rows at base `start − reach (mod n)`, the window straddling the end.
    let len = 300;
    let start = n - 100;
    let base = (start + n - reach % n) % n;
    let rows = len + 2 * reach;
    let windows: Vec<Vec<F>> = cols
        .iter()
        .map(|c| (0..rows).map(|i| c[(base + i) & (n - 1)]).collect())
        .collect();
    let flat: Vec<&[F]> = windows.iter().map(|c| &c[..]).collect();
    let sel_w: Vec<Vec<F>> = (0..3).map(|_| column(&mut rng, len)).collect();
    let mut expect_w = vec![F::ZERO; len];
    {
        let all: Vec<Band<'_, F>> = windows.iter().map(|w| Band::window(w, base, n)).collect();
        let mut it = all.iter().copied();
        let mut sets: [Vec<Band<'_, F>>; 9] = Default::default();
        for (set, &count) in sets.iter_mut().zip(counts.iter()) {
            set.extend(it.by_ref().take(count));
        }
        let [fixed, advice, instance, perm, products, lk_product, lk_input, lk_table, trash] = sets;
        let w = ClassBands {
            fixed,
            advice,
            instance,
            perm,
            products,
            lk_product,
            lk_input,
            lk_table,
            trash,
        };
        pnp_prover::core::numerator_class_window(
            &row,
            &plans,
            s,
            &w,
            [&sel_w[0], &sel_w[1], &sel_w[2]],
            start,
            &mut expect_w,
        );
    }
    let mut bt = vec![F::ZERO; len];
    beta_terms(omega, omega_s, start, &mut bt);
    let mut got_w = vec![F::ZERO; len];
    eval_window(
        &prog,
        &flat,
        [&sel_w[0], &sel_w[1], &sel_w[2], &bt],
        base,
        n,
        start,
        &mut got_w,
    );
    assert_eq!(
        got_w, expect_w,
        "{loc}: the program's rows differ from the row loop's over a wrapped window"
    );
    native_check(
        &prog,
        &flat,
        [&sel_w[0], &sel_w[1], &sel_w[2], &bt],
        base,
        n,
        start,
        &expect_w,
    );
    // The window's rows are the whole domain's rows at those positions only
    // where the selectors agree; the band reads are the same rows either way.
    let _ = &expect;
}

#[test]
fn the_window_program_is_the_row_loop_on_the_deployed_circuits() {
    for loc in [
        "midnight/zswap/spend",
        "midnight/zswap/output",
        "midnight/dust/spend",
    ] {
        check(loc);
    }
}
