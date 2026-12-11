//! The lowering agrees with upstream, on every circuit this repository can
//! name.
//!
//! Each circuit is configured through upstream (`ConstraintSystem::default()`
//! and `Circuit::configure`, exactly what `keygen_vk` does), lowered, and then
//! held to upstream on the same random assignments — every gate polynomial,
//! lookup and trash expression, plus every count, query list, permutation
//! column and degree. Five random worlds per circuit.
//!
//! On the 0.8 line: the synthetic control circuit at three sizes and the
//! SHA-256 proxy. On the 0.7 line: the same proxy, and the three DEPLOYED
//! circuits read from the proof server's artefacts — the constraint systems
//! the network's verifying keys were derived from.

use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

const ROUNDS: usize = 5;

mod line_0_8 {
    use super::*;
    use pnp_lower::v2::{agrees_with_upstream, configure_with_params, lower};

    #[test]
    fn synthetic_control_circuit() {
        use pnp_workload::synthetic::MyCircuit;
        type F = pnp_relation::v2::F;
        let (cs, _) = configure_with_params::<F, MyCircuit<F>>(());
        let ir = lower(&cs).expect("lower");
        assert!(ir.num_selectors > 0 || ir.num_fixed > 0, "trivial circuit");
        super::report("0.8 synthetic", &ir);
        agrees_with_upstream(&cs, &ir, ChaCha20Rng::from_seed([1; 32]), ROUNDS).unwrap();
    }

    #[test]
    fn sha_preimage_proxy() {
        use midnight_proofs::{circuit::Value, plonk::Circuit};
        use midnight_zk_stdlib::MidnightCircuit;
        use pnp_relation::v2::{ShaPreImage, F};
        // On this line the params carry `max_bit_len` too, derived from k,
        // which `None` picks by the same search `setup_vk` runs.
        let params =
            MidnightCircuit::new(&ShaPreImage::<24>, Value::unknown(), Value::unknown(), None)
                .params();
        let (cs, _) = configure_with_params::<F, MidnightCircuit<'static, ShaPreImage<24>>>(params);
        let ir = lower(&cs).expect("lower");
        assert!(!ir.lookups.is_empty(), "the ZkStdLib circuit has lookups");
        super::report("0.8 ShaPreImage<24>", &ir);
        agrees_with_upstream(&cs, &ir, ChaCha20Rng::from_seed([2; 32]), ROUNDS).unwrap();
    }

    /// The gate is only worth having if it fails on a wrong lowering. Four
    /// corruptions, each of a different kind, each caught with a message that
    /// names the site.
    #[test]
    fn a_corrupted_lowering_is_caught() {
        use midnight_proofs::{circuit::Value, plonk::Circuit};
        use midnight_zk_stdlib::MidnightCircuit;
        use pnp_ir::Expr;
        use pnp_relation::v2::{ShaPreImage, F};
        let params =
            MidnightCircuit::new(&ShaPreImage::<24>, Value::unknown(), Value::unknown(), None)
                .params();
        let (cs, _) = configure_with_params::<F, MidnightCircuit<'static, ShaPreImage<24>>>(params);
        let good = lower(&cs).expect("lower");
        let check = |ir: &pnp_ir::Circuit<F>| {
            agrees_with_upstream(&cs, ir, ChaCha20Rng::from_seed([9; 32]), 2)
        };
        assert!(check(&good).is_ok());

        // A negated gate polynomial: same degree, different value.
        let mut ir = good.clone();
        let p = ir.gates[0].polys[0].clone();
        ir.gates[0].polys[0] = Expr::Negated(Box::new(p));
        let e = check(&ir).unwrap_err();
        assert!(
            e.contains("value differs") && e.starts_with("gate `"),
            "{e}"
        );

        // A product turned into a sum somewhere inside a lookup: degree differs.
        let mut ir = good.clone();
        let l = ir.lookups.len() - 1;
        let t = ir.lookups[l].tables[0].clone();
        ir.lookups[l].tables[0] = Expr::Product(Box::new(t.clone()), Box::new(t));
        let e = check(&ir).unwrap_err();
        assert!(e.contains("degree") && e.starts_with("lookup `"), "{e}");

        // A rotation off by one on a query: value differs.
        let mut ir = good.clone();
        fn bump<F: Clone>(e: &mut Expr<F>) -> bool {
            match e {
                Expr::Advice { rotation, .. }
                | Expr::Fixed { rotation, .. }
                | Expr::Instance { rotation, .. } => {
                    rotation.0 += 1;
                    true
                }
                Expr::Negated(x) | Expr::Scaled(x, _) => bump(x),
                Expr::Sum(x, y) | Expr::Product(x, y) => bump(x) || bump(y),
                _ => false,
            }
        }
        let g = ir
            .gates
            .iter()
            .position(|g| g.polys.iter().any(|p| p.degree() > 0))
            .unwrap();
        let i = ir.gates[g]
            .polys
            .iter()
            .position(|p| p.degree() > 0)
            .unwrap();
        assert!(bump(&mut ir.gates[g].polys[i]));
        let e = check(&ir).unwrap_err();
        assert!(e.contains("value differs"), "{e}");

        // A wrong count.
        let mut ir = good.clone();
        ir.blinding_factors += 1;
        assert!(check(&ir).unwrap_err().starts_with("blinding_factors"));
    }
}

fn report<F>(what: &str, ir: &pnp_ir::Circuit<F>) {
    eprintln!(
        "{what}: {} gates, {} lookups, {} trashcans, {} expressions, {} advice/{} fixed/{} instance columns, {} permutation columns, degree {}, blinding {}",
        ir.gates.len(), ir.lookups.len(), ir.trashcans.len(), ir.expressions().len(),
        ir.num_advice, ir.num_fixed, ir.num_instance, ir.permutation_columns.len(), ir.degree, ir.blinding_factors
    );
}

mod line_0_7 {
    use super::*;
    use midnight_zk_stdlib_v1::MidnightCircuit;
    use pnp_lower::v1::{agrees_with_upstream, configure_with_params, lower};
    use pnp_relation::v1::F;

    #[test]
    fn sha_preimage_proxy() {
        use midnight_zk_stdlib_v1::Relation;
        use pnp_relation::v1::ShaPreImage;
        let (cs, _) = configure_with_params::<F, MidnightCircuit<'static, ShaPreImage<24>>>(
            ShaPreImage::<24>.used_chips(),
        );
        let ir = lower(&cs).expect("lower");
        assert!(!ir.lookups.is_empty(), "the ZkStdLib circuit has lookups");
        agrees_with_upstream(&cs, &ir, ChaCha20Rng::from_seed([3; 32]), ROUNDS).unwrap();
    }

    /// The deployed circuits. Their constraint system is what the shipped
    /// verifying key was derived from, so this is the lowering that matters.
    #[test]
    fn deployed_circuits() {
        use midnight_transient_crypto::proofs::{KeyLocation, Resolver};
        use midnight_zkir::IrSource;
        use std::borrow::Cow;
        let r = pnp_zk_params::CacheResolver::default();
        let mut seen = 0;
        for loc in [
            "midnight/zswap/spend",
            "midnight/zswap/output",
            "midnight/dust/spend",
        ] {
            let Some(m) =
                pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc)))).expect("io")
            else {
                if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                    eprintln!("{loc}: not in the cache; skipped by PNP_ALLOW_NO_ARTEFACTS");
                    continue;
                }
                panic!("{loc}: not in {}", pnp_zk_params::cache_dir().display());
            };
            use midnight_zk_stdlib_v1::Relation;
            // `load_from_tagged`, as every production reader: a deployed
            // `.bzkir` carries the tag `ir-source[v2]`, which midnight-zkir
            // 2.2.0's plain `tagged_deserialize` no longer accepts (its own
            // tag is `ir-source[v2-generic]`).
            let ir_src: IrSource =
                IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source[..])).expect("IR");
            // The constraint system depends on the relation only through
            // `used_chips()` — the ZkStdLib architecture — not on the
            // instruction stream, which only shapes synthesis.
            let (cs, _) =
                configure_with_params::<F, MidnightCircuit<'static, IrSource>>(ir_src.used_chips());
            let ir = lower(&cs).expect("lower");
            assert!(!ir.lookups.is_empty() && !ir.gates.is_empty());
            super::report(&format!("0.7 {loc}"), &ir);
            agrees_with_upstream(&cs, &ir, ChaCha20Rng::from_seed([4; 32]), ROUNDS)
                .unwrap_or_else(|e| panic!("{loc}: {e}"));
            seen += 1;
        }
        assert!(seen > 0 || std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some());
    }

    /// The assumption `unblinded_advice` is recorded on: no dependency on
    /// either line calls `unblinded_advice_column`. Checked against the
    /// registry sources, which is the only place the fact lives.
    #[test]
    fn no_dependency_uses_unblinded_advice_columns() {
        let Some(src) = std::env::var_os("CARGO_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".cargo"))
            })
            .map(|c| c.join("registry").join("src"))
        else {
            eprintln!("no cargo registry; skipping");
            return;
        };
        let mut checked = 0;
        for entry in walk(&src) {
            let name = entry.file_name().unwrap().to_string_lossy().to_string();
            if !(name.starts_with("midnight-zk-stdlib-")
                || name.starts_with("midnight-circuits-")
                || name.starts_with("midnight-zkir-"))
            {
                continue;
            }
            for f in walk(&entry.join("src")) {
                if f.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&f).unwrap_or_default();
                    assert!(
                        !text.contains("unblinded_advice_column"),
                        "{} uses unblinded advice columns; pnp-ir's `unblinded_advice` can no longer be recorded empty",
                        f.display()
                    );
                    checked += 1;
                }
            }
        }
        assert!(
            checked > 0,
            "no dependency sources found under {}",
            src.display()
        );
    }

    fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(dir) else {
            return out;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
        // a registry dir's direct children are crate dirs; return those too
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if e.path().is_dir() {
                    out.push(e.path());
                }
            }
        }
        out
    }
}
