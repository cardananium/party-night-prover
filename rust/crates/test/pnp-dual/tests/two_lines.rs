//! What the dual workspace has to be true for.
//!
//! One test process, so all of it shares the single MSM backend slot and the
//! single global rayon pool — which is the arrangement a proof server would
//! actually run in.

use pnp_dual::SEED;

/// The 0.8 half of this workspace must be the same prover the single-line repo
/// has. The committed goldens are the only evidence that can say so, and they
/// say it exactly: same seed, same relation, same bytes.
///
/// If this fails, the 0.8 line of our prover drifted from the goldens — the
/// spec — and nothing else in this workspace can be trusted.
#[test]
fn the_0_8_line_reproduces_the_repos_committed_goldens() {
    for (size, want) in pnp_dual::goldens_v2() {
        let got = match size {
            24 => pnp_relation::v2::run::<24>(SEED, None),
            128 => pnp_relation::v2::run::<128>(SEED, None),
            n => panic!("golden for witness {n} has no instantiation"),
        };
        assert_eq!(
            got.hash, want,
            "witness {size}: 0.8 proof hash drifted from rust/crates/test/pnp-conformance/goldens/proofs.txt"
        );
        assert!(
            got.self_verifies,
            "witness {size}: 0.8 rejected its own proof"
        );
    }
}

/// The 0.7 line has to work at all, and has to be deterministic — our prover
/// carries the fixes for exactly that, and a conformance gate against the
/// deployed verifier is impossible without it.
#[test]
fn the_0_7_line_proves_verifies_and_repeats_itself() {
    let a = pnp_relation::v1::run::<24>(SEED, None);
    let b = pnp_relation::v1::run::<24>(SEED, None);

    assert!(a.self_verifies, "0.7 rejected its own proof");
    assert_eq!(
        a.hash, b.hash,
        "0.7 produced two different proofs from the same seed in one process — \
         the BTreeMap and blinding-chunk patches did not take"
    );
    assert_eq!(a.srs, b.srs, "0.7 setup is not a function of the seed");

    // And it repeats what the committed file says it repeats. The 0.7 golden
    // lives next to the 0.8 one, in `rust/crates/test/pnp-conformance/goldens/`, and is
    // read from there rather than copied here.
    let want = pnp_dual::goldens_v1()
        .into_iter()
        .find(|(n, _)| *n == 24)
        .map(|(_, h)| h)
        .expect("no 0.7 golden for witness 24");
    assert_eq!(
        a.hash, want,
        "0.7 proof hash drifted from rust/crates/test/pnp-conformance/goldens/proofs-v1.txt"
    );
}

/// The two lines share their setup exactly, so anything that differs afterwards
/// is the prover and not the parameters.
///
/// `src/poly/kzg/params.rs` is byte-identical between the two published crates
/// (`diff -u` returns nothing), which is why this is expected to hold rather
/// than merely hoped for.
#[test]
fn both_lines_build_the_same_srs_from_the_same_seed() {
    let v1 = pnp_relation::v1::run::<24>(SEED, None);
    let v2 = pnp_relation::v2::run::<24>(SEED, None);
    assert_eq!(
        v1.srs, v2.srs,
        "the two lines disagreed on the SRS, so no proof comparison between them is controlled"
    );
    assert_eq!(v1.k, v2.k, "the two lines chose different circuit sizes");
}

/// The reason both lines are needed at all.
///
/// Same relation source, same witness, same SRS, same prover seed — different
/// bytes, and each verifier rejects the other's proof. 0.8.2 added
/// `order.sort_by_key(|&i| (point_sets[i].len(), i))` at
/// `poly/kzg/mod.rs:139` (multi_open) and `:266` (multi_prepare); 0.7.1 has
/// neither.
#[test]
fn the_two_lines_are_not_interchangeable() {
    let v1 = pnp_relation::v1::run::<24>(SEED, None);
    let v2 = pnp_relation::v2::run::<24>(SEED, Some(&v1.bytes));
    let v1_again = pnp_relation::v1::run::<24>(SEED, Some(&v2.bytes));

    assert_ne!(
        v1.hash, v2.hash,
        "the two lines produced identical proof bytes, which contradicts the \
         multi_open ordering difference"
    );
    assert_eq!(
        v2.foreign_accepted,
        Some(false),
        "the 0.8 verifier accepted a 0.7 proof"
    );
    assert_eq!(
        v1_again.foreign_accepted,
        Some(false),
        "the 0.7 verifier accepted a 0.8 proof"
    );
}

/// One backend, both lines.
///
/// Installing a backend is a once-per-process act, and there is exactly one
/// slot. If the seam had been duplicated per line this test could not be
/// written: a GPU backend installed for 0.8 would leave 0.7 on the CPU, silently.
#[test]
fn one_backend_install_serves_both_lines() {
    use pnp_accel_core::{observer::Observer, CpuBackend};

    static OBS: std::sync::OnceLock<&'static Observer<CpuBackend>> = std::sync::OnceLock::new();
    let obs = *OBS.get_or_init(|| {
        let o: &'static Observer<CpuBackend> =
            Box::leak(Box::new(Observer::new(CpuBackend::default())));
        // Ignore the error: another test in this binary may have won the race.
        // What matters is that whichever install won, both lines used it.
        let _ = pnp_accel_core::set_backend(Box::new(o));
        o
    });

    // Only meaningful if our observer is the one that got installed.
    if pnp_accel_core::backend().name() != "observer" {
        eprintln!("skipping: another backend won the install race");
        return;
    }

    let before = obs.calls().len();
    let _ = pnp_relation::v1::run::<24>(SEED, None);
    let after_v1 = obs.calls().len();
    let _ = pnp_relation::v2::run::<24>(SEED, None);
    let after_v2 = obs.calls().len();

    assert!(
        after_v1 > before,
        "the 0.7 line issued no MSM through the shared seam"
    );
    assert!(
        after_v2 > after_v1,
        "the 0.8 line issued no MSM through the shared seam"
    );
}
