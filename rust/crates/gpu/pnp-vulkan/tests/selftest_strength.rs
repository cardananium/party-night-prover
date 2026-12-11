//! What the launch-time self-test actually catches, measured rather than
//! asserted.
//!
//! Every mutant in [`pnp_vulkan::mutants`] is a textual edit to the GLSL that
//! `build.rs` compiles into a complete second set of SPIR-V modules. So these
//! are *shipping-shaped* wrong kernels, not a Rust predicate standing in for
//! one, and the two questions worth asking of any gate become numbers:
//!
//! * what fraction does the on-device self-test reject — which is all a phone
//!   with an unknown driver will ever run; and
//! * what fraction does the full census reject — which is what CI runs and the
//!   phone cannot.
//!
//! The gap between them is the honest statement of residual risk, and it is
//! printed rather than argued.
//!
//! Run with:
//!
//! ```text
//! MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0 \
//!   cargo test -p pnp-vulkan --release --features fault-variants \
//!   --test selftest_strength -- --nocapture
//! ```
//!
//! Without `--features fault-variants` only the pristine modules are built, and
//! this file COMPILES TO NOTHING rather than to a test that reports `ok` having
//! measured nothing. 33 mutants x 14 kernels is 462 extra shader compiles, which
//! nobody building the crate to *use* it should pay — but "skipped" and "passed"
//! must not look the same from the outside.
//!
//! It used to print a SKIPPED banner and return, which libtest reports as a
//! pass. On the Android emulator that read as `ok` in 0.00 s beside a sibling
//! suite taking 488 s, and it was very nearly recorded as a result. The sibling
//! crate `pnp-webgpu` already gates its copy at file scope; this is the same
//! fix, arrived at the same way.

#![cfg(feature = "fault-variants")]
#![cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
))]

use pnp_conformance::backend::check;
use pnp_vulkan::mutants::{Mutant, MUTANTS};
use pnp_vulkan::{Config, VulkanBackend};

/// Forced workgroup limit for the second census leg.
///
/// 1 024 forces every per-point dispatch in the light census through the 2-D
/// fold (n = 32 768 at 32 windows is 16 384 workgroups) while leaving the two
/// dispatches that cannot be folded legal — the prefix scan needs 33 and the
/// sub-task dispatch up to 321. Without this leg the grid mutant is
/// unreachable on any Apple device, because MoltenVK's limit is in the
/// millions and nothing ever folds.
const FOLD_LIMIT: u32 = 1024;

fn setup() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // The negative control for the MoltenVK workarounds: with this set, the
        // suite runs with MoltenVK's argument buffers left ON, which is what
        // the prototype's two workarounds were papering over. It is how the
        // claim "both workarounds are one Apple artefact" is checked in the
        // failing direction rather than only in the passing one.
        if std::env::var_os("PNP_VULKAN_NO_ENV").is_some() {
            eprintln!("PNP_VULKAN_NO_ENV: not setting the recommended environment");
            return;
        }
        for (k, v, _) in pnp_vulkan::recommended_env() {
            unsafe { std::env::set_var(k, v) };
        }
    });
}

#[derive(Debug)]
struct Verdict {
    name: &'static str,
    class: &'static str,
    expected_equivalent: bool,
    /// The launch self-test rejected it.
    selftest: bool,
    /// The census rejected it, unfolded.
    census: bool,
    /// The census rejected it with the workgroup limit forced down.
    census_folded: bool,
    /// The census rejected it in the UNSIGNED recoding.
    census_unsigned: bool,
}

impl Verdict {
    fn caught(&self) -> bool {
        self.selftest || self.census || self.census_folded || self.census_unsigned
    }
}

fn judge(m: Option<&Mutant>) -> Option<Verdict> {
    let variant = m.map(|m| m.name).unwrap_or("pristine");
    let cfg = Config::default();

    let b = match VulkanBackend::with_variant(cfg, variant) {
        Ok(b) => b,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return None;
        }
        Err(e) => panic!("building {variant}: {e}\nset PNP_ALLOW_NO_GPU=1 to skip deliberately"),
    };

    // A mutant may make the kernel diverge or fault rather than merely answer wrong,
    // so every leg has to survive a panic and count it as "rejected" — which it
    // is: a backend that crashes is a backend that did not install.
    let selftest = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        b.run_selftest().map(|r| r.passed).unwrap_or(false)
    }))
    .map(|passed| !passed)
    .unwrap_or(true);

    // `rejected` and not just `!failures.is_empty()`. `MsmBackend::msm_g1`
    // recovers from a device loss by finishing on the CPU, so a mutant that
    // hangs or crashes the GPU would return the *right* answer and be scored as
    // an escape — the single most flattering way this harness could be wrong.
    // A backend that lost its device did not compute anything on the GPU, so it
    // is a rejection.
    let rejected = |b: &VulkanBackend| -> bool {
        b.reset_counts();
        let failed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| !check(b, false).is_empty()))
                .unwrap_or(true);
        let (_, cpu, recovered) = b.call_counts();
        failed || b.is_dead() || recovered > 0 || cpu > 0
    };

    let census = rejected(&b);

    b.force_max_workgroup_count_x(FOLD_LIMIT);
    let census_folded = rejected(&b);
    drop(b);

    // The unsigned leg, at a window width of FIVE.
    //
    // Both halves of that are corrections, and both were found by this harness
    // reporting an escape rather than by anyone reasoning about it.
    //
    // `get_digit` has two branches and the default recoding is Booth, so the
    // plain-window branch is dead code at the default configuration — which is
    // why `digit-mask-off-by-one` and `digit-no-word-straddle` escaped every
    // check in the first run of this harness. Adding an unsigned leg caught the
    // first and not the second, because at the default width of 8 no window
    // straddles a 32-bit word boundary at all: the shifts are 0, 8, 16, 24 and
    // 8 divides 32, so the straddle branch is *itself* dead code. Five does not
    // divide 32 — the shifts run 0, 5, 10, 15, 20, 25, 30 and the last one
    // needs 35 bits — so the fault has somewhere to fire.
    //
    // Neither mutant was equivalent. Both were unexercised, which is the
    // flattering direction and the one a strength report must never take on
    // trust. It is also the measurement that makes
    // `tests/differential.rs::every_window_width_and_recoding_agrees`
    // load-bearing rather than thorough-looking: a suite that ran only the
    // shipping configuration would miss this class entirely.
    let unsigned_cfg = Config {
        signed: false,
        window_bits: 5,
        ..cfg
    };
    let census_unsigned = match VulkanBackend::with_variant(unsigned_cfg, variant) {
        Ok(u) => rejected(&u),
        Err(_) => true,
    };

    Some(Verdict {
        name: variant,
        class: m.map(|m| m.class.as_str()).unwrap_or("-"),
        expected_equivalent: m.map(|m| m.expected_equivalent).unwrap_or(false),
        selftest,
        census,
        census_folded,
        census_unsigned,
    })
}

#[test]
fn every_injected_shader_fault_is_rejected() {
    setup();

    // Not a failure, and not a silent skip either.
    //
    // `tests/differential.rs` is the gate and refuses to skip, because a gate
    // that passes vacuously is worse than no gate. This file is a *measurement
    // of that gate*, and the distinction matters: if it does not run, the gate
    // still does, and no proof is at risk — only the strength claim goes stale.
    // Failing here would mean a plain `cargo test` fails on a correct tree,
    // which trains everyone to ignore the one test that must never be ignored.
    //
    // What would actually make the claim stale — a shader reworded until a
    // mutant stops mutating anything — is checked on EVERY build, by `build.rs`,
    // because that costs a string search rather than 476 shader compiles. So
    // the catalogue cannot rot unnoticed even when this measurement is skipped.
    // A file-scope `cfg(feature = "fault-variants")` means this cannot be
    // reached with only the pristine module built. Kept as an assertion rather
    // than deleted: the feature could be enabled and the variant list still come
    // back empty, and that is a build failure wearing a green tick.
    assert!(
        pnp_vulkan::variants().len() > 1,
        "fault-variants is on but only {} variant(s) were built, so this would \
         have measured nothing",
        pnp_vulkan::variants().len()
    );

    // The pristine kernels must pass everything, or every verdict below is
    // about the harness rather than about the mutants.
    let Some(clean) = judge(None) else { return };
    assert!(
        !clean.caught(),
        "the PRISTINE kernels were rejected: selftest={} census={} folded={}. \
         Nothing below this line means anything until that is fixed.",
        clean.selftest,
        clean.census,
        clean.census_folded
    );
    assert!(
        !clean.census_unsigned,
        "the PRISTINE kernels failed the unsigned leg"
    );

    let mut verdicts = Vec::new();
    for m in MUTANTS {
        let Some(v) = judge(Some(m)) else { return };
        verdicts.push(v);
    }

    println!(
        "\n{:<32} {:<14} {:>8} {:>8} {:>8} {:>9}",
        "mutant", "class", "selftest", "census", "folded", "unsgn w5"
    );
    println!("{}", "-".repeat(86));
    let mark = |b: bool| if b { "reject" } else { "PASS" };
    for v in &verdicts {
        println!(
            "{:<32} {:<14} {:>8} {:>8} {:>8} {:>9}{}",
            v.name,
            v.class,
            mark(v.selftest),
            mark(v.census),
            mark(v.census_folded),
            mark(v.census_unsigned),
            if v.expected_equivalent {
                "   (equivalent)"
            } else {
                ""
            }
        );
    }

    let real: Vec<&Verdict> = verdicts.iter().filter(|v| !v.expected_equivalent).collect();
    let by_selftest = real.iter().filter(|v| v.selftest).count();
    let by_any = real.iter().filter(|v| v.caught()).count();
    let equivalent = verdicts.len() - real.len();

    println!(
        "\n{} mutants: {} real faults, {} expected-equivalent.\n\
         the launch self-test rejects {}/{} ({:.0} %) — this is what a phone runs.\n\
         the offline suite rejects      {}/{} ({:.0} %) — this is what CI runs.\n\
         the gap is the residual risk carried onto a device nobody has.\n",
        verdicts.len(),
        real.len(),
        equivalent,
        by_selftest,
        real.len(),
        100.0 * by_selftest as f64 / real.len() as f64,
        by_any,
        real.len(),
        100.0 * by_any as f64 / real.len() as f64,
    );

    // A mutant declared equivalent that turns out NOT to be is the dangerous
    // direction of the two: it means a justification recorded in
    // `src/mutants.rs` is wrong.
    let wrongly_equivalent: Vec<&str> = verdicts
        .iter()
        .filter(|v| v.expected_equivalent && v.caught())
        .map(|v| v.name)
        .collect();
    assert!(
        wrongly_equivalent.is_empty(),
        "{wrongly_equivalent:?} are declared expected_equivalent in \
         src/mutants.rs but were rejected. The justification recorded there is \
         wrong."
    );

    let escaped: Vec<&str> = real
        .iter()
        .filter(|v| !v.caught())
        .map(|v| v.name)
        .collect();
    assert!(
        escaped.is_empty(),
        "{} injected shader fault(s) survived every check: {:?}",
        escaped.len(),
        escaped
    );
}
