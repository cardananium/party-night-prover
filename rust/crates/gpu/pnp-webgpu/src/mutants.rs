//! Injected shader faults, so this crate's self-test strength is MEASURED.
//!
//! The crate's own "what is missing" list called this "the largest single gap
//! and the cheapest one to close, because WGSL is text: a mutant is a string
//! substitution, with no shader compiler to install and no build tier to add".
//! The Vulkan sibling has the same machinery and reports that its launch
//! self-test rejects 29 of 32 real faults; this crate's self-test was built to
//! the same design, so its strength was argued by analogy.
//!
//! Analogy is not measurement, and the two crates do not share a translator:
//! naga compiles this WGSL natively and Tint compiles it in Chrome, so a fault
//! either might miscompile around is a different set here.
//!
//! # What a mutant is for
//!
//! Not "does the kernel still work" — a broken kernel is easy to notice. The
//! question is whether the LAUNCH SELF-TEST notices, because that is the thing
//! standing between an untested driver and a wrong proof. Every mutant below is
//! a fault a real translator could plausibly produce, with the reason recorded
//! beside it; a mutant nobody can justify measures nothing.
//!
//! # Equivalent mutants
//!
//! Some substitutions compute the same function on every input this crate can
//! generate. For those, an ESCAPE IS THE CORRECT VERDICT and counting it as a
//! hole would understate the self-test. Each is marked, and each mark carries
//! its justification — never intuition.

use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutantClass {
    /// A carry or borrow dropped, doubled or misordered.
    Carry,
    /// The Montgomery reduction's quotient limb or its placement.
    Reduction,
    /// The final conditional subtraction that puts the result below p.
    FinalReduce,
    /// Booth recoding: the digit, its sign, or the window it lands in.
    Digit,
    /// Bucket indexing and the sorted-pair payload.
    Bucket,
    /// The fold of a bucket's partial sums (`k_fold`) and the walk that reads
    /// what it left (`k_combine`).
    Fold,
}

impl MutantClass {
    pub fn as_str(self) -> &'static str {
        match self {
            MutantClass::Carry => "carry",
            MutantClass::Reduction => "reduction",
            MutantClass::FinalReduce => "final-reduce",
            MutantClass::Digit => "digit",
            MutantClass::Bucket => "bucket",
            MutantClass::Fold => "fold",
        }
    }
}

/// One textual edit to the assembled WGSL module.
pub struct Mutant {
    pub name: &'static str,
    pub from: &'static str,
    pub to: &'static str,
    pub class: MutantClass,
    /// Why a real translator or driver might produce this.
    pub why: &'static str,
    /// Computes the same function on every input this crate generates, so an
    /// escape is correct rather than a hole.
    pub expected_equivalent: bool,
}

pub const MUTANTS: &[Mutant] = &[
    // ---------------------------------------------------------------- carries
    Mutant {
        name: "mul-drop-carry-in",
        from: "            let s = al[j] * bi + t[j] + C;",
        to: "            let s = al[j] * bi + t[j];",
        class: MutantClass::Carry,
        why: "the carry into the next limb of the multiply half of CIOS, dropped — \
              the single most common shape of big-integer miscompile",
        expected_equivalent: false,
    },
    Mutant {
        name: "mul-carry-truncated",
        from: "            C = s >> 16u;\n        }\n        let sc = t[NL] + C;",
        to: "            C = 0u;\n        }\n        let sc = t[NL] + C;",
        class: MutantClass::Carry,
        why: "a translator that keeps the low half of a 16-bit-limb product and \
              discards the high half, which is exactly what a wrong shift width does",
        expected_equivalent: false,
    },
    Mutant {
        name: "mul-top-carry-lost",
        from: "        t[NL + 1u] = sc >> 16u;",
        to: "        t[NL + 1u] = 0u;",
        class: MutantClass::Carry,
        why: "the carry out of the top limb. It looks like the classic missed-carry \
              fault and is not one: p is 381 bits and the 24 sixteen-bit limbs hold \
              384, so on any pair of CANONICAL operands the CIOS accumulator has \
              three bits of headroom and never carries out of t[NL]",
        // EQUIVALENT ON THE SPECIFIED DOMAIN, and this is a claim with two
        // pieces of evidence rather than an excuse for an escape.
        //
        // The argument: `selftest::fp_from_words` asserts every vector is below
        // the modulus, and that assertion is load-bearing — on a non-canonical
        // pattern the host reference and the device are not obliged to agree at
        // all. Within that domain the accumulator bound leaves three bits spare.
        //
        // The measurement: `examples/find_witness` searched 33 124 canonical
        // pairs — the modulus's own neighbourhood, single-limb saturations under
        // it, and random field elements — and found NONE that distinguish this
        // mutant from the pristine kernel. The same search over unrestricted
        // 384-bit patterns finds 310 witnesses immediately, the first being
        // all-ones squared, which is exactly the input the vector set refuses.
        //
        // So the self-test is not weak here. The fault is outside the domain.
        expected_equivalent: true,
    },
    Mutant {
        name: "add-drop-second-carry",
        from: "        carry = c1 + c2;",
        to: "        carry = c1;",
        class: MutantClass::Carry,
        why: "fp_add chains two carries per word because a sum can carry from both \
              the operand add and the carry-in add; a translator that models only one \
              loses the rarer",
        expected_equivalent: false,
    },
    Mutant {
        name: "add-drop-borrow",
        from: "        borrow = b1 + b2;",
        to: "        borrow = b1;",
        class: MutantClass::Carry,
        why: "the same fault on the borrow chain of the trial subtraction, which \
              decides whether the conditional reduce fires",
        expected_equivalent: false,
    },
    // -------------------------------------------------------------- reduction
    Mutant {
        name: "redc-wrong-quotient",
        from: "        let m = (t[0] * N0) & MASK16;",
        to: "        let m = t[0] & MASK16;",
        class: MutantClass::Reduction,
        why: "the Montgomery quotient limb without its -p^-1 factor. The result is \
              still a field element of the right shape, which is what makes this \
              worth testing: it is wrong without looking wrong",
        expected_equivalent: false,
    },
    Mutant {
        name: "redc-drop-carry",
        from: "            let s = m * MODU[j] + t[j] + C;",
        to: "            let s = m * MODU[j] + t[j];",
        class: MutantClass::Reduction,
        why: "the same dropped carry as the multiply half, on a different limb \
              distribution — random inputs reach the two at different rates",
        expected_equivalent: false,
    },
    Mutant {
        name: "redc-misplace-limb",
        from: "            t[j - 1u] = s & MASK16;",
        to: "            t[j] = s & MASK16;",
        class: MutantClass::Reduction,
        why: "the shift-by-one-limb that IS the Montgomery reduction. Off by one \
              here and the result is a different element entirely",
        expected_equivalent: false,
    },
    // ----------------------------------------------------------- final reduce
    Mutant {
        name: "final-reduce-inverted",
        from: "    let use_d = carry >= borrow;",
        to: "    let use_d = carry > borrow;",
        class: MutantClass::FinalReduce,
        why: "the conditional subtraction's predicate. Fires only when the sum lands \
              in [p, 2^384), so a test with too few near-modulus inputs never sees it",
        expected_equivalent: false,
    },
    Mutant {
        name: "final-reduce-never",
        from: "    let use_d = carry >= borrow;",
        to: "    let use_d = false;",
        class: MutantClass::FinalReduce,
        why: "no reduction at all — outputs above p, which every downstream \
              comparison against a canonical form should reject",
        expected_equivalent: false,
    },
    // ------------------------------------------------------------------- fold
    //
    // `k_fold` runs only where a bucket's run of partial sums is long, which a
    // small uniform MSM never has: the self-test's first MSM leg does not reach
    // it at all. These four are what its second leg (`selftest::FOLD_LEG_CAP`)
    // is there to reject, and without that leg every one of them escapes.
    Mutant {
        name: "fold-sum-not-stored",
        from: "        k = k + below;\n    }\n    store_p1_part(s, acc);",
        to: "        k = k + below;\n    }",
        class: MutantClass::Fold,
        why: "the fold's one write, lost — a pass a driver skipped or a store it \
              dropped. `k_combine` then steps over slots nobody summed",
        expected_equivalent: false,
    },
    Mutant {
        name: "fold-crosses-bucket",
        from: "    let end = s + min(step, t1 - s);",
        to: "    let end = s + step;",
        class: MutantClass::Fold,
        why: "the clamp at the bucket's end, dropped: a block's thread adds the next \
              bucket's partial sums into this one",
        expected_equivalent: false,
    },
    Mutant {
        name: "combine-walks-by-slot",
        from: "            let lv = min(countTrailingZeros(s) / FOLD_SHIFT, levels);",
        to: "            let lv = 0u;",
        class: MutantClass::Fold,
        why: "the walk and the fold disagreeing about the layout: `k_combine` adds \
              every slot of a run whose block leaders already hold their blocks' sums",
        expected_equivalent: false,
    },
    Mutant {
        name: "combine-ctz-of-zero",
        from: "            let lv = min(countTrailingZeros(s) / FOLD_SHIFT, levels);",
        to: "            let lv = min(select(countTrailingZeros(s), 0u, s == 0u) / FOLD_SHIFT, levels);",
        class: MutantClass::Fold,
        why: "`countTrailingZeros(0)` is 32 in WGSL and a translator polyfills it \
              where the target's own instruction says otherwise. A polyfill that \
              answers 0 makes slot 0 — the first bucket's first — step by one over \
              a folded block. (One that answers all-ones, the other native \
              convention, is harmless here: the `min` clamps it to the top level.)",
        expected_equivalent: false,
    },
    // ---------------------------------------------------------- window fold
    //
    // `k_wfold` is the last device stage of every MSM at the default
    // `Config::window_groups`, the self-test's included.
    Mutant {
        name: "wfold-sum-not-stored",
        from: "    store_p1_out(p.nwindows * njobs * nch + gid, acc);",
        to: "",
        class: MutantClass::Fold,
        why: "the window fold's one write, lost: the host reads a tail nobody wrote",
        expected_equivalent: false,
    },
    Mutant {
        name: "wfold-groups-overlap",
        from: "    let lo = g * per;\n    let hi = min(lo + per, nch);",
        to: "    let lo = g;\n    let hi = min(lo + per, nch);",
        class: MutantClass::Fold,
        why: "a group's first partial miscounted: neighbouring groups add the same \
              partials twice and the last ones not at all",
        expected_equivalent: false,
    },
];

static ACTIVE: Mutex<Option<usize>> = Mutex::new(None);

/// Install a mutant by index for every module assembled afterwards.
///
/// Process-global on purpose. The shader text is assembled deep inside device
/// creation and threading a variant through every call site would put a test
/// hook in the shipping path; this way `msm_module` reads it and nothing else
/// changes. Tests run one mutant at a time.
pub fn set_active(i: Option<usize>) {
    *ACTIVE.lock().expect("mutant lock") = i;
}

/// The active mutant's name, for a report that has to say what it injected.
pub fn active_name() -> Option<&'static str> {
    ACTIVE
        .lock()
        .expect("mutant lock")
        .and_then(|i| MUTANTS.get(i))
        .map(|m| m.name)
}

/// Apply the active mutant to an assembled module.
///
/// Returns the source unchanged when nothing is active. A substitution that
/// does not match is a PANIC rather than a silent no-op: a mutant whose anchor
/// has drifted out of the shader would otherwise be reported as an escape, and
/// a self-test that scores well against faults it never received is worse than
/// no measurement.
pub fn apply(src: String) -> String {
    let guard = ACTIVE.lock().expect("mutant lock");
    let Some(i) = *guard else { return src };
    let m = &MUTANTS[i];
    assert!(
        src.contains(m.from),
        "mutant {} no longer matches the shader: its anchor text is gone, so it \
         would be scored as an escape it never earned",
        m.name
    );
    src.replace(m.from, m.to)
}
