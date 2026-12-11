// The catalogue of shader faults the gate is measured against.
//
// A gate that has never failed is not known to work. `pnp-conformance`'s census
// suite establishes its own strength by being run against seven injected faults
// at the *backend* level — a backend that adds the generator under some
// predicate. That is the right test for a backend and the wrong one for a
// driver, because the thing that goes wrong on a driver nobody has is not a
// Rust predicate: it is a miscompiled shader.
//
// So this file injects the fault where the fault actually happens. Each entry is
// a textual edit to the GLSL, applied by `build.rs`, which compiles a complete
// second set of SPIR-V modules from the mutated source. The result is a
// population of *shipping-shaped* wrong kernels, and the two questions worth
// asking of any gate become measurements:
//
// * what fraction does the on-device self-test reject, which is all a phone with
//   an unknown driver will ever run; and
// * what fraction does the full census reject, which is what CI runs and the
//   phone cannot.
//
// The gap between those two numbers is the honest statement of residual risk,
// and `tests/selftest_strength.rs` prints it.
//
// ANCHORS. `from` must occur exactly once in `file`; `build.rs` asserts that, so
// a mutant that silently stops applying because the shader was reworded becomes
// a build failure rather than a free pass in the strength report. That is why
// several anchors carry a line of context they do not change: `fp.glsl` holds
// three spellings of the same CIOS, and an anchor that matched all three would
// be rejected by the uniqueness check.
//
// This file is `include!`d by `build.rs`, so it must not reference anything
// outside itself — no `use`, no external types.

/// What kind of driver or compiler mistake a mutant stands in for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutantClass {
    /// A carry, borrow or extended-multiply result dropped or mis-propagated.
    /// The single most likely thing for a shader compiler to get wrong here,
    /// because `OpIAddCarry` and `OpUMulExtended` return structs, and a driver
    /// that lowers them badly lowers them badly everywhere.
    Carry,
    /// A modular-reduction decision taken the wrong way.
    Reduction,
    /// A wrong constant: modulus limb, `N0`, Montgomery one.
    Constant,
    /// A branch of the addition law taken wrongly — infinity, doubling,
    /// cancellation.
    CurveBranch,
    /// Arithmetic inside a curve formula.
    CurveFormula,
    /// Scalar digit extraction: masks, shifts, word straddling, Booth sign.
    Digit,
    /// Bucket indexing, the sub-task split, the accumulation loop, the
    /// reduction order.
    BucketLogic,
    /// Dispatch geometry: the 2-D workgroup fold.
    Grid,
}

impl MutantClass {
    pub fn as_str(self) -> &'static str {
        match self {
            MutantClass::Carry => "carry",
            MutantClass::Reduction => "reduction",
            MutantClass::Constant => "constant",
            MutantClass::CurveBranch => "curve-branch",
            MutantClass::CurveFormula => "curve-formula",
            MutantClass::Digit => "digit",
            MutantClass::BucketLogic => "bucket-logic",
            MutantClass::Grid => "grid",
        }
    }
}

/// One textual edit to one shader source file.
pub struct Mutant {
    pub name: &'static str,
    pub file: &'static str,
    pub from: &'static str,
    pub to: &'static str,
    pub class: MutantClass,
    /// Why a real driver might produce this.
    pub why: &'static str,
    /// Expected to compute the same function as the pristine kernel on every
    /// input this crate can generate — so an "escape" is the correct verdict
    /// and not a hole. Every one of these is justified by a measurement or a
    /// proof recorded beside it, never by intuition.
    pub expected_equivalent: bool,
}

pub const MUTANTS: &[Mutant] = &[
    Mutant {
        name: "xyzz-stale-zz",
        file: "curve.glsl",
        from: "    r.zz = mont_mul(p.zz, PP);",
        to: "    r.zz = p.zz;",
        class: MutantClass::CurveFormula,
        why: "the new local XYZZ accumulator drops the update of Z squared",
        expected_equivalent: false,
    },
    Mutant {
        name: "fold-drops-sum",
        file: "k_fold.comp",
        from: "    store_part(s, acc);",
        to: "    // deliberately leave the old first partial in place",
        class: MutantClass::BucketLogic,
        why: "a reduction dispatch executes but its sum never reaches combine",
        expected_equivalent: false,
    },
    Mutant {
        name: "combine-recounts-folded-partials",
        file: "k_combine.comp",
        from: "            uint step = 1u << (4u * level);",
        to: "            uint step = 1u;",
        class: MutantClass::BucketLogic,
        why: "combine counts both a folded sum and the partials it already contains",
        expected_equivalent: false,
    },
    // ---------------------------------------------------------------- carries
    Mutant {
        name: "mul-drop-second-carry",
        file: "fp.glsl",
        from: "            hi = hi + c1 + c2;\n            t[j] = lo;",
        to: "            hi = hi + c1;\n            t[j] = lo;",
        class: MutantClass::Carry,
        why: "a driver that lowers uaddCarry's carry result but loses one of two \
              chained carries — the exact shape of the bug MSL had to hand-write around",
        expected_equivalent: false,
    },
    Mutant {
        name: "reduce-drop-second-carry",
        file: "fp.glsl",
        from: "            hi = hi + c1 + c2;\n            t[j - 1] = lo;",
        to: "            hi = hi + c1;\n            t[j - 1] = lo;",
        class: MutantClass::Carry,
        why: "same fault in the reduction half of CIOS, which random inputs reach \
              on a different limb distribution than the multiply half",
        expected_equivalent: false,
    },
    Mutant {
        name: "mul-drop-top-carry",
        file: "fp.glsl",
        from: "        uint ct;\n        t[NL] = uaddCarry(t[NL], C, ct);\n        t[NL + 1] = ct;",
        to: "        uint ct;\n        t[NL] = t[NL] + C;\n        t[NL + 1] = 0u;",
        class: MutantClass::Carry,
        why: "the carry out of the top limb, which only fires when the running \
              accumulator overflows 384 bits",
        // p is 381 bits, so the CIOS accumulator stays below 2^384 and the
        // thirteenth word is never written non-zero. `selftest::tests::
        // the_cios_top_carry_is_dead_code` checks that over 50 000 random pairs
        // and every constructed limb pattern rather than taking the bound on
        // trust.
        expected_equivalent: true,
    },
    Mutant {
        name: "add-drop-carry",
        file: "fp.glsl",
        from: "        uint s2 = uaddCarry(s, carry, c2);\n        t[i] = s2;\n        carry = c1 + c2;",
        to: "        uint s2 = uaddCarry(s, carry, c2);\n        t[i] = s2;\n        carry = c1;",
        class: MutantClass::Carry,
        why: "fp_add's carry chain, which is a different OpIAddCarry site than \
              mont_mul's and can be lowered differently",
        expected_equivalent: false,
    },
    Mutant {
        name: "sub-drop-borrow",
        file: "fp.glsl",
        from: "        uint s2 = usubBorrow(s, borrow, b2);\n        t[i] = s2;\n        borrow = b1 + b2;",
        to: "        uint s2 = usubBorrow(s, borrow, b2);\n        t[i] = s2;\n        borrow = b1;",
        class: MutantClass::Carry,
        why: "OpISubBorrow lowered without the chained borrow",
        expected_equivalent: false,
    },
    Mutant {
        name: "umul-swap-hi-lo",
        file: "fp.glsl",
        from: "            umulExtended(a.l[j], bi, hi, lo);\n            lo = uaddCarry(lo, t[j], c1);",
        to: "            umulExtended(a.l[j], bi, lo, hi);\n            lo = uaddCarry(lo, t[j], c1);",
        class: MutantClass::Carry,
        why: "OpUMulExtended's result struct members transposed — a genuine \
              historical SPIRV-Cross/driver class of bug, and invisible to any \
              test whose operands are small",
        expected_equivalent: false,
    },
    // -------------------------------------------------------------- reductions
    Mutant {
        name: "mul-never-reduce",
        file: "fp.glsl",
        from: "    bool mm_use_d = (t[NL] >= borrow);",
        to: "    bool mm_use_d = false;",
        class: MutantClass::Reduction,
        why: "the conditional subtraction optimised away by a compiler that \
              mis-evaluates the comparison; output is then in [0, 2p) and only \
              *sometimes* wrong",
        expected_equivalent: false,
    },
    Mutant {
        name: "mul-always-reduce",
        file: "fp.glsl",
        from: "    bool mm_use_d = (t[NL] >= borrow);",
        to: "    bool mm_use_d = true;",
        class: MutantClass::Reduction,
        why: "the opposite sense; wrong on every input whose product is already \
              reduced, i.e. most of them",
        expected_equivalent: false,
    },
    Mutant {
        name: "add-never-reduce",
        file: "fp.glsl",
        from: "    bool ad_use_d = (carry >= borrow);",
        to: "    bool ad_use_d = false;",
        class: MutantClass::Reduction,
        why: "fp_add leaves results >= p, which stay correct modulo p and so \
              survive many checks — but not a bitwise one",
        expected_equivalent: false,
    },
    Mutant {
        name: "sub-no-borrow-fixup",
        file: "fp.glsl",
        from: "        uint addend = (borrow != 0u) ? MODU[i] : 0u;\n        uint c1, c2;",
        to: "        uint addend = 0u;\n        uint c1, c2;",
        class: MutantClass::Reduction,
        why: "fp_sub not adding p back on underflow; fires only when a < b",
        expected_equivalent: false,
    },
    // --------------------------------------------------------------- constants
    Mutant {
        name: "wrong-n0",
        file: "fp.glsl",
        from: "const uint N0 = 0xfffcfffdu;",
        to: "const uint N0 = 0xfffcfffcu;",
        class: MutantClass::Constant,
        why: "the Montgomery inverse mistyped — stands in for a constant folded \
              wrongly, or a 64-bit constant truncated to the wrong half",
        expected_equivalent: false,
    },
    Mutant {
        name: "modulus-top-limb-off-by-one",
        file: "fp.glsl",
        from: "    0x434bacd7u, 0x4b1ba7b6u, 0x397fe69au, 0x1a0111eau\n);",
        to: "    0x434bacd7u, 0x4b1ba7b6u, 0x397fe69au, 0x1a0111ebu\n);",
        class: MutantClass::Constant,
        why: "a modulus limb wrong in the high word, which low-magnitude test \
              values never touch",
        expected_equivalent: false,
    },
    Mutant {
        name: "mont-one-wrong",
        file: "fp.glsl",
        from: "    0x0002fffdu, 0x76090000u,",
        to: "    0x0002fffcu, 0x76090000u,",
        class: MutantClass::Constant,
        why: "Montgomery ONE wrong, which only shows through the Z = 1 path when \
              an affine point is added to the identity — i.e. the first point \
              into every empty bucket",
        expected_equivalent: false,
    },
    // ------------------------------------------------------------ curve branch
    Mutant {
        name: "padd-no-infinity-check-a",
        file: "curve.glsl",
        from: "    if (fp_is_zero(a.z)) return b;\n    if (fp_is_zero(b.z)) return a;",
        to: "    if (fp_is_zero(b.z)) return a;",
        class: MutantClass::CurveBranch,
        why: "the identity operand mishandled in Jacobian addition; production \
              scalars never produce an infinity, so proving cannot find it",
        expected_equivalent: false,
    },
    Mutant {
        name: "padd-no-doubling-branch",
        file: "curve.glsl",
        from: "    if (fp_is_zero(H)) {\n        if (fp_is_zero(rr)) return p1_dbl(a);\n        return p1_zero();\n    }",
        to: "    if (fp_is_zero(H)) {\n        return p1_zero();\n    }",
        class: MutantClass::CurveBranch,
        why: "P + P through the generic formula returns infinity instead of 2P; \
              fires exactly on duplicate bases, which the census says are the \
              common case and a benchmark never generates",
        expected_equivalent: false,
    },
    Mutant {
        name: "madd-no-doubling-branch",
        file: "curve.glsl",
        from: "    if (fp_is_zero(H)) {\n        if (fp_is_zero(rr)) return p1_dbl(p);\n        return p1_zero();\n    }",
        to: "    if (fp_is_zero(H)) {\n        return p1_zero();\n    }",
        class: MutantClass::CurveBranch,
        why: "the same in mixed addition, which is the one the bucket loop \
              actually calls",
        expected_equivalent: false,
    },
    Mutant {
        name: "dbl-no-y-zero-check",
        file: "curve.glsl",
        from: "    if (fp_is_zero(p.z) || fp_is_zero(p.y)) return p1_zero();",
        to: "    if (fp_is_zero(p.z)) return p1_zero();",
        class: MutantClass::CurveBranch,
        why: "doubling a 2-torsion point",
        // BLS12-381 G1 has odd prime order, so no point other than the identity
        // has Y == 0, and the identity is caught by the Z test. This mutant is
        // here to prove the harness reports equivalence rather than a pass.
        expected_equivalent: true,
    },
    Mutant {
        name: "madd-affine-infinity-ignored",
        file: "curve.glsl",
        from: "    if (q_inf) return p;",
        to: "    if (false) return p;",
        class: MutantClass::CurveBranch,
        why: "an affine (0,0) treated as a real point; the census has an \
              all-bases-infinity case precisely because production has none",
        expected_equivalent: false,
    },
    Mutant {
        name: "madd-identity-z-wrong",
        file: "curve.glsl",
        from: "        r.z = MONT_ONE;",
        to: "        r.z = q.x;",
        class: MutantClass::CurveBranch,
        why: "the accumulator seeded from an affine point with the wrong Z; the \
              first point into every empty bucket takes this path",
        expected_equivalent: false,
    },
    // ----------------------------------------------------------- curve formula
    Mutant {
        name: "dbl-c8-is-c4",
        file: "curve.glsl",
        from: "    Fp c8 = fp_dbl(fp_dbl(fp_dbl(C)));",
        to: "    Fp c8 = fp_dbl(fp_dbl(C));",
        class: MutantClass::CurveFormula,
        why: "one doubling short in dbl-2009-l — an arithmetic slip that is \
              wrong on every non-trivial input",
        expected_equivalent: false,
    },
    Mutant {
        name: "madd-z-missing-hh",
        file: "curve.glsl",
        from: "    r.z = fp_sub(fp_sub(mont_mul(zh, zh), Z1Z1), HH);",
        to: "    r.z = fp_sub(mont_mul(zh, zh), Z1Z1);",
        class: MutantClass::CurveFormula,
        why: "a term dropped from the Z update, which stays projectively \
              plausible and so survives an is-on-curve check",
        expected_equivalent: false,
    },
    // ------------------------------------------------------------------ digits
    Mutant {
        name: "digit-mask-off-by-one",
        file: "msm_common.glsl",
        from: "        mag = v & ((1u << WBITS) - 1u);",
        to: "        mag = v & (1u << WBITS);",
        class: MutantClass::Digit,
        why: "the unsigned window mask wrong, so digits alias and one bucket \
              index is out of range",
        expected_equivalent: false,
    },
    Mutant {
        name: "digit-no-word-straddle",
        file: "msm_common.glsl",
        from: "        if (sh + WBITS > 32u) {\n            uint w1 = word + 1u;\n            uint hi = (w1 < 8u) ? scalars[sbase + w1] : 0u;\n            v |= hi << (32u - sh);\n        }",
        to: "        if (false) {\n            uint w1 = word + 1u;\n            uint hi = (w1 < 8u) ? scalars[sbase + w1] : 0u;\n            v |= hi << (32u - sh);\n        }",
        class: MutantClass::Digit,
        why: "an unsigned window straddling a 32-bit word boundary read only \
              from the low word; no window straddles when WBITS divides 32, \
              which is why the census is run at every width from 2 to 13",
        expected_equivalent: false,
    },
    Mutant {
        name: "booth-no-sign",
        file: "msm_common.glsl",
        from: "        if ((u >> WBITS) != 0u) {",
        to: "        if (false) {",
        class: MutantClass::Digit,
        why: "the Booth recoding's sign test dropped, so every negative digit \
              becomes a large positive one. Signed digits are the DEFAULT \
              recoding, so this is a fault in the shipping path",
        expected_equivalent: false,
    },
    Mutant {
        name: "booth-round-down",
        file: "msm_common.glsl",
        from: "        uint d = (u + (u & 1u)) >> 1;",
        to: "        uint d = u >> 1;",
        class: MutantClass::Digit,
        why: "the Booth recoding's rounding term dropped — the classic \
              radix-2^w recoding slip, wrong on odd windows only",
        expected_equivalent: false,
    },
    // ------------------------------------------------------------ bucket logic
    Mutant {
        name: "accum-skips-last-point",
        file: "k_accum.comp",
        from: "    for (uint k = start; k < end; k++) {",
        to: "    for (uint k = start; k + 1u < end; k++) {",
        class: MutantClass::BucketLogic,
        why: "the classic tail-loop miss, here inside a sub-task's run; \
              invisible at any size where the run happens to be one long",
        expected_equivalent: false,
    },
    Mutant {
        name: "accum-ignores-booth-sign",
        file: "k_accum.comp",
        from: "        if ((e & 1u) != 0u) q.y = fp_neg(q.y);",
        to: "        if (false) q.y = fp_neg(q.y);",
        class: MutantClass::BucketLogic,
        why: "the sign bit carried through the sort ignored at the point of \
              use; adds P where -P was meant, on the recoding that ships",
        expected_equivalent: false,
    },
    Mutant {
        name: "scatter-drops-sign",
        file: "k_scatter.comp",
        from: "    sorted[slot] = (i << 1) | neg;",
        to: "    sorted[slot] = (i << 1);",
        class: MutantClass::BucketLogic,
        why: "the other half of the same fault: the sign never reaches the \
              accumulator because the sort dropped it",
        expected_equivalent: false,
    },
    Mutant {
        name: "ntasks-round-down",
        file: "k_ntasks.comp",
        from: "    ntask[b] = (c + pc.b - 1u) / pc.b;",
        to: "    ntask[b] = c / pc.b;",
        class: MutantClass::BucketLogic,
        why: "the sub-task count rounded down, so every bucket holding fewer \
              than `cap` points gets no sub-task at all and is silently dropped",
        expected_equivalent: false,
    },
    Mutant {
        name: "combine-skips-last-subtask",
        file: "k_combine.comp",
        from: "    for (uint s = s0; s < s1; s++) acc = p1_add(acc, load_part(s));",
        to: "    for (uint s = s0; s + 1u < s1; s++) acc = p1_add(acc, load_part(s));",
        class: MutantClass::BucketLogic,
        why: "a bucket's last sub-task partial dropped — fires only where the \
              skew actually split a bucket, i.e. on the census's ones-heavy calls",
        expected_equivalent: false,
    },
    Mutant {
        name: "reduce-skips-lowest-bucket",
        file: "k_reduce.comp",
        from: "    for (uint j = chi; j > clo; j--) {",
        to: "    for (uint j = chi; j > clo + 1u; j--) {",
        class: MutantClass::BucketLogic,
        why: "the lowest bucket of every chunk dropped from the running sum",
        expected_equivalent: false,
    },
    Mutant {
        name: "reduce-wrong-order",
        file: "k_reduce.comp",
        from: "        running = p1_add(running, bb);\n        acc = p1_add(acc, running);",
        to: "        acc = p1_add(acc, running);\n        running = p1_add(running, bb);",
        class: MutantClass::BucketLogic,
        why: "the running-sum recurrence off by one step, which is the single \
              easiest thing to get wrong in a Pippenger reduction",
        expected_equivalent: false,
    },
    Mutant {
        name: "reduce-drops-chunk-offset",
        file: "k_reduce.comp",
        from: "    if (clo != 0u) acc = p1_add(acc, p1_mul_small(running, clo));",
        to: "    if (false) acc = p1_add(acc, p1_mul_small(running, clo));",
        class: MutantClass::BucketLogic,
        why: "the chunked reduction's base offset dropped. Fires only when the \
              reduction is split into more than one chunk, which it is at every \
              window this backend uses — but not at NBUCKETS <= reduce_chunk",
        expected_equivalent: false,
    },
    // -------------------------------------------------------------------- grid
    Mutant {
        name: "gid-ignores-y-fold",
        file: "grid.glsl",
        from: "    return gl_GlobalInvocationID.y * (gl_NumWorkGroups.x * gl_WorkGroupSize.x)\n         + gl_GlobalInvocationID.x;",
        to: "    return gl_GlobalInvocationID.x;",
        class: MutantClass::Grid,
        why: "the 2-D workgroup-fold defect itself, injected: the kernel-side half of the 2-D \
              workgroup fold removed, so every thread in a folded row aliases \
              row zero. It is the state this crate shipped in before the fix. \
              It is INVISIBLE on any device whose maxComputeWorkGroupCount[0] is \
              large enough that no launch folds — which is every MoltenVK device \
              — and that is exactly why the strength harness runs it under \
              `Gpu::with_max_workgroup_count(65535)` as well as unforced, and \
              reports both",
        expected_equivalent: false,
    },
];
