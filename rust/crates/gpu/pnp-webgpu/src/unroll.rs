//! The field module, emitted with every fixed-count loop unrolled.
//!
//! # Why this exists, with the measurement that made it exist
//!
//! `shaders/fp.wgsl` is the readable implementation: loops over `array<u32,12>`
//! and `array<u32,24>`, exactly as the GLSL and MSL siblings are written. On a
//! CPU that is free. On this GPU it is not, and the reason is a rule that does
//! not apply on a CPU at all:
//!
//! > **A local array indexed by a runtime value cannot live in registers.**
//!
//! Metal, and every other WGSL backend, puts such an array in the `thread`
//! address space, which on Apple silicon is backed by device memory. `mont_mul`
//! touches `t[j]` 1 152 times and `a[j]` 576 times per call, so the rolled form
//! turns an arithmetic kernel into a memory kernel. Measured: about 190 cycles
//! per instruction, which is what "every operand is a device-memory round trip"
//! looks like.
//!
//! Unrolling replaces `t[j]` with 26 named `let`/`var` bindings, and a named
//! binding is a register. Measured on an Apple-silicon laptop, **wgpu over
//! Metal — not a browser number**, both columns in **one process** so they see
//! the same machine (87–93 % idle throughout):
//!
//! | | threads | rolled | unrolled | gain |
//! |---|---|---|---|---|
//! | `mont_mul` | 2^20 | 171.0 ms | 55.1 ms | **3.11x** |
//! | `fp_add` | 2^20 | 51.9 ms | 45.8 ms | 1.13x |
//! | `p1_add` | 2^18 | 891.0 ms | 73.1 ms | **12.19x** |
//! | `p1_dbl` | 2^18 | 465.3 ms | 70.0 ms | **6.65x** |
//! | `p1_add` | 2^12 | 48.0 ms | 27.0 ms | 1.78x |
//!
//! Three things that table says and a single ratio would not:
//!
//! * **The curve gains far more than the field**, because a `p1_add` holds about
//!   ten `Fp` temporaries and the rolled form had every one of them in memory,
//!   on top of `mont_mul`'s own scratch.
//! * **`fp_add` gains almost nothing** (1.13x). Its arrays are twelve elements
//!   and it is bandwidth-bound at these sizes either way, which is the control
//!   that says the 12.19x is about the arrays and not about unrolling as such.
//! * **At 2^12 threads everything collapses to about 1.8x**, because at that
//!   size the 8 ms fixed submission floor (`examples/submit_floor.rs`) is most of
//!   the wall time. A ratio quoted without its grid size is not a measurement.
//!
//! Three things were tried first and are recorded because each was a plausible
//! story that measurement killed:
//!
//! * **`const` tables instead of `var<private>`.** No difference. Kept as
//!   `const` anyway, because it avoids a per-thread copy at entry and naga
//!   turned out to accept a dynamic index into a const array after all — which
//!   was the whole reason for the `var<private>` in the first place.
//! * **Halving `Fp` from 24 sixteen-bit limbs to 12 thirty-two-bit words.** The
//!   register-pressure story said this should be the fix. It was worth nothing
//!   measurable. It is kept because it removes the pack/unpack at every load and
//!   store, which is a real simplification, but it did not buy speed.
//! * **Deleting `mont_mul`'s `al` and `d` scratch arrays.** Also nothing. The
//!   problem was never how *many* arrays there were.
//!
//! Only building the variant found it. That is the lesson this project keeps
//! paying for and it was paid again here.
//!
//! # Why a Rust generator and not a checked-in unrolled file
//!
//! The unrolled text is 1 100 lines of `s = a17 * bi + t17 + C;`. Checking that
//! in would put the field arithmetic in a form no reviewer can read, and the
//! whole point of `fp.wgsl` is that a reviewer can. So the readable one stays,
//! this one is generated from it in spirit, and
//! `tests/differential.rs::the_rolled_and_unrolled_field_modules_agree` runs
//! **both** through the device and requires bit-identical output on the census.
//! Two implementations, one gate — the same shape `pnp-vulkan` uses for its
//! three `FP_VARIANT`s.
//!
//! It is a Rust `String` and not a `build.rs`, for the same reason
//! `shaders.rs` concatenates at run time: a build script cannot run in a
//! browser, and this must work identically on `wasm32`.

use std::fmt::Write;

/// p, as 24 little-endian 16-bit limbs. Cross-checked against
/// `midnight_curves::Fp` and against [`MODU32`] by this module's tests.
pub const MODU16: [u32; 24] = [
    0xaaab, 0xffff, 0xffff, 0xb9fe, 0xffff, 0xb153, 0xfffe, 0x1eab, 0xf624, 0xf6b0, 0xd2a0, 0x6730,
    0x12bf, 0xf385, 0x4b84, 0x6477, 0xacd7, 0x434b, 0xa7b6, 0x4b1b, 0xe69a, 0x397f, 0x11ea, 0x1a01,
];

/// The same modulus as 12 little-endian 32-bit limbs.
pub const MODU32: [u32; 12] = [
    0xffff_aaab,
    0xb9fe_ffff,
    0xb153_ffff,
    0x1eab_fffe,
    0xf6b0_f624,
    0x6730_d2a0,
    0xf385_12bf,
    0x6477_4b84,
    0x434b_acd7,
    0x4b1b_a7b6,
    0x397f_e69a,
    0x1a01_11ea,
];

/// R mod p: the Montgomery form of 1.
pub const MONT_ONE: [u32; 12] = [
    0x0002_fffd,
    0x7609_0000,
    0xc40c_0002,
    0xebf4_000b,
    0x53c7_58ba,
    0x5f48_9857,
    0x7052_5745,
    0x77ce_5853,
    0xa256_ec6d,
    0x5c07_1a97,
    0xfa80_e493,
    0x15f6_5ec3,
];

/// -p^{-1} mod 2^16.
pub const N0: u32 = 0xfffd;

const NL: usize = 24;
const NW: usize = 12;

/// The whole field module, unrolled. Same names and same semantics as
/// `shaders/fp.wgsl`, so `curve.wgsl` and `msm.wgsl` cannot tell them apart.
#[allow(clippy::needless_range_loop)]
pub fn field_module() -> String {
    let mut s = String::with_capacity(64 * 1024);
    s.push_str(HEADER);
    emit_consts(&mut s);
    emit_mont_mul(&mut s);
    emit_add(&mut s);
    emit_sub(&mut s);
    emit_rest(&mut s);
    s
}

const HEADER: &str = "\
// GENERATED by pnp_webgpu::unroll. Do not edit; edit shaders/fp.wgsl, which is
// the readable implementation this one is required to agree with bit for bit.
//
// Every loop here is unrolled because a WGSL local array indexed by a runtime
// value cannot live in registers: it goes to the `thread` address space, which
// on this hardware is device memory. Rolled, `mont_mul` makes 1 152 device
// accesses per call. See src/unroll.rs for the measurement.

";

fn emit_consts(s: &mut String) {
    s.push_str("struct Fp { w: array<u32, 12> }\n\n");
    let _ = writeln!(s, "const N0: u32 = 0x{N0:04x}u;");
    s.push_str("const MODU32 = array<u32, 12>(");
    for (i, w) in MODU32.iter().enumerate() {
        let _ = write!(s, "{}0x{w:08x}u", if i == 0 { "" } else { ", " });
    }
    s.push_str(");\n\n");
}

/// `fp.w[k]`'s 16-bit limb `j`, as an expression.
fn limb_of(v: &str, j: usize) -> String {
    if j.is_multiple_of(2) {
        format!("({v}.w[{}] & 0xffffu)", j / 2)
    } else {
        format!("({v}.w[{}] >> 16u)", j / 2)
    }
}

#[allow(clippy::needless_range_loop)]
fn emit_mont_mul(s: &mut String) {
    s.push_str(
        "\
// CIOS, radix 2^16. Every accumulator is `a*b + t + C` with each term below
// 2^16, which is at most (2^16-1)^2 + 2*(2^16-1) == 2^32-1 exactly: the identity
// that makes 16-bit limbs legal in a language with no 64-bit integer. Margin
// zero, which is why `MAX_BELOW_P` is in the self-test's vector set.
fn mont_mul(a: Fp, b: Fp) -> Fp {\n",
    );
    for j in 0..NL {
        let _ = writeln!(s, "    let a{j} = {};", limb_of("a", j));
    }
    for j in 0..NL + 2 {
        let _ = writeln!(s, "    var t{j} = 0u;");
    }
    s.push_str("    var C = 0u;\n    var s = 0u;\n    var m = 0u;\n    var bi = 0u;\n");
    // The outer loop stays a loop: its only array access is `b.w[i >> 1]`, which
    // is 24 loads per call against the inner loops' 1 152, and rolling it keeps
    // the generated text — and the browser's shader compile — a fiftieth of the
    // size.
    s.push_str(
        "    // The OUTER loop is deliberately still a loop. Its only dynamic\n\
         \x20   // index is `b.w[i >> 1u]`, which is 24 loads per call against the\n\
         \x20   // inner loops' 1 152 — and rolling it keeps this function, and\n\
         \x20   // therefore the browser's shader compile, a fiftieth of the size.\n\
         \x20   for (var i = 0u; i < 24u; i++) {\n\
         \x20       let bw = b.w[i >> 1u];\n\
         \x20       bi = select(bw & 0xffffu, bw >> 16u, (i & 1u) == 1u);\n\
         \x20       C = 0u;\n",
    );
    for j in 0..NL {
        let _ = writeln!(
            s,
            "        s = a{j} * bi + t{j} + C; t{j} = s & 0xffffu; C = s >> 16u;"
        );
    }
    let _ = writeln!(
        s,
        "        s = t{NL} + C; t{NL} = s & 0xffffu; t{} = s >> 16u;",
        NL + 1
    );
    let _ = writeln!(s, "        m = (t0 * N0) & 0xffffu;");
    let _ = writeln!(
        s,
        "        C = (m * 0x{:04x}u + t0) >> 16u;   // the low limb is zero by construction",
        MODU16[0]
    );
    for j in 1..NL {
        let _ = writeln!(
            s,
            "        s = m * 0x{:04x}u + t{j} + C; t{} = s & 0xffffu; C = s >> 16u;",
            MODU16[j],
            j - 1
        );
    }
    let _ = writeln!(
        s,
        "        s = t{NL} + C; t{} = s & 0xffffu; t{NL} = t{} + (s >> 16u);",
        NL - 1,
        NL + 1
    );
    s.push_str("    }\n");

    // Conditional subtraction, twice: once to find the borrow, once to write.
    // No `d` array, so nothing here reaches memory either.
    s.push_str(
        "    // t < 2p, so at most one subtraction. Two passes and no scratch\n\
         \x20   // array: the first decides, the second writes.\n\
         \x20   var borrow = 0u;\n\
         \x20   var x = 0u;\n\
         \x20   var s1 = 0u;\n\
         \x20   var s2 = 0u;\n\
         \x20   var b1 = 0u;\n\
         \x20   var b2 = 0u;\n",
    );
    for k in 0..NW {
        let _ = writeln!(
            s,
            "    x = t{} | (t{} << 16u); s1 = x - 0x{:08x}u; b1 = select(0u, 1u, x < 0x{:08x}u); \
             s2 = s1 - borrow; b2 = select(0u, 1u, s1 < borrow); borrow = b1 + b2;",
            2 * k,
            2 * k + 1,
            MODU32[k],
            MODU32[k]
        );
    }
    let _ = writeln!(
        s,
        "    let sub = t{NL} >= borrow;   // t{NL} is the 385th-bit overflow limb: 0, 1 or 2"
    );
    s.push_str("    var r: Fp;\n    borrow = 0u;\n");
    for k in 0..NW {
        let _ = writeln!(
            s,
            "    x = t{} | (t{} << 16u); let y{k} = select(0u, 0x{:08x}u, sub); s1 = x - y{k}; \
             b1 = select(0u, 1u, x < y{k}); s2 = s1 - borrow; b2 = select(0u, 1u, s1 < borrow); \
             r.w[{k}] = s2; borrow = b1 + b2;",
            2 * k,
            2 * k + 1,
            MODU32[k]
        );
    }
    s.push_str("    return r;\n}\n\n");
}

#[allow(clippy::needless_range_loop)]
fn emit_add(s: &mut String) {
    s.push_str(
        "\
// Comparison-synthesised carries on 32-bit limbs. WGSL has no `uaddCarry`, and
// add has no product to overflow, so it never needs 16-bit limbs at all.
// `c1 + c2` cannot be 2: if the first add carried then s1 <= b - 1 <= 2^32-2, so
// adding a carry of at most one cannot carry again.
fn fp_add(a: Fp, b: Fp) -> Fp {\n",
    );
    s.push_str("    var carry = 0u;\n    var s1 = 0u;\n    var s2 = 0u;\n    var c1 = 0u;\n    var c2 = 0u;\n");
    for k in 0..NW {
        let _ = writeln!(
            s,
            "    s1 = a.w[{k}] + b.w[{k}]; c1 = select(0u, 1u, s1 < a.w[{k}]); s2 = s1 + carry; \
             c2 = select(0u, 1u, s2 < s1); let t{k} = s2; carry = c1 + c2;"
        );
    }
    s.push_str("    var borrow = 0u;\n    var x = 0u;\n    var b1 = 0u;\n    var b2 = 0u;\n");
    for k in 0..NW {
        let _ = writeln!(
            s,
            "    x = t{k}; s1 = x - 0x{:08x}u; b1 = select(0u, 1u, x < 0x{:08x}u); s2 = s1 - borrow; \
             b2 = select(0u, 1u, s1 < borrow); let d{k} = s2; borrow = b1 + b2;",
            MODU32[k], MODU32[k]
        );
    }
    s.push_str("    let use_d = carry >= borrow;\n    var r: Fp;\n");
    for k in 0..NW {
        let _ = writeln!(s, "    r.w[{k}] = select(t{k}, d{k}, use_d);");
    }
    s.push_str("    return r;\n}\n\n");
}

#[allow(clippy::needless_range_loop)]
fn emit_sub(s: &mut String) {
    s.push_str("fn fp_sub(a: Fp, b: Fp) -> Fp {\n");
    s.push_str("    var borrow = 0u;\n    var s1 = 0u;\n    var s2 = 0u;\n    var b1 = 0u;\n    var b2 = 0u;\n");
    for k in 0..NW {
        let _ = writeln!(
            s,
            "    s1 = a.w[{k}] - b.w[{k}]; b1 = select(0u, 1u, a.w[{k}] < b.w[{k}]); s2 = s1 - borrow; \
             b2 = select(0u, 1u, s1 < borrow); let t{k} = s2; borrow = b1 + b2;"
        );
    }
    s.push_str(
        "    // Went negative: add p back. `borrow` is 0 or 1.\n\
         \x20   var r: Fp;\n\
         \x20   var carry = 0u;\n\
         \x20   var c1 = 0u;\n\
         \x20   var c2 = 0u;\n\
         \x20   var addend = 0u;\n",
    );
    for k in 0..NW {
        let _ = writeln!(
            s,
            "    addend = select(0u, 0x{:08x}u, borrow != 0u); s1 = t{k} + addend; \
             c1 = select(0u, 1u, s1 < t{k}); s2 = s1 + carry; c2 = select(0u, 1u, s2 < s1); \
             r.w[{k}] = s2; carry = c1 + c2;",
            MODU32[k]
        );
    }
    s.push_str("    return r;\n}\n\n");
}

#[allow(clippy::needless_range_loop)]
fn emit_rest(s: &mut String) {
    s.push_str("fn fp_zero() -> Fp {\n    var r: Fp;\n");
    for k in 0..NW {
        let _ = writeln!(s, "    r.w[{k}] = 0u;");
    }
    s.push_str("    return r;\n}\n\n");

    s.push_str("fn fp_mont_one() -> Fp {\n    var r: Fp;\n");
    for k in 0..NW {
        let _ = writeln!(s, "    r.w[{k}] = 0x{:08x}u;", MONT_ONE[k]);
    }
    s.push_str("    return r;\n}\n\n");

    s.push_str("fn fp_dbl(a: Fp) -> Fp { return fp_add(a, a); }\n\n");

    s.push_str("fn fp_is_zero(a: Fp) -> bool {\n    return (");
    for k in 0..NW {
        let _ = write!(s, "{}a.w[{k}]", if k == 0 { "" } else { " | " });
    }
    s.push_str(") == 0u;\n}\n\n");

    s.push_str("fn fp_eq(a: Fp, b: Fp) -> bool {\n    return (");
    for k in 0..NW {
        let _ = write!(
            s,
            "{}(a.w[{k}] ^ b.w[{k}])",
            if k == 0 { "" } else { " | " }
        );
    }
    s.push_str(") == 0u;\n}\n\n");

    s.push_str(
        "\
// neg(0) must be 0, not p. `fp_sub(0, 0)` already returns 0, so the guard is
// belt and braces — but it is the guard the differential suite was run with.
fn fp_neg(a: Fp) -> Fp {
    if (fp_is_zero(a)) { return a; }
    return fp_sub(fp_zero(), a);
}
",
    );
}

/// The load and store helpers, unrolled, for a flat `array<u32>` binding.
///
/// These are generated for the same reason `mont_mul` is: `for (var k = 0u; k <
/// 12u; k++) { r.x.w[k] = buf[b + k]; }` indexes a local `Fp` with a runtime
/// value, which puts the whole point in device memory before a single field
/// operation touches it.
pub fn accessors() -> String {
    let mut s = String::with_capacity(8 * 1024);
    s.push_str(
        "\
// GENERATED by pnp_webgpu::unroll::accessors. Unrolled for the same reason the
// field module is: indexing a local `Fp` with a runtime value puts the point in
// device memory.

",
    );
    let load_p1 = |s: &mut String, name: &str, buf: &str| {
        let _ = writeln!(
            s,
            "fn {name}(i: u32) -> P1 {{\n    let b = i * 36u;\n    var r: P1;"
        );
        for k in 0..NW {
            let _ = writeln!(s, "    r.x.w[{k}] = {buf}[b + {k}u];");
        }
        for k in 0..NW {
            let _ = writeln!(s, "    r.y.w[{k}] = {buf}[b + {}u];", 12 + k);
        }
        for k in 0..NW {
            let _ = writeln!(s, "    r.z.w[{k}] = {buf}[b + {}u];", 24 + k);
        }
        s.push_str("    return r;\n}\n\n");
    };
    let store_p1 = |s: &mut String, name: &str, buf: &str| {
        let _ = writeln!(s, "fn {name}(i: u32, v: P1) {{\n    let b = i * 36u;");
        for k in 0..NW {
            let _ = writeln!(s, "    {buf}[b + {k}u] = v.x.w[{k}];");
        }
        for k in 0..NW {
            let _ = writeln!(s, "    {buf}[b + {}u] = v.y.w[{k}];", 12 + k);
        }
        for k in 0..NW {
            let _ = writeln!(s, "    {buf}[b + {}u] = v.z.w[{k}];", 24 + k);
        }
        s.push_str("}\n\n");
    };

    s.push_str("fn load_base(i: u32) -> P1A {\n    let b = i * 24u;\n    var r: P1A;\n");
    for k in 0..NW {
        let _ = writeln!(s, "    r.x.w[{k}] = bases[b + {k}u];");
    }
    for k in 0..NW {
        let _ = writeln!(s, "    r.y.w[{k}] = bases[b + {}u];", 12 + k);
    }
    s.push_str("    return r;\n}\n\n");

    load_p1(&mut s, "load_p1_bkt", "bkt");
    store_p1(&mut s, "store_p1_bkt", "bkt");
    load_p1(&mut s, "load_p1_part", "part");
    store_p1(&mut s, "store_p1_part", "part");
    load_p1(&mut s, "load_p1_out", "outp");
    store_p1(&mut s, "store_p1_out", "outp");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn as_words(x: &midnight_curves::Fp) -> [u32; 12] {
        // SAFETY: `Fp` is #[repr(transparent)] over six little-endian 64-bit
        // Montgomery limbs.
        unsafe { std::mem::transmute_copy(x) }
    }

    /// The generator's constants are the field's, and its two spellings of the
    /// modulus agree.
    ///
    /// The generator bakes these into 1 100 lines of literals, so a wrong nibble
    /// here is a backend that computes in the wrong field — self-consistently,
    /// with every proof wrong and nothing to say so.
    #[test]
    fn the_generators_constants_are_the_fields() {
        use ff::Field;
        let split: Vec<u32> = MODU32.iter().flat_map(|x| [x & 0xffff, x >> 16]).collect();
        assert_eq!(split, MODU16.to_vec(), "the two moduli disagree");
        assert_eq!(
            MONT_ONE.to_vec(),
            as_words(&midnight_curves::Fp::ONE).to_vec(),
            "MONT_ONE is not Fp::ONE"
        );
        assert_eq!(
            MODU32[0].wrapping_mul(N0) & 0xffff,
            0xffff,
            "N0 does not invert p mod 2^16"
        );
        // And the modulus really is the modulus: its limb pattern reduces to
        // zero.
        let p: midnight_curves::Fp = unsafe { std::mem::transmute_copy(&MODU32) };
        assert_eq!(p * midnight_curves::Fp::ONE, midnight_curves::Fp::ZERO);
    }

    /// The generated text has every function the rolled module has.
    ///
    /// `curve.wgsl` and `msm.wgsl` are written against one interface and must
    /// not be able to tell which implementation they were linked with. A missing
    /// function is a shader-compile error rather than a wrong answer, but it is
    /// an error a test should find before a device does.
    #[test]
    fn the_generated_module_defines_the_whole_interface() {
        let g = field_module();
        for f in [
            "fn mont_mul(a: Fp, b: Fp) -> Fp",
            "fn fp_add(a: Fp, b: Fp) -> Fp",
            "fn fp_sub(a: Fp, b: Fp) -> Fp",
            "fn fp_dbl(a: Fp) -> Fp",
            "fn fp_neg(a: Fp) -> Fp",
            "fn fp_is_zero(a: Fp) -> bool",
            "fn fp_eq(a: Fp, b: Fp) -> bool",
            "fn fp_zero() -> Fp",
            "fn fp_mont_one() -> Fp",
            "struct Fp { w: array<u32, 12> }",
        ] {
            assert!(g.contains(f), "the generated field module is missing `{f}`");
            assert!(
                crate::shaders::FP.contains(f),
                "the rolled field module is missing `{f}`"
            );
        }
        let a = accessors();
        for f in [
            "fn load_base(i: u32) -> P1A",
            "fn load_p1_bkt(i: u32) -> P1",
            "fn store_p1_bkt(i: u32, v: P1)",
            "fn load_p1_part(i: u32) -> P1",
            "fn store_p1_part(i: u32, v: P1)",
            "fn store_p1_out(i: u32, v: P1)",
        ] {
            assert!(a.contains(f), "the generated accessors are missing `{f}`");
        }
    }

    /// Nothing generated indexes a local array with a runtime value.
    ///
    /// This is the whole property the module exists for, so it is checked rather
    /// than assumed: one `for` loop left in `mont_mul` over `t` would put the
    /// accumulator back in device memory and cost the 3.4x again, silently and
    /// with no test failing.
    ///
    /// The one permitted exception is the outer CIOS loop's `b.w[i >> 1u]`,
    /// which is 24 loads per call and is what keeps the generated text small.
    #[test]
    fn the_generated_field_module_has_one_dynamic_index_and_names_it() {
        let g = field_module();
        let loops = g.matches("for (").count();
        assert_eq!(
            loops, 1,
            "the generated field module should contain exactly one loop (CIOS's outer), found {loops}"
        );
        assert!(g.contains("b.w[i >> 1u]"));
        assert_eq!(
            accessors().matches("for (").count(),
            0,
            "the generated accessors should contain no loops at all"
        );
    }

    /// It is big, and that is a cost worth being able to see.
    #[test]
    fn the_generated_module_is_the_size_it_should_be() {
        let g = field_module();
        let lines = g.lines().count();
        assert!(
            (150..1400).contains(&lines),
            "the generated field module is {lines} lines, which is not the \
             hundreds this generator should produce — check the emitters"
        );
    }
}
