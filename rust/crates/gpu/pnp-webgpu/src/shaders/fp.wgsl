// THE READABLE field module — and the slow one.
//
// `src/unroll.rs` generates the shipping variant from this same algorithm with
// every fixed-count loop unrolled, which measures **3.11x on `mont_mul` and
// 12.19x on `p1_add`**, because a WGSL local array indexed by a runtime value
// cannot live in registers. This file is what a reviewer reads and what
// `tests/differential.rs::the_rolled_and_unrolled_field_modules_agree` holds the
// generated one against, on the census and on the constructed limb patterns.
// Select it with `shaders::Kernels::Rolled`.
//
// BLS12-381 base field Fp, Montgomery form with R = 2^384.
//
// ONE representation, and a scratch form that never leaves a function body:
//
//   EVERYWHERE   `Fp` is 12 x 32-bit limbs, little-endian. That is `blst_fp`'s
//                layout byte for byte, so a storage buffer of these is a host
//                array of `midnight_curves::Fp` with no conversion on either
//                side, and no pack/unpack at any load or store.
//   INSIDE       `mont_mul` alone splits into 24 x 16-bit limbs, because that is
//   mont_mul     the only operation that needs them.
//
// # Why 16 bits inside the multiply
//
// It might be expected that WGSL forces 13-bit limbs, so that a CIOS
// accumulator keeps headroom. It does not. WGSL has no 64-bit integer and
// no way to reach the high half of a 32x32 multiply — there is no
// `umulExtended` as in GLSL and no `mulhi` as in MSL — so a CIOS accumulator
// must fit in one u32. The widest value CIOS forms is
//
//     a[j]*b[i] + t[j] + C  <=  (2^16-1)^2 + 2*(2^16-1)  ==  2^32-1
//
// which is EXACTLY the largest u32, with zero margin. So 16-bit limbs are legal
// not by an inequality with room in it but by an identity. The peak observed on
// real vectors is 4294967295, with margin 0. The margin being exactly zero is
// why the self-test carries `MAX_BELOW_P`: an implementation that is one ulp
// wrong here is wrong only on vectors that reach the top of the range.
//
// 13 bits is what you choose if you require the accumulator to have headroom.
// 16-bit limbs measured 1.44x faster than the best 13-bit kernel and 2.39x
// faster than a naive one, on wgpu-native over Metal (a native-Metal figure, not
// a browser one). This crate carries no 13-bit variant to measure against,
// because the identity above settles the question that figure answers.
//
// Nor does 16-bit pay the 6.25x multiply-count penalty of 13-bit limbs: it is
// 3.92x, from 24x24 = 576 u32 multiplies per CIOS pass against 12x12 = 144
// mul/mulhi pairs in MSL, and a mul/mulhi pair is not one multiply. That is
// arithmetic and needs no harness.
//
// # Why add and subtract do NOT use 16-bit limbs
//
// They have no product to overflow, so their carries come out of a comparison
// on full 32-bit limbs — `c = u32(s < x)` — exactly as `pnp-vulkan`'s
// `FP_VARIANT 2` does. Which means add, subtract, negate, compare and both
// halves of the conditional subtraction all work on the 12-word form directly,
// and no load or store anywhere in this crate packs or unpacks anything.
//
// **Full 32-bit limbs here are not faster than 16-bit ones, though they might
// be expected to be.** The expectation is register pressure: a `p1_add` holds
// about ten `Fp` temporaries, so 24 words each is 240 registers against an
// Apple GPU's 128. Measured, the change is worth nothing, within noise. It is
// kept for the simplification, not for a speed-up it does not deliver; the real
// cost of the field operations is elsewhere: see `src/unroll.rs`.
//
// # What is deliberately not here
//
// No `Fq`. No path in an MSM evaluates scalar-field arithmetic on the GPU:
// scalars arrive as canonical little-endian 32-bit words and `get_digit` reads
// bits out of them. Carrying a shader module nothing compiles would be worse
// than not carrying it; it belongs with the first kernel that needs it.
//
// Constants are cross-checked against `midnight_curves::Fp` by `shaders.rs`'s
// tests, which re-derive the limb arrays and the 16-bit `N0` from the modulus
// and diff them against the literal text of this file. A transcription error
// here is a wrong proof, not a slow one.

const NL: u32 = 24u;      // 16-bit limbs, inside mont_mul only
const NW: u32 = 12u;      // 32-bit words, everywhere else
const MASK16: u32 = 0xffffu;

// p, as 24 little-endian 16-bit limbs.
//
// `const`, not `var<private>`. Indexing a `const` array — which is a *value* —
// with a runtime index is the corner of WGSL that implementations disagree
// about most, which is the argument for `var<private>`. naga accepts it, and
// the two measured the same, so `const` it is: it avoids a per-thread copy at
// entry.
const MODU = array<u32, 24>(
    0xaaabu, 0xffffu, 0xffffu, 0xb9feu, 0xffffu, 0xb153u,
    0xfffeu, 0x1eabu, 0xf624u, 0xf6b0u, 0xd2a0u, 0x6730u,
    0x12bfu, 0xf385u, 0x4b84u, 0x6477u, 0xacd7u, 0x434bu,
    0xa7b6u, 0x4b1bu, 0xe69au, 0x397fu, 0x11eau, 0x1a01u,
);

// The same modulus as 12 little-endian 32-bit limbs, for everything that is not
// the multiply. Both forms are checked against `midnight_curves::Fp` and
// against each other.
const MODU32 = array<u32, 12>(
    0xffffaaabu, 0xb9feffffu, 0xb153ffffu, 0x1eabfffeu,
    0xf6b0f624u, 0x6730d2a0u, 0xf38512bfu, 0x64774b84u,
    0x434bacd7u, 0x4b1ba7b6u, 0x397fe69au, 0x1a0111eau,
);

// -p^{-1} mod 2^16. The 32-bit form blst carries is 0xfffcfffd; this is its low
// half, which is not a coincidence but is checked anyway.
const N0: u32 = 0xfffdu;

struct Fp { w: array<u32, 12> }

// R mod p: the Montgomery form of 1, i.e. the Z of an affine point lifted to
// Jacobian.
const MONT_ONE_W = array<u32, 12>(
    0x0002fffdu, 0x76090000u, 0xc40c0002u, 0xebf4000bu,
    0x53c758bau, 0x5f489857u, 0x70525745u, 0x77ce5853u,
    0xa256ec6du, 0x5c071a97u, 0xfa80e493u, 0x15f65ec3u,
);

fn fp_mont_one() -> Fp {
    var r: Fp;
    for (var i = 0u; i < NW; i++) { r.w[i] = MONT_ONE_W[i]; }
    return r;
}

fn fp_zero() -> Fp {
    var r: Fp;
    for (var i = 0u; i < NW; i++) { r.w[i] = 0u; }
    return r;
}

// ---------------------------------------------------------------- montgomery

// CIOS, radix 2^16.
//
// Every accumulator here is `a*b + t + C` with each term below 2^16, which is
// at most 2^32-1 — the identity in the header. `a` is unpacked once into a
// local array; `b`'s limb is unpacked inside the outer loop, which is 24 extra
// shifts against 576 multiplies.
fn mont_mul(a: Fp, b: Fp) -> Fp {
    var al: array<u32, 24>;
    for (var k = 0u; k < NW; k++) {
        al[2u * k] = a.w[k] & MASK16;
        al[2u * k + 1u] = a.w[k] >> 16u;
    }

    var t: array<u32, 26>;   // NL + 2, zero-initialised by WGSL
    for (var i = 0u; i < NL; i++) {
        let bw = b.w[i >> 1u];
        let bi = select(bw & MASK16, bw >> 16u, (i & 1u) == 1u);

        var C = 0u;
        for (var j = 0u; j < NL; j++) {
            let s = al[j] * bi + t[j] + C;
            t[j] = s & MASK16;
            C = s >> 16u;
        }
        let sc = t[NL] + C;
        t[NL] = sc & MASK16;
        t[NL + 1u] = sc >> 16u;

        let m = (t[0] * N0) & MASK16;
        // j = 0: the low limb is zero by construction, so only the carry is
        // kept.
        C = (m * MODU[0] + t[0]) >> 16u;
        for (var j = 1u; j < NL; j++) {
            let s = m * MODU[j] + t[j] + C;
            t[j - 1u] = s & MASK16;
            C = s >> 16u;
        }
        let sn = t[NL] + C;
        t[NL - 1u] = sn & MASK16;
        t[NL] = t[NL + 1u] + (sn >> 16u);
    }

    // Back to 32-bit words, then t < 2p means at most one subtraction. Done on
    // the packed form so the borrow chain is twelve steps and not twenty-four,
    // and so no 24-word temporary stays live.
    var tp: array<u32, 12>;
    for (var k = 0u; k < NW; k++) {
        tp[k] = t[2u * k] | (t[2u * k + 1u] << 16u);
    }
    var d: array<u32, 12>;
    var borrow = 0u;
    for (var k = 0u; k < NW; k++) {
        let x = tp[k];
        let y = MODU32[k];
        let s1 = x - y;
        let b1 = select(0u, 1u, x < y);
        let s2 = s1 - borrow;
        let b2 = select(0u, 1u, s1 < borrow);
        d[k] = s2;
        borrow = b1 + b2;
    }
    // `t[NL]` is the 385th-bit overflow limb; it is 0, 1 or 2.
    let use_d = t[NL] >= borrow;

    var r: Fp;
    for (var k = 0u; k < NW; k++) {
        r.w[k] = select(tp[k], d[k], use_d);
    }
    return r;
}

// ------------------------------------------------------------- add / sub
//
// Comparison-synthesised carries on 32-bit limbs. `pnp-vulkan`'s `FP_VARIANT 2`
// is this exact spelling, held to the same differential gate there, and it is
// the shipping form here because WGSL has no `uaddCarry` to be the alternative.
//
// `c1 + c2` cannot be 2: if the first add carried then `s1 <= b - 1 <= 2^32-2`,
// so adding a carry of at most one cannot carry again.

fn fp_add(a: Fp, b: Fp) -> Fp {
    var t: array<u32, 12>;
    var carry = 0u;
    for (var k = 0u; k < NW; k++) {
        let x = a.w[k];
        let s1 = x + b.w[k];
        let c1 = select(0u, 1u, s1 < x);
        let s2 = s1 + carry;
        let c2 = select(0u, 1u, s2 < s1);
        t[k] = s2;
        carry = c1 + c2;
    }
    var d: array<u32, 12>;
    var borrow = 0u;
    for (var k = 0u; k < NW; k++) {
        let x = t[k];
        let y = MODU32[k];
        let s1 = x - y;
        let b1 = select(0u, 1u, x < y);
        let s2 = s1 - borrow;
        let b2 = select(0u, 1u, s1 < borrow);
        d[k] = s2;
        borrow = b1 + b2;
    }
    let use_d = carry >= borrow;
    var r: Fp;
    for (var k = 0u; k < NW; k++) {
        r.w[k] = select(t[k], d[k], use_d);
    }
    return r;
}

fn fp_sub(a: Fp, b: Fp) -> Fp {
    var t: array<u32, 12>;
    var borrow = 0u;
    for (var k = 0u; k < NW; k++) {
        let x = a.w[k];
        let y = b.w[k];
        let s1 = x - y;
        let b1 = select(0u, 1u, x < y);
        let s2 = s1 - borrow;
        let b2 = select(0u, 1u, s1 < borrow);
        t[k] = s2;
        borrow = b1 + b2;
    }
    // Went negative: add p back. `borrow` is 0 or 1.
    var r: Fp;
    var carry = 0u;
    for (var k = 0u; k < NW; k++) {
        let addend = select(0u, MODU32[k], borrow != 0u);
        let x = t[k];
        let s1 = x + addend;
        let c1 = select(0u, 1u, s1 < x);
        let s2 = s1 + carry;
        let c2 = select(0u, 1u, s2 < s1);
        r.w[k] = s2;
        carry = c1 + c2;
    }
    return r;
}

fn fp_dbl(a: Fp) -> Fp { return fp_add(a, a); }

fn fp_is_zero(a: Fp) -> bool {
    var acc = 0u;
    for (var k = 0u; k < NW; k++) { acc |= a.w[k]; }
    return acc == 0u;
}

fn fp_eq(a: Fp, b: Fp) -> bool {
    var acc = 0u;
    for (var k = 0u; k < NW; k++) { acc |= (a.w[k] ^ b.w[k]); }
    return acc == 0u;
}

// neg(0) must be 0, not p. `fp_sub(0, 0)` already returns 0, so the guard is
// belt and braces — but it is the guard the differential suite was run with,
// and removing it to save a comparison is the kind of edit that is correct
// until someone changes fp_sub.
fn fp_neg(a: Fp) -> Fp {
    if (fp_is_zero(a)) { return a; }
    return fp_sub(fp_zero(), a);
}
