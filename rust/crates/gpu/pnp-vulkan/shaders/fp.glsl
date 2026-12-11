// THE field module. BLS12-381 base field Fp: 12 x 32-bit limbs, little-endian,
// Montgomery form with R = 2^384. Constants cross-checked against
// midnight-curves 0.2.0, src/bls12_381/fp.rs, the published crate (MODULUS_32
// and R).
//
// This is the one field module every kernel includes. A second copy is a
// redefinition error wherever the two are concatenated, and copies drift (a
// carry fold spelled `hi += c1; hi += c2; C = hi` where this file writes
// `C = hi + c1 + c2`; an `fp_neg` without the is-zero guard). It is held
// against `midnight_curves::Fp` on millions of random pairs plus constructed
// limb patterns.
//
// NO 64-BIT INTEGERS ON THE SHIPPING PATH. `shaderInt64` is reported by about a
// third of Android devices and SwiftShader reports it false, so the shipping
// variant may not require it. What replaces it is the thing SPIR-V has and MSL
// does not: OpIAddCarry, OpISubBorrow and OpUMulExtended are core SPIR-V 1.0 /
// Vulkan 1.0, no extension and no capability bit, spelled uaddCarry(),
// usubBorrow() and umulExtended() in GLSL.
//
//   FP_VARIANT 0  native: umulExtended + uaddCarry + usubBorrow. SHIPS.
//   FP_VARIANT 1  the 64-bit-accumulator idiom that won on Metal by 1.49x.
//                 REQUIRES shaderInt64. Research, never the default.
//   FP_VARIANT 2  control: comparison-synthesised carries. umulExtended still
//                 supplies the product, because GLSL has no other way to reach
//                 the high half of a 32x32 multiply without int64 — so this
//                 variant isolates the CARRY idiom specifically, which is the
//                 question actually being asked.
//
// All three compute the same function on the same representation and must
// produce bit-identical output. `tests/differential.rs` enforces that against
// midnight-curves, and every variant is held to the same gate, so which one a
// device runs can only change the speed and never the bits.

#ifndef PNP_FP_GLSL
#define PNP_FP_GLSL

// THE FORM THE DRIVER IS HANDED. With PNP_LIMB_UNROLL (build.rs
// sets it for the shipping set) every limb loop below is marked for unrolling
// and spirv-opt unrolls it before the module ships, except the outer loop of
// mont_mul, which stays a loop; build.rs then marks mont_mul DontInline. What
// the driver gets is the data's own loops, straight-line limb code, and one
// mont_mul a kernel. The arithmetic is the same - only its shape changes.
//
// The plain form (every limb loop a loop, every function inlined by the
// driver) is what two mobile GPU compilers, of different families, could not
// take: one unrolled the ~400 loops k_accum has once inlined, ran its process
// out of memory mappings (65 k, 3.4 GB) and failed; the other got p1_mul_small
// wrong and hung in k_reduce. In this form both build every kernel (in 37-53 s,
// the largest 16-22 s) and agree with the CPU. With every limb loop unrolled
// and every call left to the driver to inline, the first built k_accum in 30 s
// and k_combine in 196 s and had not finished k_reduce when it was stopped; the
// second had not finished k_fold after 140 s.
#if defined(PNP_LIMB_UNROLL) && PNP_LIMB_UNROLL
#extension GL_EXT_control_flow_attributes : require
#define LIMB_UNROLL [[unroll]]
#define LIMB_LOOP [[dont_unroll]]
#else
#define LIMB_UNROLL
#define LIMB_LOOP
#endif

#ifndef FP_VARIANT
#define FP_VARIANT 0
#endif

#if FP_VARIANT == 1
#extension GL_ARB_gpu_shader_int64 : require
#endif

#define NL 12

const uint MODU[NL] = uint[NL](
    0xffffaaabu, 0xb9feffffu, 0xb153ffffu, 0x1eabfffeu,
    0xf6b0f624u, 0x6730d2a0u, 0xf38512bfu, 0x64774b84u,
    0x434bacd7u, 0x4b1ba7b6u, 0x397fe69au, 0x1a0111eau
);

// -p^{-1} mod 2^32 (the low 32 bits of blst's 64-bit 0x89f3fffcfffcfffd).
const uint N0 = 0xfffcfffdu;

struct Fp { uint l[NL]; };

// R mod p: the Montgomery form of 1, i.e. the Z of an affine point lifted to
// Jacobian.
const Fp MONT_ONE = Fp(uint[NL](
    0x0002fffdu, 0x76090000u, 0xc40c0002u, 0xebf4000bu,
    0x53c758bau, 0x5f489857u, 0x70525745u, 0x77ce5853u,
    0xa256ec6du, 0x5c071a97u, 0xfa80e493u, 0x15f65ec3u
));

// ---------------------------------------------------------------- montgomery

#if FP_VARIANT == 0

// Native. `umulExtended` is one OpUMulExtended, `uaddCarry` one OpIAddCarry.
//
// The carry accumulation `hi = hi + c1 + c2` cannot overflow: the widest value
// formed is a[j]*bi + t[j] + C <= (2^32-1)^2 + 2*(2^32-1) = 2^64-1, so its high
// word is at most 2^32-1 and adding two carries to it stays inside 32 bits.
Fp mont_mul(Fp a, Fp b) {
    uint t[NL + 2];
    LIMB_UNROLL for (int i = 0; i < NL + 2; i++) t[i] = 0u;

    LIMB_LOOP for (int i = 0; i < NL; i++) {
        uint bi = b.l[i];
        uint C = 0u;
        LIMB_UNROLL for (int j = 0; j < NL; j++) {
            uint hi, lo, c1, c2;
            umulExtended(a.l[j], bi, hi, lo);
            lo = uaddCarry(lo, t[j], c1);
            lo = uaddCarry(lo, C, c2);
            hi = hi + c1 + c2;
            t[j] = lo;
            C = hi;
        }
        uint ct;
        t[NL] = uaddCarry(t[NL], C, ct);
        t[NL + 1] = ct;

        uint m = t[0] * N0;
        {
            uint hi, lo, c1;
            umulExtended(m, MODU[0], hi, lo);
            lo = uaddCarry(lo, t[0], c1);   // low word is zero by construction
            C = hi + c1;
        }
        LIMB_UNROLL for (int j = 1; j < NL; j++) {
            uint hi, lo, c1, c2;
            umulExtended(m, MODU[j], hi, lo);
            lo = uaddCarry(lo, t[j], c1);
            lo = uaddCarry(lo, C, c2);
            hi = hi + c1 + c2;
            t[j - 1] = lo;
            C = hi;
        }
        uint cn;
        t[NL - 1] = uaddCarry(t[NL], C, cn);
        t[NL] = t[NL + 1] + cn;
    }

    // t < 2p, so at most one subtraction.
    uint d[NL];
    uint borrow = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint b1, b2;
        uint s = usubBorrow(t[i], MODU[i], b1);
        d[i] = usubBorrow(s, borrow, b2);
        borrow = b1 + b2;
    }
    bool mm_use_d = (t[NL] >= borrow);

    Fp r;
    LIMB_UNROLL for (int i = 0; i < NL; i++) r.l[i] = mm_use_d ? d[i] : t[i];
    return r;
}

#elif FP_VARIANT == 1

// The Metal winner, transliterated. `uint64_t` is never multiplied by another
// `uint64_t` — it is only the accumulator, exactly as in fp.metal, which is why
// widening the limbs to 6 x 64 was measured at 0.84x there and is not attempted
// here.
Fp mont_mul(Fp a, Fp b) {
    uint t[NL + 2];
    LIMB_UNROLL for (int i = 0; i < NL + 2; i++) t[i] = 0u;

    LIMB_LOOP for (int i = 0; i < NL; i++) {
        uint bi = b.l[i];
        uint64_t C = 0UL;
        LIMB_UNROLL for (int j = 0; j < NL; j++) {
            uint64_t s = uint64_t(a.l[j]) * uint64_t(bi) + uint64_t(t[j]) + C;
            t[j] = uint(s);
            C = s >> 32;
        }
        uint64_t sc = uint64_t(t[NL]) + C;
        t[NL] = uint(sc);
        t[NL + 1] = uint(sc >> 32);

        uint m = t[0] * N0;
        {
            uint64_t s0 = uint64_t(m) * uint64_t(MODU[0]) + uint64_t(t[0]);
            C = s0 >> 32;
        }
        LIMB_UNROLL for (int j = 1; j < NL; j++) {
            uint64_t s = uint64_t(m) * uint64_t(MODU[j]) + uint64_t(t[j]) + C;
            t[j - 1] = uint(s);
            C = s >> 32;
        }
        uint64_t sn = uint64_t(t[NL]) + C;
        t[NL - 1] = uint(sn);
        t[NL] = t[NL + 1] + uint(sn >> 32);
    }

    uint d[NL];
    uint borrow = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint x = t[i], y = MODU[i];
        uint s = x - y;       uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        d[i] = s2;
        borrow = b1 + b2;
    }
    bool mm64_use_d = (t[NL] >= borrow);

    Fp r;
    LIMB_UNROLL for (int i = 0; i < NL; i++) r.l[i] = mm64_use_d ? d[i] : t[i];
    return r;
}

#else

// Control. Same CIOS, same product source, carries built with comparisons.
Fp mont_mul(Fp a, Fp b) {
    uint t[NL + 2];
    LIMB_UNROLL for (int i = 0; i < NL + 2; i++) t[i] = 0u;

    LIMB_LOOP for (int i = 0; i < NL; i++) {
        uint bi = b.l[i];
        uint C = 0u;
        LIMB_UNROLL for (int j = 0; j < NL; j++) {
            uint hi, lo;
            umulExtended(a.l[j], bi, hi, lo);
            uint s = lo + t[j];  hi += (s < lo) ? 1u : 0u;
            uint s2 = s + C;     hi += (s2 < s) ? 1u : 0u;
            t[j] = s2;
            C = hi;
        }
        uint sc = t[NL] + C;
        t[NL + 1] = (sc < t[NL]) ? 1u : 0u;
        t[NL] = sc;

        uint m = t[0] * N0;
        {
            uint hi, lo;
            umulExtended(m, MODU[0], hi, lo);
            uint s = lo + t[0];  hi += (s < lo) ? 1u : 0u;
            C = hi;
        }
        LIMB_UNROLL for (int j = 1; j < NL; j++) {
            uint hi, lo;
            umulExtended(m, MODU[j], hi, lo);
            uint s = lo + t[j];  hi += (s < lo) ? 1u : 0u;
            uint s2 = s + C;     hi += (s2 < s) ? 1u : 0u;
            t[j - 1] = s2;
            C = hi;
        }
        uint sn = t[NL] + C;
        uint cn = (sn < t[NL]) ? 1u : 0u;
        t[NL - 1] = sn;
        t[NL] = t[NL + 1] + cn;
    }

    uint d[NL];
    uint borrow = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint x = t[i], y = MODU[i];
        uint s = x - y;       uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        d[i] = s2;
        borrow = b1 + b2;
    }
    bool mmc_use_d = (t[NL] >= borrow);

    Fp r;
    LIMB_UNROLL for (int i = 0; i < NL; i++) r.l[i] = mmc_use_d ? d[i] : t[i];
    return r;
}

#endif

// ------------------------------------------------------------- add / sub
//
// Addition is nothing but carries, so it is the purest test of the idiom and
// gets the same variant treatment. FP_VARIANT 1 shares the native path here:
// there is no 64-bit accumulator idiom for a pure add chain that is not just
// the same carry chain wearing a wider type.

#if FP_VARIANT == 2

Fp fp_add(Fp a, Fp b) {
    uint t[NL];
    uint carry = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint s = a.l[i] + b.l[i]; uint c1 = (s < a.l[i]) ? 1u : 0u;
        uint s2 = s + carry;      uint c2 = (s2 < s) ? 1u : 0u;
        t[i] = s2;
        carry = c1 + c2;
    }
    uint d[NL];
    uint borrow = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint x = t[i], y = MODU[i];
        uint s = x - y;       uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        d[i] = s2; borrow = b1 + b2;
    }
    bool adc_use_d = (carry >= borrow);
    Fp r;
    LIMB_UNROLL for (int i = 0; i < NL; i++) r.l[i] = adc_use_d ? d[i] : t[i];
    return r;
}

Fp fp_sub(Fp a, Fp b) {
    uint t[NL];
    uint borrow = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint x = a.l[i], y = b.l[i];
        uint s = x - y;       uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        t[i] = s2;
        borrow = b1 + b2;
    }
    uint carry = 0u;
    Fp r;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint addend = (borrow != 0u) ? MODU[i] : 0u;
        uint s = t[i] + addend;  uint c1 = (s < t[i]) ? 1u : 0u;
        uint s2 = s + carry;     uint c2 = (s2 < s) ? 1u : 0u;
        r.l[i] = s2; carry = c1 + c2;
    }
    return r;
}

#else

Fp fp_add(Fp a, Fp b) {
    uint t[NL];
    uint carry = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint c1, c2;
        uint s = uaddCarry(a.l[i], b.l[i], c1);
        uint s2 = uaddCarry(s, carry, c2);
        t[i] = s2;
        carry = c1 + c2;
    }
    uint d[NL];
    uint borrow = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint b1, b2;
        uint s = usubBorrow(t[i], MODU[i], b1);
        d[i] = usubBorrow(s, borrow, b2);
        borrow = b1 + b2;
    }
    bool ad_use_d = (carry >= borrow);
    Fp r;
    LIMB_UNROLL for (int i = 0; i < NL; i++) r.l[i] = ad_use_d ? d[i] : t[i];
    return r;
}

Fp fp_sub(Fp a, Fp b) {
    uint t[NL];
    uint borrow = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint b1, b2;
        uint s = usubBorrow(a.l[i], b.l[i], b1);
        uint s2 = usubBorrow(s, borrow, b2);
        t[i] = s2;
        borrow = b1 + b2;
    }
    // Went negative: add p back. `borrow` is 0 or 1.
    uint carry = 0u;
    Fp r;
    LIMB_UNROLL for (int i = 0; i < NL; i++) {
        uint addend = (borrow != 0u) ? MODU[i] : 0u;
        uint c1, c2;
        uint s = uaddCarry(t[i], addend, c1);
        r.l[i] = uaddCarry(s, carry, c2);
        carry = c1 + c2;
    }
    return r;
}

#endif

Fp fp_dbl(Fp a) { return fp_add(a, a); }

bool fp_is_zero(Fp a) {
    uint acc = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) acc |= a.l[i];
    return acc == 0u;
}

bool fp_eq(Fp a, Fp b) {
    uint acc = 0u;
    LIMB_UNROLL for (int i = 0; i < NL; i++) acc |= (a.l[i] ^ b.l[i]);
    return acc == 0u;
}

Fp fp_zero() { Fp r; LIMB_UNROLL for (int i = 0; i < NL; i++) r.l[i] = 0u; return r; }

// neg(0) must be 0, not p. `fp_sub(0, 0)` already returns 0, so the guard is
// belt and braces — but it is the guard the differential suite is run with, and
// removing it to save a comparison is the kind of edit that is correct until
// someone changes fp_sub.
Fp fp_neg(Fp a) { return fp_is_zero(a) ? a : fp_sub(fp_zero(), a); }

// The Montgomery one as a function: one line rather than a second name for
// MONT_ONE spread through the callers.
Fp fp_one_mont() { return MONT_ONE; }

// Load/store helpers for a flat uint array of 12-limb elements.
#define FP_LOAD(buf, idx, dst)  { LIMB_UNROLL for (int _k = 0; _k < NL; _k++) (dst).l[_k] = (buf)[(idx) * 12u + uint(_k)]; }
#define FP_STORE(buf, idx, src) { LIMB_UNROLL for (int _k = 0; _k < NL; _k++) (buf)[(idx) * 12u + uint(_k)] = (src).l[_k]; }

#endif // PNP_FP_GLSL
