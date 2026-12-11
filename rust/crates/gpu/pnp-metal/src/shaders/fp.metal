#include <metal_stdlib>
using namespace metal;

// BLS12-381 base field Fp, 12 x 32-bit limbs, little-endian, Montgomery form
// with R = 2^384. Constants cross-checked against
// midnight-curves 0.2.0, src/bls12_381/fp.rs, the published crate.

#define NL 12

constant uint MODU[NL] = {
    0xffffaaabu, 0xb9feffffu, 0xb153ffffu, 0x1eabfffeu,
    0xf6b0f624u, 0x6730d2a0u, 0xf38512bfu, 0x64774b84u,
    0x434bacd7u, 0x4b1ba7b6u, 0x397fe69au, 0x1a0111eau
};

// -p^{-1} mod 2^32  (== low 32 bits of blst's 64-bit 0x89f3fffcfffcfffd)
constant uint N0 = 0xfffcfffdu;

struct Fp { uint l[NL]; };

// R = 2^384 mod p — i.e. the Montgomery form of 1, matching the `R` constant in
// midnight-curves 0.2.0, src/bls12_381/fp.rs, the published crate, viewed as
// 32-bit limbs.
constant Fp MONT_ONE = { {
    0x0002fffdu, 0x76090000u, 0xc40c0002u, 0xebf4000bu,
    0x53c758bau, 0x5f489857u, 0x70525745u, 0x77ce5853u,
    0xa256ec6du, 0x5c071a97u, 0xfa80e493u, 0x15f65ec3u
} };

// ---------------------------------------------------------------- montgomery

// CIOS (Koc et al.) product-scanning-free interleaved reduction.
// Requires a, b < p; leaves result < p after one conditional subtraction.
//
// The accumulator is a `ulong` and the carry falls out of its top half. Keeping
// everything in `uint` and synthesising each carry with a comparison
// (`hi += (s < lo) ? 1u : 0u`), on the reasoning that MSL has no carry flag so
// the carry has to be built by hand, measures worse: written with a `ulong`
// accumulator the compiler emits ONE widening 32x32->64 multiply where the
// comparison form issues a separate `mul` and `mulhi` plus four adds and two
// compares. Same limbs, same modulus, same algorithm, bit-identical output —
// 39 % less machine code and **1.49x the throughput**: 1.94 -> 2.89 G modmul/s.
//
// Do not "optimise" this into 32-bit pieces, and do not widen the limbs
// either: 6 x 64-bit limbs measure 0.84x, because an Apple GPU's ALU has no
// 64-bit multiplier and `mulhi(ulong, ulong)` expands 13x in machine code. The
// 64-bit type is useful here precisely because it is never multiplied — it is
// only the accumulator.
inline Fp mont_mul(thread const Fp &a, thread const Fp &b) {
    uint t[NL + 2];
#pragma clang loop unroll(full)
    for (int i = 0; i < NL + 2; i++) t[i] = 0u;

#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) {
        uint bi = b.l[i];
        ulong C = 0ul;
        // No overflow: (2^32-1)^2 + (2^32-1) + (2^32-1) == 2^64-1 exactly, so
        // product + running word + carry-in always fits.
#pragma clang loop unroll(full)
        for (int j = 0; j < NL; j++) {
            ulong s = (ulong)a.l[j] * (ulong)bi + (ulong)t[j] + C;
            t[j] = (uint)s;
            C = s >> 32;
        }
        ulong sc = (ulong)t[NL] + C;
        t[NL] = (uint)sc;
        t[NL + 1] = (uint)(sc >> 32);

        uint m = t[0] * N0;
        {
            ulong s0 = (ulong)m * (ulong)MODU[0] + (ulong)t[0];
            C = s0 >> 32;   // low word is zero by construction; drop it
        }
#pragma clang loop unroll(full)
        for (int j = 1; j < NL; j++) {
            ulong s = (ulong)m * (ulong)MODU[j] + (ulong)t[j] + C;
            t[j - 1] = (uint)s;
            C = s >> 32;
        }
        ulong sn = (ulong)t[NL] + C;
        t[NL - 1] = (uint)sn;
        t[NL] = t[NL + 1] + (uint)(sn >> 32);
    }

    // t < 2p, so at most one subtraction.
    uint d[NL];
    uint borrow = 0u;
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) {
        uint x = t[i], y = MODU[i];
        uint s = x - y;   uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        d[i] = s2;
        borrow = b1 + b2;
    }
    bool use_d = (t[NL] >= borrow);

    Fp r;
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) r.l[i] = use_d ? d[i] : t[i];
    return r;
}

inline Fp fp_add(thread const Fp &a, thread const Fp &b) {
    uint t[NL];
    uint carry = 0u;
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) {
        uint s = a.l[i] + b.l[i]; uint c1 = (s < a.l[i]) ? 1u : 0u;
        uint s2 = s + carry;      uint c2 = (s2 < s) ? 1u : 0u;
        t[i] = s2; carry = c1 + c2;
    }
    uint d[NL];
    uint borrow = 0u;
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) {
        uint x = t[i], y = MODU[i];
        uint s = x - y;       uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        d[i] = s2; borrow = b1 + b2;
    }
    bool use_d = (carry >= borrow);
    Fp r;
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) r.l[i] = use_d ? d[i] : t[i];
    return r;
}

inline Fp fp_sub(thread const Fp &a, thread const Fp &b) {
    uint t[NL];
    uint borrow = 0u;
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) {
        uint x = a.l[i], y = b.l[i];
        uint s = x - y;       uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        t[i] = s2; borrow = b1 + b2;
    }
    // if it went negative, add p back
    uint carry = 0u;
    Fp r;
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) {
        uint add = borrow ? MODU[i] : 0u;
        uint s = t[i] + add;  uint c1 = (s < t[i]) ? 1u : 0u;
        uint s2 = s + carry;  uint c2 = (s2 < s) ? 1u : 0u;
        r.l[i] = s2; carry = c1 + c2;
    }
    return r;
}

inline Fp fp_dbl(thread const Fp &a) { return fp_add(a, a); }

inline bool fp_is_zero(thread const Fp &a) {
    uint acc = 0u;
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) acc |= a.l[i];
    return acc == 0u;
}

inline bool fp_eq(thread const Fp &a, thread const Fp &b) {
    uint acc = 0u;
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) acc |= (a.l[i] ^ b.l[i]);
    return acc == 0u;
}

// ---------------------------------------------------------------- kernels

inline Fp load_fp(device const uint *p, uint idx) {
    Fp r;
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) r.l[i] = p[idx * NL + i];
    return r;
}

inline void store_fp(device uint *p, uint idx, thread const Fp &v) {
#pragma clang loop unroll(full)
    for (int i = 0; i < NL; i++) p[idx * NL + i] = v.l[i];
}

// Correctness: out[i] = a[i] * b[i] * R^{-1} mod p
kernel void modmul_verify(device const uint *a [[buffer(0)]],
                          device const uint *b [[buffer(1)]],
                          device uint *out     [[buffer(2)]],
                          constant uint &n     [[buffer(3)]],
                          uint gid [[thread_position_in_grid]]) {
    if (gid >= n) return;
    Fp x = load_fp(a, gid);
    Fp y = load_fp(b, gid);
    Fp z = mont_mul(x, y);
    store_fp(out, gid, z);
}

// Throughput: CHAINS independent dependent-chains per thread, ITERS long.
// Total modmuls = grid * CHAINS * iters.
#define CHAINS 4

kernel void modmul_bench(device const uint *tbl [[buffer(0)]],
                         device uint *out       [[buffer(1)]],
                         constant uint &iters   [[buffer(2)]],
                         constant uint &ntbl    [[buffer(3)]],
                         uint gid [[thread_position_in_grid]]) {
    Fp x[CHAINS], y[CHAINS];
#pragma clang loop unroll(full)
    for (int c = 0; c < CHAINS; c++) {
        x[c] = load_fp(tbl, (gid + (uint)c * 257u) % ntbl);
        y[c] = load_fp(tbl, (gid * 3u + (uint)c * 71u + 11u) % ntbl);
    }
    for (uint it = 0; it < iters; it++) {
#pragma clang loop unroll(full)
        for (int c = 0; c < CHAINS; c++) x[c] = mont_mul(x[c], y[c]);
    }
    uint acc = 0u;
#pragma clang loop unroll(full)
    for (int c = 0; c < CHAINS; c++)
#pragma clang loop unroll(full)
        for (int i = 0; i < NL; i++) acc ^= x[c].l[i];
    out[gid] = acc;
}
