#include <metal_stdlib>
using namespace metal;
// BLS12-381 scalar field, blst_fr/Fq layout, Montgomery R=2^256.
// The 8-limb CIOS uses the native widening multiply and 64-bit accumulator.
#define FR_NL 8
constant uint FR_MOD[FR_NL] = { 1u, 0xffffffffu, 0xfffe5bfeu, 0x53bda402u,
    0x09a1d805u, 0x3339d808u, 0x299d7d48u, 0x73eda753u };
constant uint FR_N0 = 0xffffffffu;
struct Fr { uint l[FR_NL]; };
inline Fr fr_mul(Fr a, Fr b) {
    uint t[FR_NL + 2];
#pragma clang loop unroll(full)
    for (int i = 0; i < FR_NL + 2; i++) t[i] = 0u;

#pragma clang loop unroll(full)
    for (int i = 0; i < FR_NL; i++) {
        uint bi = b.l[i];
        ulong C = 0ul;
        // No overflow: (2^32-1)^2 + (2^32-1) + (2^32-1) == 2^64-1 exactly, so
        // product + running word + carry-in always fits.
#pragma clang loop unroll(full)
        for (int j = 0; j < FR_NL; j++) {
            ulong s = (ulong)a.l[j] * (ulong)bi + (ulong)t[j] + C;
            t[j] = (uint)s;
            C = s >> 32;
        }
        ulong sc = (ulong)t[FR_NL] + C;
        t[FR_NL] = (uint)sc;
        t[FR_NL + 1] = (uint)(sc >> 32);

        uint m = t[0] * FR_N0;
        {
            ulong s0 = (ulong)m * (ulong)FR_MOD[0] + (ulong)t[0];
            C = s0 >> 32;   // low word is zero by construction; drop it
        }
#pragma clang loop unroll(full)
        for (int j = 1; j < FR_NL; j++) {
            ulong s = (ulong)m * (ulong)FR_MOD[j] + (ulong)t[j] + C;
            t[j - 1] = (uint)s;
            C = s >> 32;
        }
        ulong sn = (ulong)t[FR_NL] + C;
        t[FR_NL - 1] = (uint)sn;
        t[FR_NL] = t[FR_NL + 1] + (uint)(sn >> 32);
    }

    // t < 2p, so at most one subtraction.
    uint d[FR_NL];
    uint borrow = 0u;
#pragma clang loop unroll(full)
    for (int i = 0; i < FR_NL; i++) {
        uint x = t[i], y = FR_MOD[i];
        uint s = x - y;   uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        d[i] = s2;
        borrow = b1 + b2;
    }
    bool use_d = (t[FR_NL] >= borrow);

    Fr r;
#pragma clang loop unroll(full)
    for (int i = 0; i < FR_NL; i++) r.l[i] = use_d ? d[i] : t[i];
    return r;
}

inline Fr fr_add(Fr a, Fr b) {
    uint t[FR_NL];
    uint carry = 0u;
#pragma clang loop unroll(full)
    for (int i = 0; i < FR_NL; i++) {
        uint s = a.l[i] + b.l[i]; uint c1 = (s < a.l[i]) ? 1u : 0u;
        uint s2 = s + carry;      uint c2 = (s2 < s) ? 1u : 0u;
        t[i] = s2; carry = c1 + c2;
    }
    uint d[FR_NL];
    uint borrow = 0u;
#pragma clang loop unroll(full)
    for (int i = 0; i < FR_NL; i++) {
        uint x = t[i], y = FR_MOD[i];
        uint s = x - y;       uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        d[i] = s2; borrow = b1 + b2;
    }
    bool use_d = (carry >= borrow);
    Fr r;
#pragma clang loop unroll(full)
    for (int i = 0; i < FR_NL; i++) r.l[i] = use_d ? d[i] : t[i];
    return r;
}

inline Fr fr_sub(Fr a, Fr b) {
    uint t[FR_NL];
    uint borrow = 0u;
#pragma clang loop unroll(full)
    for (int i = 0; i < FR_NL; i++) {
        uint x = a.l[i], y = b.l[i];
        uint s = x - y;       uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        t[i] = s2; borrow = b1 + b2;
    }
    // if it went negative, add p back
    uint carry = 0u;
    Fr r;
#pragma clang loop unroll(full)
    for (int i = 0; i < FR_NL; i++) {
        uint add = borrow ? FR_MOD[i] : 0u;
        uint s = t[i] + add;  uint c1 = (s < t[i]) ? 1u : 0u;
        uint s2 = s + carry;  uint c2 = (s2 < s) ? 1u : 0u;
        r.l[i] = s2; carry = c1 + c2;
    }
    return r;
}

