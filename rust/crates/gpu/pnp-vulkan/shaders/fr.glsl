// Native Vulkan scalar field: no shaderInt64 requirement.
#ifndef PNP_FR_GLSL
#define PNP_FR_GLSL
#define FR_NL 8
const uint FR_MOD[FR_NL] = uint[FR_NL](1u,0xffffffffu,0xfffe5bfeu,0x53bda402u,
    0x09a1d805u,0x3339d808u,0x299d7d48u,0x73eda753u);
const uint FR_N0 = 0xffffffffu;
struct Fr { uint l[FR_NL]; };
Fr fr_mul(Fr a, Fr b) {
    uint t[FR_NL + 2];
    for (int i = 0; i < FR_NL + 2; i++) t[i] = 0u;

    for (int i = 0; i < FR_NL; i++) {
        uint bi = b.l[i];
        uint C = 0u;
        for (int j = 0; j < FR_NL; j++) {
            uint hi, lo, c1, c2;
            umulExtended(a.l[j], bi, hi, lo);
            lo = uaddCarry(lo, t[j], c1);
            lo = uaddCarry(lo, C, c2);
            hi = hi + c1 + c2;
            t[j] = lo;
            C = hi;
        }
        uint ct;
        t[FR_NL] = uaddCarry(t[FR_NL], C, ct);
        t[FR_NL + 1] = ct;

        uint m = t[0] * FR_N0;
        {
            uint hi, lo, c1;
            umulExtended(m, FR_MOD[0], hi, lo);
            lo = uaddCarry(lo, t[0], c1);   // low word is zero by construction
            C = hi + c1;
        }
        for (int j = 1; j < FR_NL; j++) {
            uint hi, lo, c1, c2;
            umulExtended(m, FR_MOD[j], hi, lo);
            lo = uaddCarry(lo, t[j], c1);
            lo = uaddCarry(lo, C, c2);
            hi = hi + c1 + c2;
            t[j - 1] = lo;
            C = hi;
        }
        uint cn;
        t[FR_NL - 1] = uaddCarry(t[FR_NL], C, cn);
        t[FR_NL] = t[FR_NL + 1] + cn;
    }

    // t < 2p, so at most one subtraction.
    uint d[FR_NL];
    uint borrow = 0u;
    for (int i = 0; i < FR_NL; i++) {
        uint b1, b2;
        uint s = usubBorrow(t[i], FR_MOD[i], b1);
        d[i] = usubBorrow(s, borrow, b2);
        borrow = b1 + b2;
    }
    bool mm_use_d = (t[FR_NL] >= borrow);

    Fr r;
    for (int i = 0; i < FR_NL; i++) r.l[i] = mm_use_d ? d[i] : t[i];
    return r;
}

Fr fr_add(Fr a, Fr b) {
    uint t[FR_NL];
    uint carry = 0u;
    for (int i = 0; i < FR_NL; i++) {
        uint s = a.l[i] + b.l[i]; uint c1 = (s < a.l[i]) ? 1u : 0u;
        uint s2 = s + carry;      uint c2 = (s2 < s) ? 1u : 0u;
        t[i] = s2; carry = c1 + c2;
    }
    uint d[FR_NL];
    uint borrow = 0u;
    for (int i = 0; i < FR_NL; i++) {
        uint x = t[i], y = FR_MOD[i];
        uint s = x - y;       uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        d[i] = s2; borrow = b1 + b2;
    }
    bool use_d = (carry >= borrow);
    Fr r;
    for (int i = 0; i < FR_NL; i++) r.l[i] = use_d ? d[i] : t[i];
    return r;
}

Fr fr_sub(Fr a, Fr b) {
    uint t[FR_NL];
    uint borrow = 0u;
    for (int i = 0; i < FR_NL; i++) {
        uint x = a.l[i], y = b.l[i];
        uint s = x - y;       uint b1 = (x < y) ? 1u : 0u;
        uint s2 = s - borrow; uint b2 = (s < borrow) ? 1u : 0u;
        t[i] = s2; borrow = b1 + b2;
    }
    // if it went negative, add p back
    uint carry = 0u;
    Fr r;
    for (int i = 0; i < FR_NL; i++) {
        uint add = (borrow != 0u) ? FR_MOD[i] : 0u;
        uint s = t[i] + add;  uint c1 = (s < t[i]) ? 1u : 0u;
        uint s2 = s + carry;  uint c2 = (s2 < s) ? 1u : 0u;
        r.l[i] = s2; carry = c1 + c2;
    }
    return r;
}

#endif
