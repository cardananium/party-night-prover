// BLS12-381 G1 in Jacobian coordinates, in blst_p1's exact layout: (X, Y, Z)
// with Z == 0 meaning the point at infinity, all three coordinates in
// Montgomery form, little-endian 32-bit limbs. That layout match is what lets a
// kernel's output be read straight back as midnight_curves::G1Projective with
// no conversion at all.
//
// Affine inputs follow blst_p1_affine: (x, y), with (0, 0) meaning infinity.
//
// Formulae: p1_dbl is dbl-2009-l, p1_add is add-2007-bl, p1_add_affine is
// madd-2007-bl — the same three the Metal backend uses and the same three the
// differential suite has already been run against there.
//
// The buffer bindings and their load/store functions live in msm_common.glsl,
// not here: this file must stay usable by the self-test kernel, which has a
// completely different descriptor set.

#ifndef PNP_CURVE_GLSL
#define PNP_CURVE_GLSL

struct P1  { Fp x, y, z; };
struct P1A { Fp x, y; };

P1 p1_zero() {
    P1 r;
    r.x = fp_zero(); r.y = fp_zero(); r.z = fp_zero();
    return r;
}

bool p1_is_zero(P1 p) { return fp_is_zero(p.z); }

// dbl-2009-l (a == 0): 2M + 5S.
P1 p1_dbl(P1 p) {
    if (fp_is_zero(p.z) || fp_is_zero(p.y)) return p1_zero();
    Fp A = mont_mul(p.x, p.x);
    Fp B = mont_mul(p.y, p.y);
    Fp C = mont_mul(B, B);
    Fp t = fp_add(p.x, B);
    t = mont_mul(t, t);
    t = fp_sub(t, A);
    t = fp_sub(t, C);
    Fp D = fp_dbl(t);
    Fp E = fp_add(fp_dbl(A), A);
    Fp F = mont_mul(E, E);
    P1 r;
    r.x = fp_sub(F, fp_dbl(D));
    Fp c8 = fp_dbl(fp_dbl(fp_dbl(C)));
    r.y = fp_sub(mont_mul(E, fp_sub(D, r.x)), c8);
    r.z = fp_dbl(mont_mul(p.y, p.z));
    return r;
}

// Local XYZZ accumulation (madd-2008-s): 8M + 2S instead of 7M + 4S.
// Only the local sum has this form; every buffer still carries blst's P1.
struct P1X { Fp x, y, zz, zzz; };

P1X p1x_zero() {
    P1X r;
    r.x = fp_zero(); r.y = fp_zero();
    r.zz = fp_zero(); r.zzz = fp_zero();
    return r;
}

P1X p1x_from_p1(P1 p) {
    P1X r;
    r.x = p.x; r.y = p.y;
    r.zz = mont_mul(p.z, p.z);
    r.zzz = mont_mul(r.zz, p.z);
    return r;
}

P1 p1x_to_p1(P1X p) {
    P1 r;
    r.x = mont_mul(p.x, p.zz);
    r.y = mont_mul(p.y, p.zzz);
    r.z = p.zz;
    return r;
}

P1X p1x_add_affine(P1X p, P1A q) {
    if (fp_is_zero(q.x) && fp_is_zero(q.y)) return p;
    P1X r;
    if (fp_is_zero(p.zz)) {
        r.x = q.x; r.y = q.y;
        r.zz = MONT_ONE; r.zzz = MONT_ONE;
        return r;
    }
    Fp U2 = mont_mul(q.x, p.zz);
    Fp S2 = mont_mul(q.y, p.zzz);
    Fp P = fp_sub(U2, p.x);
    Fp R = fp_sub(S2, p.y);
    if (fp_is_zero(P)) {
        if (!fp_is_zero(R)) return p1x_zero();
        return p1x_from_p1(p1_dbl(p1x_to_p1(p)));
    }
    Fp PP = mont_mul(P, P);
    Fp PPP = mont_mul(P, PP);
    Fp Q = mont_mul(p.x, PP);
    r.x = fp_sub(fp_sub(mont_mul(R, R), PPP), fp_dbl(Q));
    r.y = fp_sub(mont_mul(R, fp_sub(Q, r.x)), mont_mul(p.y, PPP));
    r.zz = mont_mul(p.zz, PP);
    r.zzz = mont_mul(p.zzz, PPP);
    return r;
}

// Jacobian += affine. madd-2007-bl: 7M + 4S, retained for the reference arm.
P1 p1_add_affine(P1 p, P1A q) {
    bool q_inf = fp_is_zero(q.x) && fp_is_zero(q.y);
    if (q_inf) return p;
    if (fp_is_zero(p.z)) {
        P1 r;
        r.x = q.x;
        r.y = q.y;
        r.z = MONT_ONE;
        return r;
    }
    Fp Z1Z1 = mont_mul(p.z, p.z);
    Fp U2 = mont_mul(q.x, Z1Z1);
    Fp S2 = mont_mul(mont_mul(q.y, p.z), Z1Z1);
    Fp H = fp_sub(U2, p.x);
    Fp rr = fp_sub(S2, p.y);
    if (fp_is_zero(H)) {
        if (fp_is_zero(rr)) return p1_dbl(p);
        return p1_zero();
    }
    Fp HH = mont_mul(H, H);
    Fp I = fp_dbl(fp_dbl(HH));
    Fp J = mont_mul(H, I);
    rr = fp_dbl(rr);
    Fp V = mont_mul(p.x, I);
    P1 r;
    r.x = fp_sub(fp_sub(mont_mul(rr, rr), J), fp_dbl(V));
    r.y = fp_sub(mont_mul(rr, fp_sub(V, r.x)), fp_dbl(mont_mul(p.y, J)));
    Fp zh = fp_add(p.z, H);
    r.z = fp_sub(fp_sub(mont_mul(zh, zh), Z1Z1), HH);
    return r;
}

// Jacobian += Jacobian. add-2007-bl: 11M + 5S.
P1 p1_add(P1 a, P1 b) {
    if (fp_is_zero(a.z)) return b;
    if (fp_is_zero(b.z)) return a;
    Fp Z1Z1 = mont_mul(a.z, a.z);
    Fp Z2Z2 = mont_mul(b.z, b.z);
    Fp U1 = mont_mul(a.x, Z2Z2);
    Fp U2 = mont_mul(b.x, Z1Z1);
    Fp S1 = mont_mul(mont_mul(a.y, b.z), Z2Z2);
    Fp S2 = mont_mul(mont_mul(b.y, a.z), Z1Z1);
    Fp H = fp_sub(U2, U1);
    Fp rr = fp_sub(S2, S1);
    if (fp_is_zero(H)) {
        if (fp_is_zero(rr)) return p1_dbl(a);
        return p1_zero();
    }
    Fp I = fp_dbl(H); I = mont_mul(I, I);
    Fp J = mont_mul(H, I);
    rr = fp_dbl(rr);
    Fp V = mont_mul(U1, I);
    P1 r;
    r.x = fp_sub(fp_sub(mont_mul(rr, rr), J), fp_dbl(V));
    r.y = fp_sub(mont_mul(rr, fp_sub(V, r.x)), fp_dbl(mont_mul(S1, J)));
    Fp zz = fp_add(a.z, b.z);
    zz = mont_mul(zz, zz);
    zz = fp_sub(fp_sub(zz, Z1Z1), Z2Z2);
    r.z = mont_mul(zz, H);
    return r;
}

// k * P by double-and-add, k a small non-negative integer (< 2^WBITS). Used by
// the bucket reduction to fold a chunk's base offset back in; the alternative
// is shipping the chunk sums to the host and paying for the same scalar
// multiplications there, in a Rust loop, serially.
P1 p1_mul_small(P1 p, uint k) {
    P1 acc = p1_zero();
    P1 cur = p;
    while (k != 0u) {
        if ((k & 1u) != 0u) acc = p1_add(acc, cur);
        k >>= 1u;
        if (k != 0u) cur = p1_dbl(cur);
    }
    return acc;
}

// ---------------------------------------------------------------------- memory
//
// GLSL has no pointers, so the load/store helpers are macros over an SSBO's
// member array rather than functions taking a buffer.

#define P1_LOAD(BUF, IDX, DST) {                                             \
    uint _b = (IDX) * 36u;                                                   \
    LIMB_UNROLL for (int _k = 0; _k < NL; _k++) DST.x.l[_k] = BUF[_b + uint(_k)];        \
    LIMB_UNROLL for (int _k = 0; _k < NL; _k++) DST.y.l[_k] = BUF[_b + 12u + uint(_k)];  \
    LIMB_UNROLL for (int _k = 0; _k < NL; _k++) DST.z.l[_k] = BUF[_b + 24u + uint(_k)];  \
}

#define P1_STORE(BUF, IDX, SRC) {                                            \
    uint _b = (IDX) * 36u;                                                   \
    LIMB_UNROLL for (int _k = 0; _k < NL; _k++) BUF[_b + uint(_k)] = SRC.x.l[_k];        \
    LIMB_UNROLL for (int _k = 0; _k < NL; _k++) BUF[_b + 12u + uint(_k)] = SRC.y.l[_k];  \
    LIMB_UNROLL for (int _k = 0; _k < NL; _k++) BUF[_b + 24u + uint(_k)] = SRC.z.l[_k];  \
}

#define P1A_LOAD(BUF, IDX, DST) {                                            \
    uint _b = (IDX) * 24u;                                                   \
    LIMB_UNROLL for (int _k = 0; _k < NL; _k++) DST.x.l[_k] = BUF[_b + uint(_k)];        \
    LIMB_UNROLL for (int _k = 0; _k < NL; _k++) DST.y.l[_k] = BUF[_b + 12u + uint(_k)];  \
}

#endif // PNP_CURVE_GLSL
