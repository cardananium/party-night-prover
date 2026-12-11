// BLS12-381 G1 in Jacobian coordinates, matching blst_p1's representation
// exactly: (X, Y, Z) with Z == 0 meaning the point at infinity, all three
// coordinates in Montgomery form. That is what makes the GPU output readable
// straight back as midnight_curves::G1Projective with no conversion.
//
// Affine inputs follow blst_p1_affine: (x, y), with (0, 0) meaning infinity.

// Window width; patched from the host so it can be swept.
#define WBITS 5
#define NBUCKETS ((1u << WBITS) - 1u)
#define NWINDOWS ((255u + WBITS - 1u) / WBITS)

struct P1 { Fp x, y, z; };
struct P1A { Fp x, y; };

inline bool p1_is_inf(thread const P1 &p) { return fp_is_zero(p.z); }

inline P1 p1_dbl(thread const P1 &p) {
    // dbl-2009-l (a = 0): 2M + 5S
    if (fp_is_zero(p.z) || fp_is_zero(p.y)) {
        P1 r; for (int i = 0; i < NL; i++) { r.x.l[i] = 0u; r.y.l[i] = 0u; r.z.l[i] = 0u; }
        return r;
    }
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

// The accumulate kernel's local sum: madd-2008-s costs 8M + 2S instead
// of Jacobian's 7M + 4S. Buffers keep blst's Jacobian layout; converting
// the local XYZZ sum back costs two multiplications once per sub-task.
struct P1X { Fp x, y, zz, zzz; };

inline P1X p1x_zero() {
    P1X r;
    for (int i = 0; i < NL; i++) {
        r.x.l[i] = 0u; r.y.l[i] = 0u;
        r.zz.l[i] = 0u; r.zzz.l[i] = 0u;
    }
    return r;
}

inline P1X p1x_from_p1(thread const P1 &p) {
    P1X r;
    r.x = p.x; r.y = p.y;
    r.zz = mont_mul(p.z, p.z);
    r.zzz = mont_mul(r.zz, p.z);
    return r;
}

inline P1 p1x_to_p1(thread const P1X &p) {
    P1 r;
    r.x = mont_mul(p.x, p.zz);
    r.y = mont_mul(p.y, p.zzz);
    r.z = p.zz;
    return r;
}

inline P1X p1x_add_affine(thread const P1X &p, thread const P1A &q) {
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

// Jacobian += affine. madd-2007-bl: 7M + 4S. Retained for the reference arm.
inline P1 p1_add_affine(thread const P1 &p, thread const P1A &q) {
    bool q_inf = fp_is_zero(q.x) && fp_is_zero(q.y);
    if (q_inf) return p;
    if (fp_is_zero(p.z)) {
        P1 r; r.x = q.x; r.y = q.y;
        // Z = 1 in Montgomery form is R mod p, i.e. the Montgomery ONE.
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
        P1 r; for (int i = 0; i < NL; i++) { r.x.l[i] = 0u; r.y.l[i] = 0u; r.z.l[i] = 0u; }
        return r;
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
inline P1 p1_add(thread const P1 &a, thread const P1 &b) {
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
        P1 r; for (int i = 0; i < NL; i++) { r.x.l[i] = 0u; r.y.l[i] = 0u; r.z.l[i] = 0u; }
        return r;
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

// ------------------------------------------------------------------- memory

inline P1 load_p1(device const uint *p, uint i) {
    P1 r;
    device const uint *q = p + i * 36u;
    for (int k = 0; k < NL; k++) r.x.l[k] = q[k];
    for (int k = 0; k < NL; k++) r.y.l[k] = q[NL + k];
    for (int k = 0; k < NL; k++) r.z.l[k] = q[2 * NL + k];
    return r;
}
inline void store_p1(device uint *p, uint i, thread const P1 &v) {
    device uint *q = p + i * 36u;
    for (int k = 0; k < NL; k++) q[k] = v.x.l[k];
    for (int k = 0; k < NL; k++) q[NL + k] = v.y.l[k];
    for (int k = 0; k < NL; k++) q[2 * NL + k] = v.z.l[k];
}
inline P1A load_p1a(device const uint *p, uint i) {
    P1A r;
    device const uint *q = p + i * 24u;
    for (int k = 0; k < NL; k++) r.x.l[k] = q[k];
    for (int k = 0; k < NL; k++) r.y.l[k] = q[NL + k];
    return r;
}

// --------------------------------------------------------- verify kernels

kernel void padd_verify(device const uint *a [[buffer(0)]],
                        device const uint *b [[buffer(1)]],
                        device uint *out     [[buffer(2)]],
                        constant uint &n     [[buffer(3)]],
                        uint gid [[thread_position_in_grid]]) {
    if (gid >= n) return;
    P1 x = load_p1(a, gid);
    P1 y = load_p1(b, gid);
    store_p1(out, gid, p1_add(x, y));
}

kernel void pdbl_verify(device const uint *a [[buffer(0)]],
                        device uint *out     [[buffer(1)]],
                        constant uint &n     [[buffer(2)]],
                        uint gid [[thread_position_in_grid]]) {
    if (gid >= n) return;
    P1 x = load_p1(a, gid);
    store_p1(out, gid, p1_dbl(x));
}

kernel void madd_verify(device const uint *a [[buffer(0)]],
                        device const uint *b [[buffer(1)]],
                        device uint *out     [[buffer(2)]],
                        constant uint &n     [[buffer(3)]],
                        uint gid [[thread_position_in_grid]]) {
    if (gid >= n) return;
    P1 x = load_p1(a, gid);
    P1A y = load_p1a(b, gid);
    store_p1(out, gid, p1_add_affine(x, y));
}

// ------------------------------------------------------------------- MSM

inline uint scalar_digit(device const uint *sc, uint i, uint win) {
    uint bit = win * WBITS;
    uint word = bit >> 5;
    uint off = bit & 31u;
    uint lo = sc[i * 8u + word];
    uint v = lo >> off;
    if (off + WBITS > 32u && word + 1u < 8u) {
        v |= sc[i * 8u + word + 1u] << (32u - off);
    }
    return v & ((1u << WBITS) - 1u);
}

// One thread per (window, group). Groups stride over the point array so that
// neighbouring threads in a SIMD group read neighbouring points.
kernel void bucket_accum(device const uint *scalars [[buffer(0)]],
                         device const uint *bases   [[buffer(1)]],
                         device uint *buckets       [[buffer(2)]],
                         constant uint &n           [[buffer(3)]],
                         constant uint &ngroups     [[buffer(4)]],
                         uint gid [[thread_position_in_grid]]) {
    uint win = gid / ngroups;
    uint grp = gid % ngroups;
    if (win >= NWINDOWS) return;

    device uint *my = buckets + (uint)(gid * NBUCKETS) * 36u;
    for (uint i = grp; i < n; i += ngroups) {
        uint d = scalar_digit(scalars, i, win);
        if (d == 0u) continue;
        P1A pt = load_p1a(bases, i);
        P1 acc = load_p1(my, d - 1u);
        acc = p1_add_affine(acc, pt);
        store_p1(my, d - 1u, acc);
    }
}

// Running-sum reduction of one thread's bucket set: sum_{d} d * B[d].
kernel void bucket_reduce(device const uint *buckets [[buffer(0)]],
                          device uint *out           [[buffer(1)]],
                          constant uint &nthreads    [[buffer(2)]],
                          uint gid [[thread_position_in_grid]]) {
    if (gid >= nthreads) return;
    device const uint *my = buckets + (uint)(gid * NBUCKETS) * 36u;
    P1 running, acc;
    for (int i = 0; i < NL; i++) {
        running.x.l[i] = 0u; running.y.l[i] = 0u; running.z.l[i] = 0u;
        acc.x.l[i] = 0u; acc.y.l[i] = 0u; acc.z.l[i] = 0u;
    }
    for (int d = (int)NBUCKETS; d >= 1; d--) {
        P1 b = load_p1(my, (uint)(d - 1));
        running = p1_add(running, b);
        acc = p1_add(acc, running);
    }
    store_p1(out, gid, acc);
}

kernel void zero_buf(device uint *p [[buffer(0)]],
                     constant uint &n [[buffer(1)]],
                     uint gid [[thread_position_in_grid]]) {
    if (gid < n) p[gid] = 0u;
}
