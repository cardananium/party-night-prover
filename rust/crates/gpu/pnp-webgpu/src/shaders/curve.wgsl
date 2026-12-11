// BLS12-381 G1 in Jacobian coordinates, in `blst_p1`'s exact layout: (X, Y, Z)
// with Z == 0 meaning the point at infinity, all three coordinates in
// Montgomery form. In memory that is 36 little-endian 32-bit limbs, which is
// what lets a kernel's output be read straight back as
// `midnight_curves::G1Projective` with no conversion at all.
//
// Affine inputs follow `blst_p1_affine`: (x, y) — 24 limbs — with (0, 0)
// meaning infinity.
//
// Formulae: `p1_dbl` is dbl-2009-l and `p1_add` is add-2007-bl — the same two
// that the Metal backend's `curve.metal` and the Vulkan backend's `curve.glsl`
// use, translated rather than rederived. The mixed addition is this backend's
// own: `p1x_add_affine` below, madd-2008-s on an XYZZ sum, whose exceptional
// branches (equal, opposite, either operand at infinity) the self-test's
// structured vectors and `tests/differential.rs` hold to `midnight-curves`.
//
// Buffer access is NOT here. This file must stay usable by any kernel whatever
// its bindings are, so the loads and stores live next to the bindings.

struct P1  { x: Fp, y: Fp, z: Fp }
struct P1A { x: Fp, y: Fp }

fn p1_zero() -> P1 {
    var r: P1;
    r.x = fp_zero(); r.y = fp_zero(); r.z = fp_zero();
    return r;
}

fn p1_is_zero(p: P1) -> bool { return fp_is_zero(p.z); }

// dbl-2009-l (a == 0): 2M + 5S.
fn p1_dbl(p: P1) -> P1 {
    if (fp_is_zero(p.z) || fp_is_zero(p.y)) { return p1_zero(); }
    let A = mont_mul(p.x, p.x);
    let B = mont_mul(p.y, p.y);
    let C = mont_mul(B, B);
    var t = fp_add(p.x, B);
    t = mont_mul(t, t);
    t = fp_sub(t, A);
    t = fp_sub(t, C);
    let D = fp_dbl(t);
    let E = fp_add(fp_dbl(A), A);
    let F = mont_mul(E, E);
    var r: P1;
    r.x = fp_sub(F, fp_dbl(D));
    let c8 = fp_dbl(fp_dbl(fp_dbl(C)));
    r.y = fp_sub(mont_mul(E, fp_sub(D, r.x)), c8);
    r.z = fp_dbl(mont_mul(p.y, p.z));
    return r;
}

// ------------------------------------------------------------- XYZZ, locally
//
// The accumulate kernel's running sum, in extended Jacobian coordinates
// (x = X/ZZ, y = Y/ZZZ, ZZ^3 = ZZZ^2): the mixed addition is 8M + 2S = 10
// multiplications where a Jacobian mixed addition (madd-2007-bl, as the other
// backends' `p1_add_affine`) is 7M + 4S = 11, and a multiplication is what that
// kernel costs (measured on Metal: each one removed from the mixed addition
// takes 22 ms off a 2^20 MSM's 261 ms of accumulation). Only that kernel's
// local uses it; it leaves as a `P1` — (X*ZZ, Y*ZZZ, ZZ) is a Jacobian
// representative of the same point, two multiplications a sub-task — so no
// buffer, no other kernel and no host code sees the form.
struct P1X { x: Fp, y: Fp, zz: Fp, zzz: Fp }

fn p1x_zero() -> P1X {
    var r: P1X;
    return r;
}

// (X, Y, Z^2, Z^3): two multiplications. Infinity (Z = 0) stays ZZ = 0.
fn p1x_from_p1(p: P1) -> P1X {
    var r: P1X;
    r.x = p.x;
    r.y = p.y;
    r.zz = mont_mul(p.z, p.z);
    r.zzz = mont_mul(r.zz, p.z);
    return r;
}

// The Jacobian representative with Z = ZZ. Infinity (ZZ = 0) stays Z = 0.
fn p1x_to_p1(p: P1X) -> P1 {
    var r: P1;
    r.x = mont_mul(p.x, p.zz);
    r.y = mont_mul(p.y, p.zzz);
    r.z = p.zz;
    return r;
}

// madd-2008-s. The exceptional cases go through the Jacobian formulas: a
// doubling here is two equal bases in one bucket, which a census never has
// and a test with repeated bases does.
fn p1x_add_affine(p: P1X, q: P1A) -> P1X {
    if (fp_is_zero(q.x) && fp_is_zero(q.y)) { return p; }
    var r: P1X;
    if (fp_is_zero(p.zz)) {
        r.x = q.x;
        r.y = q.y;
        r.zz = fp_mont_one();
        r.zzz = fp_mont_one();
        return r;
    }
    let U2 = mont_mul(q.x, p.zz);
    let S2 = mont_mul(q.y, p.zzz);
    let P = fp_sub(U2, p.x);
    let R = fp_sub(S2, p.y);
    if (fp_is_zero(P)) {
        if (!fp_is_zero(R)) { return p1x_zero(); }
        return p1x_from_p1(p1_dbl(p1x_to_p1(p)));
    }
    let PP = mont_mul(P, P);
    let PPP = mont_mul(P, PP);
    let Q = mont_mul(p.x, PP);
    r.x = fp_sub(fp_sub(mont_mul(R, R), PPP), fp_dbl(Q));
    r.y = fp_sub(mont_mul(R, fp_sub(Q, r.x)), mont_mul(p.y, PPP));
    r.zz = mont_mul(p.zz, PP);
    r.zzz = mont_mul(p.zzz, PPP);
    return r;
}

// Jacobian += Jacobian. add-2007-bl: 11M + 5S.
fn p1_add(a: P1, b: P1) -> P1 {
    if (fp_is_zero(a.z)) { return b; }
    if (fp_is_zero(b.z)) { return a; }
    let Z1Z1 = mont_mul(a.z, a.z);
    let Z2Z2 = mont_mul(b.z, b.z);
    let U1 = mont_mul(a.x, Z2Z2);
    let U2 = mont_mul(b.x, Z1Z1);
    let S1 = mont_mul(mont_mul(a.y, b.z), Z2Z2);
    let S2 = mont_mul(mont_mul(b.y, a.z), Z1Z1);
    let H = fp_sub(U2, U1);
    var rr = fp_sub(S2, S1);
    if (fp_is_zero(H)) {
        if (fp_is_zero(rr)) { return p1_dbl(a); }
        return p1_zero();
    }
    var I = fp_dbl(H);
    I = mont_mul(I, I);
    let J = mont_mul(H, I);
    rr = fp_dbl(rr);
    let V = mont_mul(U1, I);
    var r: P1;
    r.x = fp_sub(fp_sub(mont_mul(rr, rr), J), fp_dbl(V));
    r.y = fp_sub(mont_mul(rr, fp_sub(V, r.x)), fp_dbl(mont_mul(S1, J)));
    var zz = fp_add(a.z, b.z);
    zz = mont_mul(zz, zz);
    zz = fp_sub(fp_sub(zz, Z1Z1), Z2Z2);
    r.z = mont_mul(zz, H);
    return r;
}

// k * P by double-and-add, k a small non-negative integer (< 2^wbits). Used by
// the bucket reduction to fold a chunk's base offset back in; the alternative
// is shipping the chunk sums to the host and paying for the same scalar
// multiplications there, in a Rust loop, serially.
fn p1_mul_small(p: P1, k0: u32) -> P1 {
    var acc = p1_zero();
    var cur = p;
    var k = k0;
    loop {
        if (k == 0u) { break; }
        if ((k & 1u) != 0u) { acc = p1_add(acc, cur); }
        k = k >> 1u;
        if (k != 0u) { cur = p1_dbl(cur); }
    }
    return acc;
}
