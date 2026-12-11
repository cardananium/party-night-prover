// The scalar field Fr of BLS12-381 in WGSL — the readable, rolled module;
// `src/unroll_fr.rs` emits the shipping variant from the same algorithm with
// every fixed-count loop unrolled, as `fp.wgsl` and `src/unroll.rs` do for
// the base field, and for the same reason (a runtime-indexed local array
// lives in device memory). The constants are `fp.wgsl`'s derivation on r:
// 8 x 32-bit words little-endian, Montgomery form with R = 2^256
// (`blst_fr`'s and `midnight_curves::Fq`'s layout, no conversion at a load
// or a store), 16 x 16-bit limbs inside the multiply so the CIOS
// accumulators fit a u32. Cross-checked against `midnight_curves::Fq` by
// `unroll_fr.rs`'s tests.

const NLR: u32 = 16u;     // 16-bit limbs, inside fr_mont_mul only
const NWR: u32 = 8u;      // 32-bit words, everywhere else
const MASK16R: u32 = 0xffffu;

// r, as 16 little-endian 16-bit limbs.
const MODR = array<u32, 16>(
    0x0001u, 0x0000u, 0xffffu, 0xffffu, 0x5bfeu, 0xfffeu, 0xa402u, 0x53bdu,
    0xd805u, 0x09a1u, 0xd808u, 0x3339u, 0x7d48u, 0x299du, 0xa753u, 0x73edu,
);
// r, as 8 little-endian 32-bit words.
const MODR32 = array<u32, 8>(
    0x00000001u, 0xffffffffu, 0xfffe5bfeu, 0x53bda402u,
    0x09a1d805u, 0x3339d808u, 0x299d7d48u, 0x73eda753u,
);
// -r^{-1} mod 2^16. r = 1 mod 2^32, so the 32-bit form is 0xffffffff and this
// is its low half.
const N0R: u32 = 0xffffu;

struct Fr { w: array<u32, 8> }

// CIOS, radix 2^16, as `mont_mul` in fp.wgsl with 16 limbs in place of 24.
fn fr_mont_mul(a: Fr, b: Fr) -> Fr {
    var al: array<u32, 16>;
    for (var k = 0u; k < NWR; k++) {
        al[2u * k] = a.w[k] & MASK16R;
        al[2u * k + 1u] = a.w[k] >> 16u;
    }
    var t: array<u32, 18>;   // NLR + 2, zero-initialised by WGSL
    for (var i = 0u; i < NLR; i++) {
        let bw = b.w[i >> 1u];
        let bi = select(bw & MASK16R, bw >> 16u, (i & 1u) == 1u);
        var C = 0u;
        for (var j = 0u; j < NLR; j++) {
            let s = al[j] * bi + t[j] + C;
            t[j] = s & MASK16R;
            C = s >> 16u;
        }
        let sc = t[NLR] + C;
        t[NLR] = sc & MASK16R;
        t[NLR + 1u] = sc >> 16u;
        let m = (t[0] * N0R) & MASK16R;
        C = (m * MODR[0] + t[0]) >> 16u;
        for (var j = 1u; j < NLR; j++) {
            let s = m * MODR[j] + t[j] + C;
            t[j - 1u] = s & MASK16R;
            C = s >> 16u;
        }
        let sn = t[NLR] + C;
        t[NLR - 1u] = sn & MASK16R;
        t[NLR] = t[NLR + 1u] + (sn >> 16u);
    }
    var tp: array<u32, 8>;
    for (var k = 0u; k < NWR; k++) {
        tp[k] = t[2u * k] | (t[2u * k + 1u] << 16u);
    }
    var d: array<u32, 8>;
    var borrow = 0u;
    for (var k = 0u; k < NWR; k++) {
        let x = tp[k];
        let y = MODR32[k];
        let s1 = x - y;
        let b1 = select(0u, 1u, x < y);
        let s2 = s1 - borrow;
        let b2 = select(0u, 1u, s1 < borrow);
        d[k] = s2;
        borrow = b1 + b2;
    }
    let use_d = t[NLR] >= borrow;
    var r: Fr;
    for (var k = 0u; k < NWR; k++) {
        r.w[k] = select(tp[k], d[k], use_d);
    }
    return r;
}

fn fr_add(a: Fr, b: Fr) -> Fr {
    var t: array<u32, 8>;
    var carry = 0u;
    for (var k = 0u; k < NWR; k++) {
        let x = a.w[k];
        let s1 = x + b.w[k];
        let c1 = select(0u, 1u, s1 < x);
        let s2 = s1 + carry;
        let c2 = select(0u, 1u, s2 < s1);
        t[k] = s2;
        carry = c1 + c2;
    }
    var d: array<u32, 8>;
    var borrow = 0u;
    for (var k = 0u; k < NWR; k++) {
        let x = t[k];
        let y = MODR32[k];
        let s1 = x - y;
        let b1 = select(0u, 1u, x < y);
        let s2 = s1 - borrow;
        let b2 = select(0u, 1u, s1 < borrow);
        d[k] = s2;
        borrow = b1 + b2;
    }
    let use_d = carry >= borrow;
    var r: Fr;
    for (var k = 0u; k < NWR; k++) {
        r.w[k] = select(t[k], d[k], use_d);
    }
    return r;
}

fn fr_sub(a: Fr, b: Fr) -> Fr {
    var t: array<u32, 8>;
    var borrow = 0u;
    for (var k = 0u; k < NWR; k++) {
        let x = a.w[k];
        let y = b.w[k];
        let s1 = x - y;
        let b1 = select(0u, 1u, x < y);
        let s2 = s1 - borrow;
        let b2 = select(0u, 1u, s1 < borrow);
        t[k] = s2;
        borrow = b1 + b2;
    }
    var r: Fr;
    var carry = 0u;
    for (var k = 0u; k < NWR; k++) {
        let addend = select(0u, MODR32[k], borrow != 0u);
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
