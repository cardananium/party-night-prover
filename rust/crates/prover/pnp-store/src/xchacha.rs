//! XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03 over RFC 8439), detached
//! and in place, with a wasm32 simd128 body and an aarch64 NEON one — what
//! [`crate::sealed`] seals with when the crate is built for wasm32 with the
//! `seal-simd` feature, and on every aarch64 target (NEON is the
//! architecture's baseline: the phones and Apple-silicon desktops).
//!
//! Natively: the `chacha20` crate has a NEON backend only behind a `cfg` the
//! phone builds pass and a desktop build does not, the `poly1305` crate none;
//! and at k=22 the scratch moves 150 GiB through the cipher a proof — 60 s of a
//! 128 s proof in the phone's shape on a recent laptop (68 s with the scratch
//! unsealed), 78 s of 388 on a recent phone, by sealed and plain pairs of runs.
//! The NEON body is the simd128 one instruction for instruction — eight
//! ChaCha20 blocks a step on four rows, Poly1305 four blocks a step in 26-bit
//! limbs on widening multiplies.
//!
//! Why this exists: the `chacha20` and `poly1305` crates have no wasm32
//! vector backend, and their portable code is what a browser proof paid for
//! every scratch byte — 0.50 GB/s a thread in V8 (stream 0.73, MAC 1.6),
//! 18 % of a k=22 proof and 24 % of a k=25 one against an unsealed scratch.
//! Here ChaCha20 runs eight blocks a step on `v128` rows (2.05 GB/s) and
//! Poly1305 four blocks a step in 26-bit limbs on
//! `i64x2.extmul_{low,high}_i32x4_u` (4.6 GB/s): 1.40 GB/s sealed.
//!
//! The bytes are the construction's, not this file's: [`selftest`] holds
//! every path against the `chacha20poly1305` crate (ciphertext, tag, the
//! round trip, a flipped tag bit refused), natively over the portable path
//! in this crate's tests and in the module over the vector path
//! (`pnpw_seal_selftest`, run by e2e/node/threads-gate.mjs).
//!
//! No `unsafe`: every wasm32 intrinsic used is a safe function, and a
//! 16-byte load or store is written as two `u64`s, which LLVM folds to
//! `v128.load` / `v128.store`.
//!
//! The portable path below is the reference the vector path is tested
//! against and what the short ends of a message go through (the key block,
//! HChaCha20, the padded additional data, the length block).

use zeroize::Zeroize;

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
const M26: u32 = 0x03ff_ffff;

/// Tag length.
pub(crate) const TAG: usize = 16;

#[inline(always)]
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline(always)]
fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// The twenty rounds, without the feed-forward.
fn permute(s: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter(s, 0, 4, 8, 12);
        quarter(s, 1, 5, 9, 13);
        quarter(s, 2, 6, 10, 14);
        quarter(s, 3, 7, 11, 15);
        quarter(s, 0, 5, 10, 15);
        quarter(s, 1, 6, 11, 12);
        quarter(s, 2, 7, 8, 13);
        quarter(s, 3, 4, 9, 14);
    }
}

/// One keystream block of the state at `counter`.
fn block(state: &[u32; 16], counter: u32) -> [u8; 64] {
    let mut input = *state;
    input[12] = counter;
    let mut s = input;
    permute(&mut s);
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(input[i]).to_le_bytes());
    }
    out
}

/// XOR the keystream from block `counter` on into `body`, a block at a time.
fn stream_portable(state: &[u32; 16], mut counter: u32, body: &mut [u8]) {
    for part in body.chunks_mut(64) {
        let ks = block(state, counter);
        counter = counter.wrapping_add(1);
        for (b, k) in part.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
    }
}

/// Poly1305 over whole 16-byte blocks: `h` in five 26-bit limbs.
struct Poly {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u32; 4],
}

/// `a * b mod 2^130 - 5` on carried limbs, the result carried (limb 1 may
/// exceed 26 bits by the last carry, as everywhere in this layout).
#[inline(always)]
fn mul_limbs(a: &[u32; 5], b: &[u32; 5]) -> [u32; 5] {
    let [a0, a1, a2, a3, a4] = a.map(u64::from);
    let [b0, b1, b2, b3, b4] = b.map(u64::from);
    let (s1, s2, s3, s4) = (b1 * 5, b2 * 5, b3 * 5, b4 * 5);
    let d0 = a0 * b0 + a1 * s4 + a2 * s3 + a3 * s2 + a4 * s1;
    let mut d1 = a0 * b1 + a1 * b0 + a2 * s4 + a3 * s3 + a4 * s2;
    let mut d2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * s4 + a4 * s3;
    let mut d3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * s4;
    let mut d4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
    let m = u64::from(M26);
    d1 += d0 >> 26;
    d2 += d1 >> 26;
    d3 += d2 >> 26;
    d4 += d3 >> 26;
    let h0 = (d0 & m) + (d4 >> 26) * 5;
    let h1 = (d1 & m) + (h0 >> 26);
    [
        (h0 & m) as u32,
        h1 as u32,
        (d2 & m) as u32,
        (d3 & m) as u32,
        (d4 & m) as u32,
    ]
}

impl Poly {
    fn new(key: &[u8; 32]) -> Self {
        Poly {
            r: [
                le32(&key[0..]) & 0x03ff_ffff,
                (le32(&key[3..]) >> 2) & 0x03ff_ff03,
                (le32(&key[6..]) >> 4) & 0x03ff_c0ff,
                (le32(&key[9..]) >> 6) & 0x03f0_3fff,
                (le32(&key[12..]) >> 8) & 0x000f_ffff,
            ],
            h: [0; 5],
            pad: [
                le32(&key[16..]),
                le32(&key[20..]),
                le32(&key[24..]),
                le32(&key[28..]),
            ],
        }
    }

    /// Whole blocks, one at a time.
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn blocks_portable(&mut self, data: &[u8]) {
        debug_assert_eq!(data.len() % 16, 0);
        let mut h = self.h;
        for m in data.chunks_exact(16) {
            h[0] += le32(&m[0..]) & M26;
            h[1] += (le32(&m[3..]) >> 2) & M26;
            h[2] += (le32(&m[6..]) >> 4) & M26;
            h[3] += (le32(&m[9..]) >> 6) & M26;
            h[4] += (le32(&m[12..]) >> 8) | (1 << 24);
            h = mul_limbs(&h, &self.r);
        }
        self.h = h;
    }

    /// Whole blocks, the widest path this build has.
    fn blocks(&mut self, data: &[u8]) {
        #[cfg(any(
            target_arch = "wasm32",
            all(target_arch = "aarch64", target_feature = "neon")
        ))]
        {
            let wide = data.len() & !63;
            if wide >= 128 {
                poly_wide(self, &data[..wide]);
                return self.blocks_portable(&data[wide..]);
            }
        }
        self.blocks_portable(data)
    }

    /// A stretch of the message zero-padded to whole blocks (RFC 8439 §2.8).
    fn padded(&mut self, data: &[u8]) {
        let whole = data.len() & !15;
        self.blocks(&data[..whole]);
        if whole < data.len() {
            let mut last = [0u8; 16];
            last[..data.len() - whole].copy_from_slice(&data[whole..]);
            self.blocks_portable(&last);
        }
    }

    fn finish(self) -> [u8; TAG] {
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= M26;
        h2 += c;
        c = h2 >> 26;
        h2 &= M26;
        h3 += c;
        c = h3 >> 26;
        h3 &= M26;
        h4 += c;
        c = h4 >> 26;
        h4 &= M26;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= M26;
        h1 += c;
        // h + 5 - 2^130: taken when it does not borrow.
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= M26;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= M26;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= M26;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= M26;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);
        let take = (g4 >> 31).wrapping_sub(1);
        let keep = !take;
        h0 = (h0 & keep) | (g0 & take);
        h1 = (h1 & keep) | (g1 & take);
        h2 = (h2 & keep) | (g2 & take);
        h3 = (h3 & keep) | (g3 & take);
        h4 = (h4 & keep) | (g4 & take);
        let w = [
            h0 | (h1 << 26),
            (h1 >> 6) | (h2 << 20),
            (h2 >> 12) | (h3 << 14),
            (h3 >> 18) | (h4 << 8),
        ];
        let mut out = [0u8; TAG];
        let mut carry = 0u64;
        for i in 0..4 {
            let t = u64::from(w[i]) + u64::from(self.pad[i]) + carry;
            out[4 * i..4 * i + 4].copy_from_slice(&(t as u32).to_le_bytes());
            carry = t >> 32;
        }
        out
    }
}

#[cfg(target_arch = "wasm32")]
mod wide {
    use super::{mul_limbs, Poly, M26};
    use core::arch::wasm32::*;

    /// Bytes a step of [`stream8`] covers.
    pub(super) const STEP: usize = 512;

    #[inline(always)]
    fn load(b: &[u8]) -> v128 {
        u64x2(
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        )
    }

    #[inline(always)]
    fn store(b: &mut [u8], v: v128) {
        b[..8].copy_from_slice(&u64x2_extract_lane::<0>(v).to_le_bytes());
        b[8..16].copy_from_slice(&u64x2_extract_lane::<1>(v).to_le_bytes());
    }

    macro_rules! rotl {
        ($x:expr, 16) => {
            i8x16_shuffle::<2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13>($x, $x)
        };
        ($x:expr, 8) => {
            i8x16_shuffle::<3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14>($x, $x)
        };
        ($x:expr, $n:literal) => {
            v128_or(u32x4_shl($x, $n), u32x4_shr($x, 32 - $n))
        };
    }

    /// A quarter round on the four columns of one block's rows.
    macro_rules! quarter {
        ($a:ident, $b:ident, $c:ident, $d:ident) => {
            $a = u32x4_add($a, $b);
            $d = rotl!(v128_xor($d, $a), 16);
            $c = u32x4_add($c, $d);
            $b = rotl!(v128_xor($b, $c), 12);
            $a = u32x4_add($a, $b);
            $d = rotl!(v128_xor($d, $a), 8);
            $c = u32x4_add($c, $d);
            $b = rotl!(v128_xor($b, $c), 7);
        };
    }

    /// A double round over every block named: columns, then diagonals
    /// (the rows rotated into columns and back).
    macro_rules! double_round {
        ($(($a:ident, $b:ident, $c:ident, $d:ident)),+) => {
            $( quarter!($a, $b, $c, $d); )+
            $(
                $b = u32x4_shuffle::<1, 2, 3, 0>($b, $b);
                $c = u32x4_shuffle::<2, 3, 0, 1>($c, $c);
                $d = u32x4_shuffle::<3, 0, 1, 2>($d, $d);
            )+
            $( quarter!($a, $b, $c, $d); )+
            $(
                $b = u32x4_shuffle::<3, 0, 1, 2>($b, $b);
                $c = u32x4_shuffle::<2, 3, 0, 1>($c, $c);
                $d = u32x4_shuffle::<1, 2, 3, 0>($d, $d);
            )+
        };
    }

    /// Feed-forward and XOR of one block.
    macro_rules! emit {
        ($out:expr, $a:ident, $b:ident, $c:ident, $d:ident, $r0:ident, $r1:ident, $r2:ident, $r3:expr) => {
            let o: &mut [u8] = $out;
            let (p, q) = o.split_at_mut(32);
            let (p0, p1) = p.split_at_mut(16);
            let (q0, q1) = q.split_at_mut(16);
            store(p0, v128_xor(load(p0), u32x4_add($a, $r0)));
            store(p1, v128_xor(load(p1), u32x4_add($b, $r1)));
            store(q0, v128_xor(load(q0), u32x4_add($c, $r2)));
            store(q1, v128_xor(load(q1), u32x4_add($d, $r3)));
        };
    }

    /// XOR the keystream of blocks `counter..counter + body.len() / 64` into
    /// `body`, whose length is a multiple of [`STEP`]: eight blocks a step,
    /// each block's state as four rows. Eight, by measurement (V8 on arm64): 2
    /// / 4 / 6 / 8 blocks a step run 0.90 / 1.52 / 1.97 / 2.07 GB/s where the
    /// portable path runs 0.73 — a quarter round is one dependency chain, and
    /// the blocks are what the core overlaps.
    #[target_feature(enable = "simd128")]
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    pub(super) fn stream8(state: &[u32; 16], mut counter: u32, body: &mut [u8]) {
        debug_assert_eq!(body.len() % STEP, 0);
        let r0 = u32x4(state[0], state[1], state[2], state[3]);
        let r1 = u32x4(state[4], state[5], state[6], state[7]);
        let r2 = u32x4(state[8], state[9], state[10], state[11]);
        let tail = u32x4(0, state[13], state[14], state[15]);
        for step in body.chunks_exact_mut(STEP) {
            let e0 = u32x4_replace_lane::<0>(tail, counter.wrapping_add(0));
            let e1 = u32x4_replace_lane::<0>(tail, counter.wrapping_add(1));
            let e2 = u32x4_replace_lane::<0>(tail, counter.wrapping_add(2));
            let e3 = u32x4_replace_lane::<0>(tail, counter.wrapping_add(3));
            let e4 = u32x4_replace_lane::<0>(tail, counter.wrapping_add(4));
            let e5 = u32x4_replace_lane::<0>(tail, counter.wrapping_add(5));
            let e6 = u32x4_replace_lane::<0>(tail, counter.wrapping_add(6));
            let e7 = u32x4_replace_lane::<0>(tail, counter.wrapping_add(7));
            counter = counter.wrapping_add(8);
            let (mut a0, mut b0, mut c0, mut d0) = (r0, r1, r2, e0);
            let (mut a1, mut b1, mut c1, mut d1) = (r0, r1, r2, e1);
            let (mut a2, mut b2, mut c2, mut d2) = (r0, r1, r2, e2);
            let (mut a3, mut b3, mut c3, mut d3) = (r0, r1, r2, e3);
            let (mut a4, mut b4, mut c4, mut d4) = (r0, r1, r2, e4);
            let (mut a5, mut b5, mut c5, mut d5) = (r0, r1, r2, e5);
            let (mut a6, mut b6, mut c6, mut d6) = (r0, r1, r2, e6);
            let (mut a7, mut b7, mut c7, mut d7) = (r0, r1, r2, e7);
            for _ in 0..10 {
                double_round!(
                    (a0, b0, c0, d0),
                    (a1, b1, c1, d1),
                    (a2, b2, c2, d2),
                    (a3, b3, c3, d3),
                    (a4, b4, c4, d4),
                    (a5, b5, c5, d5),
                    (a6, b6, c6, d6),
                    (a7, b7, c7, d7)
                );
            }
            let mut blocks = step.chunks_exact_mut(64);
            emit!(
                blocks.next().expect("eight blocks"),
                a0,
                b0,
                c0,
                d0,
                r0,
                r1,
                r2,
                e0
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a1,
                b1,
                c1,
                d1,
                r0,
                r1,
                r2,
                e1
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a2,
                b2,
                c2,
                d2,
                r0,
                r1,
                r2,
                e2
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a3,
                b3,
                c3,
                d3,
                r0,
                r1,
                r2,
                e3
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a4,
                b4,
                c4,
                d4,
                r0,
                r1,
                r2,
                e4
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a5,
                b5,
                c5,
                d5,
                r0,
                r1,
                r2,
                e5
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a6,
                b6,
                c6,
                d6,
                r0,
                r1,
                r2,
                e6
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a7,
                b7,
                c7,
                d7,
                r0,
                r1,
                r2,
                e7
            );
        }
    }

    /// One limb of the product, both halves: lanes 0-1 into `$lo`, 2-3 into
    /// `$hi`.
    macro_rules! column {
        ($lo:ident, $hi:ident, $x0:ident * $y0:expr, $x1:ident * $y1:expr, $x2:ident * $y2:expr, $x3:ident * $y3:expr, $x4:ident * $y4:expr) => {
            let $lo = u64x2_add(
                u64x2_add(
                    u64x2_add(
                        u64x2_extmul_low_u32x4($x0, $y0),
                        u64x2_extmul_low_u32x4($x1, $y1),
                    ),
                    u64x2_add(
                        u64x2_extmul_low_u32x4($x2, $y2),
                        u64x2_extmul_low_u32x4($x3, $y3),
                    ),
                ),
                u64x2_extmul_low_u32x4($x4, $y4),
            );
            let $hi = u64x2_add(
                u64x2_add(
                    u64x2_add(
                        u64x2_extmul_high_u32x4($x0, $y0),
                        u64x2_extmul_high_u32x4($x1, $y1),
                    ),
                    u64x2_add(
                        u64x2_extmul_high_u32x4($x2, $y2),
                        u64x2_extmul_high_u32x4($x3, $y3),
                    ),
                ),
                u64x2_extmul_high_u32x4($x4, $y4),
            );
        };
    }

    /// The carry pass of `mul_limbs` on two lanes; rebinds the five names to
    /// carried limbs.
    macro_rules! carry {
        ($d0:ident, $d1:ident, $d2:ident, $d3:ident, $d4:ident, $m:ident) => {
            let $d1 = u64x2_add($d1, u64x2_shr($d0, 26));
            let $d2 = u64x2_add($d2, u64x2_shr($d1, 26));
            let $d3 = u64x2_add($d3, u64x2_shr($d2, 26));
            let $d4 = u64x2_add($d4, u64x2_shr($d3, 26));
            let c = u64x2_shr($d4, 26);
            let t = u64x2_add(v128_and($d0, $m), u64x2_add(c, u64x2_shl(c, 2)));
            let $d0 = v128_and(t, $m);
            let $d1 = u64x2_add(v128_and($d1, $m), u64x2_shr(t, 26));
            let $d2 = v128_and($d2, $m);
            let $d3 = v128_and($d3, $m);
            let $d4 = v128_and($d4, $m);
        };
    }

    #[inline(always)]
    fn sum4(v: v128) -> u32 {
        u32x4_extract_lane::<0>(v)
            + u32x4_extract_lane::<1>(v)
            + u32x4_extract_lane::<2>(v)
            + u32x4_extract_lane::<3>(v)
    }

    /// One step of `poly_quads`: lane i of `h` takes block i of `four`, then
    /// every lane is multiplied by its lane of `k` (limbs 0-4, then 5 x
    /// limbs 1-4).
    ///
    /// Its own function, never inlined, for the code it compiles to: with
    /// the multipliers loop-invariant LLVM widens them once outside the loop
    /// and the products become `i64x2.mul` — a multi-instruction sequence on
    /// every engine — where here, in one block, each stays the single
    /// `i64x2.extmul_{low,high}_i32x4_u` it was written as.
    #[inline(never)]
    #[target_feature(enable = "simd128")]
    fn quad_step(h: &mut [v128; 5], four: &[u8], k: &[v128; 9]) {
        let m26 = u32x4_splat(M26);
        let m64 = u64x2_splat(M26 as u64);
        let (m0, m1, m2, m3) = (
            load(&four[..16]),
            load(&four[16..32]),
            load(&four[32..48]),
            load(&four[48..64]),
        );
        // Word j of block i into lane i of w_j.
        let a = u32x4_shuffle::<0, 4, 1, 5>(m0, m1);
        let b = u32x4_shuffle::<0, 4, 1, 5>(m2, m3);
        let c = u32x4_shuffle::<2, 6, 3, 7>(m0, m1);
        let d = u32x4_shuffle::<2, 6, 3, 7>(m2, m3);
        let w0 = i64x2_shuffle::<0, 2>(a, b);
        let w1 = i64x2_shuffle::<1, 3>(a, b);
        let w2 = i64x2_shuffle::<0, 2>(c, d);
        let w3 = i64x2_shuffle::<1, 3>(c, d);
        let h0 = u32x4_add(h[0], v128_and(w0, m26));
        let h1 = u32x4_add(
            h[1],
            v128_and(v128_or(u32x4_shr(w0, 26), u32x4_shl(w1, 6)), m26),
        );
        let h2 = u32x4_add(
            h[2],
            v128_and(v128_or(u32x4_shr(w1, 20), u32x4_shl(w2, 12)), m26),
        );
        let h3 = u32x4_add(
            h[3],
            v128_and(v128_or(u32x4_shr(w2, 14), u32x4_shl(w3, 18)), m26),
        );
        let h4 = u32x4_add(h[4], v128_or(u32x4_shr(w3, 8), u32x4_splat(1 << 24)));
        let [b0, b1, b2, b3, b4, s1, s2, s3, s4] = *k;
        column!(l0, g0, h0 * b0, h1 * s4, h2 * s3, h3 * s2, h4 * s1);
        column!(l1, g1, h0 * b1, h1 * b0, h2 * s4, h3 * s3, h4 * s2);
        column!(l2, g2, h0 * b2, h1 * b1, h2 * b0, h3 * s4, h4 * s3);
        column!(l3, g3, h0 * b3, h1 * b2, h2 * b1, h3 * b0, h4 * s4);
        column!(l4, g4, h0 * b4, h1 * b3, h2 * b2, h3 * b1, h4 * b0);
        carry!(l0, l1, l2, l3, l4, m64);
        carry!(g0, g1, g2, g3, g4, m64);
        *h = [
            u32x4_shuffle::<0, 2, 4, 6>(l0, g0),
            u32x4_shuffle::<0, 2, 4, 6>(l1, g1),
            u32x4_shuffle::<0, 2, 4, 6>(l2, g2),
            u32x4_shuffle::<0, 2, 4, 6>(l3, g3),
            u32x4_shuffle::<0, 2, 4, 6>(l4, g4),
        ];
    }

    /// `p.h` over `data`, a multiple of four (eight or more) whole blocks,
    /// four blocks a step: lane i takes the blocks 4j + i, every lane
    /// multiplied by r^4 after each step but the last, which takes
    /// (r^4, r^3, r^2, r); the lanes' sum is the state the portable path
    /// would hold.
    #[target_feature(enable = "simd128")]
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    // The index is used as a value as well, so the loop stays an index loop.
    #[allow(clippy::needless_range_loop)]
    pub(super) fn poly_quads(p: &mut Poly, data: &[u8]) {
        debug_assert!(data.len().is_multiple_of(64) && data.len() >= 128);
        let r1 = p.r;
        let r2 = mul_limbs(&r1, &r1);
        let r3 = mul_limbs(&r2, &r1);
        let r4 = mul_limbs(&r2, &r2);
        let mut mid = [u32x4_splat(0); 9];
        let mut end = [u32x4_splat(0); 9];
        for i in 0..5 {
            mid[i] = u32x4_splat(r4[i]);
            end[i] = u32x4(r4[i], r3[i], r2[i], r1[i]);
        }
        for i in 1..5 {
            mid[4 + i] = u32x4_splat(r4[i] * 5);
            end[4 + i] = u32x4(r4[i] * 5, r3[i] * 5, r2[i] * 5, r1[i] * 5);
        }
        let mut h = [u32x4_splat(0); 5];
        for i in 0..5 {
            h[i] = u32x4(p.h[i], 0, 0, 0);
        }
        let (body, last) = data.split_at(data.len() - 64);
        for four in body.chunks_exact(64) {
            quad_step(&mut h, four, &mid);
        }
        quad_step(&mut h, last, &end);
        // Four carried states: each limb's sum is below 2^29, and one carry
        // pass brings it back to the portable path's bounds.
        let mut t = [sum4(h[0]), sum4(h[1]), sum4(h[2]), sum4(h[3]), sum4(h[4])];
        t[1] += t[0] >> 26;
        t[2] += t[1] >> 26;
        t[3] += t[2] >> 26;
        t[4] += t[3] >> 26;
        let c = t[4] >> 26;
        for limb in &mut t {
            *limb &= M26;
        }
        t[0] += c * 5;
        t[1] += t[0] >> 26;
        t[0] &= M26;
        p.h = t;
    }
}

/// The wasm32 module above on NEON, intrinsic for intrinsic: the same eight
/// blocks a step and the same four-lane Poly1305, so the two are read side
/// by side. No `unsafe` here either — a 16-byte load is two `u64`s
/// (`vcreate` / `vcombine`), which LLVM folds to a load.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod wide {
    use super::{mul_limbs, Poly, M26};
    use core::arch::aarch64::*;

    /// Bytes a step of [`stream8`] covers.
    pub(super) const STEP: usize = 512;

    #[inline]
    #[target_feature(enable = "neon")]
    fn load(b: &[u8]) -> uint32x4_t {
        vreinterpretq_u32_u64(vcombine_u64(
            vcreate_u64(u64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ])),
            vcreate_u64(u64::from_le_bytes([
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
            ])),
        ))
    }

    #[inline]
    #[target_feature(enable = "neon")]
    fn store(b: &mut [u8], v: uint32x4_t) {
        let v = vreinterpretq_u64_u32(v);
        b[..8].copy_from_slice(&vgetq_lane_u64::<0>(v).to_le_bytes());
        b[8..16].copy_from_slice(&vgetq_lane_u64::<1>(v).to_le_bytes());
    }

    /// Four words as lanes 0..3.
    #[inline]
    #[target_feature(enable = "neon")]
    fn quad(a: u32, b: u32, c: u32, d: u32) -> uint32x4_t {
        vreinterpretq_u32_u64(vcombine_u64(
            vcreate_u64(u64::from(a) | u64::from(b) << 32),
            vcreate_u64(u64::from(c) | u64::from(d) << 32),
        ))
    }

    macro_rules! rotl {
        ($x:expr, 16) => {
            vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32($x)))
        };
        // Shift left, then shift-right-insert the bits that fell off.
        ($x:expr, $n:literal) => {
            vsriq_n_u32::<{ 32 - $n }>(vshlq_n_u32::<$n>($x), $x)
        };
    }

    /// A quarter round on the four columns of one block's rows.
    macro_rules! quarter {
        ($a:ident, $b:ident, $c:ident, $d:ident) => {
            $a = vaddq_u32($a, $b);
            $d = rotl!(veorq_u32($d, $a), 16);
            $c = vaddq_u32($c, $d);
            $b = rotl!(veorq_u32($b, $c), 12);
            $a = vaddq_u32($a, $b);
            $d = rotl!(veorq_u32($d, $a), 8);
            $c = vaddq_u32($c, $d);
            $b = rotl!(veorq_u32($b, $c), 7);
        };
    }

    /// A double round over every block named: columns, then diagonals
    /// (the rows rotated into columns and back).
    macro_rules! double_round {
        ($(($a:ident, $b:ident, $c:ident, $d:ident)),+) => {
            $( quarter!($a, $b, $c, $d); )+
            $(
                $b = vextq_u32::<1>($b, $b);
                $c = vextq_u32::<2>($c, $c);
                $d = vextq_u32::<3>($d, $d);
            )+
            $( quarter!($a, $b, $c, $d); )+
            $(
                $b = vextq_u32::<3>($b, $b);
                $c = vextq_u32::<2>($c, $c);
                $d = vextq_u32::<1>($d, $d);
            )+
        };
    }

    /// Feed-forward and XOR of one block.
    macro_rules! emit {
        ($out:expr, $a:ident, $b:ident, $c:ident, $d:ident, $r0:ident, $r1:ident, $r2:ident, $r3:expr) => {
            let o: &mut [u8] = $out;
            let (p, q) = o.split_at_mut(32);
            let (p0, p1) = p.split_at_mut(16);
            let (q0, q1) = q.split_at_mut(16);
            store(p0, veorq_u32(load(p0), vaddq_u32($a, $r0)));
            store(p1, veorq_u32(load(p1), vaddq_u32($b, $r1)));
            store(q0, veorq_u32(load(q0), vaddq_u32($c, $r2)));
            store(q1, veorq_u32(load(q1), vaddq_u32($d, $r3)));
        };
    }

    /// XOR the keystream of blocks `counter..counter + body.len() / 64` into
    /// `body`, whose length is a multiple of [`STEP`]: eight blocks a step,
    /// each block's state as four rows (the wasm32 body's shape; an aarch64
    /// core has the 32 registers it wants).
    #[target_feature(enable = "neon")]
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    pub(super) fn stream8(state: &[u32; 16], mut counter: u32, body: &mut [u8]) {
        debug_assert_eq!(body.len() % STEP, 0);
        let r0 = quad(state[0], state[1], state[2], state[3]);
        let r1 = quad(state[4], state[5], state[6], state[7]);
        let r2 = quad(state[8], state[9], state[10], state[11]);
        let tail = quad(0, state[13], state[14], state[15]);
        for step in body.chunks_exact_mut(STEP) {
            let e0 = vsetq_lane_u32::<0>(counter.wrapping_add(0), tail);
            let e1 = vsetq_lane_u32::<0>(counter.wrapping_add(1), tail);
            let e2 = vsetq_lane_u32::<0>(counter.wrapping_add(2), tail);
            let e3 = vsetq_lane_u32::<0>(counter.wrapping_add(3), tail);
            let e4 = vsetq_lane_u32::<0>(counter.wrapping_add(4), tail);
            let e5 = vsetq_lane_u32::<0>(counter.wrapping_add(5), tail);
            let e6 = vsetq_lane_u32::<0>(counter.wrapping_add(6), tail);
            let e7 = vsetq_lane_u32::<0>(counter.wrapping_add(7), tail);
            counter = counter.wrapping_add(8);
            let (mut a0, mut b0, mut c0, mut d0) = (r0, r1, r2, e0);
            let (mut a1, mut b1, mut c1, mut d1) = (r0, r1, r2, e1);
            let (mut a2, mut b2, mut c2, mut d2) = (r0, r1, r2, e2);
            let (mut a3, mut b3, mut c3, mut d3) = (r0, r1, r2, e3);
            let (mut a4, mut b4, mut c4, mut d4) = (r0, r1, r2, e4);
            let (mut a5, mut b5, mut c5, mut d5) = (r0, r1, r2, e5);
            let (mut a6, mut b6, mut c6, mut d6) = (r0, r1, r2, e6);
            let (mut a7, mut b7, mut c7, mut d7) = (r0, r1, r2, e7);
            for _ in 0..10 {
                double_round!(
                    (a0, b0, c0, d0),
                    (a1, b1, c1, d1),
                    (a2, b2, c2, d2),
                    (a3, b3, c3, d3),
                    (a4, b4, c4, d4),
                    (a5, b5, c5, d5),
                    (a6, b6, c6, d6),
                    (a7, b7, c7, d7)
                );
            }
            let mut blocks = step.chunks_exact_mut(64);
            emit!(
                blocks.next().expect("eight blocks"),
                a0,
                b0,
                c0,
                d0,
                r0,
                r1,
                r2,
                e0
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a1,
                b1,
                c1,
                d1,
                r0,
                r1,
                r2,
                e1
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a2,
                b2,
                c2,
                d2,
                r0,
                r1,
                r2,
                e2
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a3,
                b3,
                c3,
                d3,
                r0,
                r1,
                r2,
                e3
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a4,
                b4,
                c4,
                d4,
                r0,
                r1,
                r2,
                e4
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a5,
                b5,
                c5,
                d5,
                r0,
                r1,
                r2,
                e5
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a6,
                b6,
                c6,
                d6,
                r0,
                r1,
                r2,
                e6
            );
            emit!(
                blocks.next().expect("eight blocks"),
                a7,
                b7,
                c7,
                d7,
                r0,
                r1,
                r2,
                e7
            );
        }
    }

    /// One limb of the product, both halves: lanes 0-1 into `$lo`, 2-3 into
    /// `$hi` (widening multiply-accumulates).
    macro_rules! column {
        ($lo:ident, $hi:ident, $x0:ident * $y0:expr, $x1:ident * $y1:expr, $x2:ident * $y2:expr, $x3:ident * $y3:expr, $x4:ident * $y4:expr) => {
            let $lo = vmlal_u32(
                vmlal_u32(
                    vmlal_u32(
                        vmlal_u32(
                            vmull_u32(vget_low_u32($x0), vget_low_u32($y0)),
                            vget_low_u32($x1),
                            vget_low_u32($y1),
                        ),
                        vget_low_u32($x2),
                        vget_low_u32($y2),
                    ),
                    vget_low_u32($x3),
                    vget_low_u32($y3),
                ),
                vget_low_u32($x4),
                vget_low_u32($y4),
            );
            let $hi = vmlal_high_u32(
                vmlal_high_u32(
                    vmlal_high_u32(vmlal_high_u32(vmull_high_u32($x0, $y0), $x1, $y1), $x2, $y2),
                    $x3,
                    $y3,
                ),
                $x4,
                $y4,
            );
        };
    }

    /// The carry pass of `mul_limbs` on two lanes; rebinds the five names to
    /// carried limbs.
    macro_rules! carry {
        ($d0:ident, $d1:ident, $d2:ident, $d3:ident, $d4:ident, $m:ident) => {
            let $d1 = vaddq_u64($d1, vshrq_n_u64::<26>($d0));
            let $d2 = vaddq_u64($d2, vshrq_n_u64::<26>($d1));
            let $d3 = vaddq_u64($d3, vshrq_n_u64::<26>($d2));
            let $d4 = vaddq_u64($d4, vshrq_n_u64::<26>($d3));
            let c = vshrq_n_u64::<26>($d4);
            let t = vaddq_u64(vandq_u64($d0, $m), vaddq_u64(c, vshlq_n_u64::<2>(c)));
            let $d0 = vandq_u64(t, $m);
            let $d1 = vaddq_u64(vandq_u64($d1, $m), vshrq_n_u64::<26>(t));
            let $d2 = vandq_u64($d2, $m);
            let $d3 = vandq_u64($d3, $m);
            let $d4 = vandq_u64($d4, $m);
        };
    }

    /// One step of `poly_quads`: lane i of `h` takes block i of `four`, then
    /// every lane is multiplied by its lane of `k` (limbs 0-4, then 5 x
    /// limbs 1-4).
    #[inline]
    #[target_feature(enable = "neon")]
    fn quad_step(h: &mut [uint32x4_t; 5], four: &[u8], k: &[uint32x4_t; 9]) {
        let m26 = vdupq_n_u32(M26);
        let m64 = vdupq_n_u64(M26 as u64);
        let (m0, m1, m2, m3) = (
            load(&four[..16]),
            load(&four[16..32]),
            load(&four[32..48]),
            load(&four[48..64]),
        );
        // Word j of block i into lane i of w_j.
        let a = vreinterpretq_u64_u32(vzip1q_u32(m0, m1));
        let b = vreinterpretq_u64_u32(vzip1q_u32(m2, m3));
        let c = vreinterpretq_u64_u32(vzip2q_u32(m0, m1));
        let d = vreinterpretq_u64_u32(vzip2q_u32(m2, m3));
        let w0 = vreinterpretq_u32_u64(vzip1q_u64(a, b));
        let w1 = vreinterpretq_u32_u64(vzip2q_u64(a, b));
        let w2 = vreinterpretq_u32_u64(vzip1q_u64(c, d));
        let w3 = vreinterpretq_u32_u64(vzip2q_u64(c, d));
        let h0 = vaddq_u32(h[0], vandq_u32(w0, m26));
        let h1 = vaddq_u32(
            h[1],
            vandq_u32(vorrq_u32(vshrq_n_u32::<26>(w0), vshlq_n_u32::<6>(w1)), m26),
        );
        let h2 = vaddq_u32(
            h[2],
            vandq_u32(vorrq_u32(vshrq_n_u32::<20>(w1), vshlq_n_u32::<12>(w2)), m26),
        );
        let h3 = vaddq_u32(
            h[3],
            vandq_u32(vorrq_u32(vshrq_n_u32::<14>(w2), vshlq_n_u32::<18>(w3)), m26),
        );
        let h4 = vaddq_u32(h[4], vorrq_u32(vshrq_n_u32::<8>(w3), vdupq_n_u32(1 << 24)));
        let [b0, b1, b2, b3, b4, s1, s2, s3, s4] = *k;
        column!(l0, g0, h0 * b0, h1 * s4, h2 * s3, h3 * s2, h4 * s1);
        column!(l1, g1, h0 * b1, h1 * b0, h2 * s4, h3 * s3, h4 * s2);
        column!(l2, g2, h0 * b2, h1 * b1, h2 * b0, h3 * s4, h4 * s3);
        column!(l3, g3, h0 * b3, h1 * b2, h2 * b1, h3 * b0, h4 * s4);
        column!(l4, g4, h0 * b4, h1 * b3, h2 * b2, h3 * b1, h4 * b0);
        carry!(l0, l1, l2, l3, l4, m64);
        carry!(g0, g1, g2, g3, g4, m64);
        // The low words of the four 64-bit lanes: lanes 0-1 from the low
        // half's products, 2-3 from the high half's.
        *h = [
            vuzp1q_u32(vreinterpretq_u32_u64(l0), vreinterpretq_u32_u64(g0)),
            vuzp1q_u32(vreinterpretq_u32_u64(l1), vreinterpretq_u32_u64(g1)),
            vuzp1q_u32(vreinterpretq_u32_u64(l2), vreinterpretq_u32_u64(g2)),
            vuzp1q_u32(vreinterpretq_u32_u64(l3), vreinterpretq_u32_u64(g3)),
            vuzp1q_u32(vreinterpretq_u32_u64(l4), vreinterpretq_u32_u64(g4)),
        ];
    }

    /// `p.h` over `data`, a multiple of four (eight or more) whole blocks,
    /// four blocks a step: lane i takes the blocks 4j + i, every lane
    /// multiplied by r^4 after each step but the last, which takes
    /// (r^4, r^3, r^2, r); the lanes' sum is the state the portable path
    /// would hold.
    #[target_feature(enable = "neon")]
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    // The index is used as a value as well, so the loop stays an index loop.
    #[allow(clippy::needless_range_loop)]
    pub(super) fn poly_quads(p: &mut Poly, data: &[u8]) {
        debug_assert!(data.len().is_multiple_of(64) && data.len() >= 128);
        let r1 = p.r;
        let r2 = mul_limbs(&r1, &r1);
        let r3 = mul_limbs(&r2, &r1);
        let r4 = mul_limbs(&r2, &r2);
        let mut mid = [vdupq_n_u32(0); 9];
        let mut end = [vdupq_n_u32(0); 9];
        for i in 0..5 {
            mid[i] = vdupq_n_u32(r4[i]);
            end[i] = quad(r4[i], r3[i], r2[i], r1[i]);
        }
        for i in 1..5 {
            mid[4 + i] = vdupq_n_u32(r4[i] * 5);
            end[4 + i] = quad(r4[i] * 5, r3[i] * 5, r2[i] * 5, r1[i] * 5);
        }
        let mut h = [vdupq_n_u32(0); 5];
        for i in 0..5 {
            h[i] = quad(p.h[i], 0, 0, 0);
        }
        let (body, last) = data.split_at(data.len() - 64);
        for four in body.chunks_exact(64) {
            quad_step(&mut h, four, &mid);
        }
        quad_step(&mut h, last, &end);
        // Four carried states: each limb's sum is below 2^29, and one carry
        // pass brings it back to the portable path's bounds.
        let mut t = [
            vaddvq_u32(h[0]),
            vaddvq_u32(h[1]),
            vaddvq_u32(h[2]),
            vaddvq_u32(h[3]),
            vaddvq_u32(h[4]),
        ];
        t[1] += t[0] >> 26;
        t[2] += t[1] >> 26;
        t[3] += t[2] >> 26;
        t[4] += t[3] >> 26;
        let c = t[4] >> 26;
        for limb in &mut t {
            *limb &= M26;
        }
        t[0] += c * 5;
        t[1] += t[0] >> 26;
        t[0] &= M26;
        p.h = t;
    }
}

/// The vector module's two entries. On wasm32 a `#[target_feature]`
/// function is an ordinary call; on aarch64 it is `unsafe` to call from a
/// function that does not carry the feature itself — the crate's second
/// `unsafe` (lib.rs), and one that touches no memory: the callee needs NEON
/// and this code is compiled only where the build has it
/// (`cfg(target_feature = "neon")`).
#[cfg(target_arch = "wasm32")]
#[inline(always)]
fn stream_wide(state: &[u32; 16], counter: u32, body: &mut [u8]) {
    wide::stream8(state, counter, body)
}
#[cfg(target_arch = "wasm32")]
#[inline(always)]
fn poly_wide(p: &mut Poly, data: &[u8]) {
    wide::poly_quads(p, data)
}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[allow(unsafe_code)]
#[inline(always)]
fn stream_wide(state: &[u32; 16], counter: u32, body: &mut [u8]) {
    // SAFETY: `stream8` requires the NEON target feature and nothing else;
    // this function exists only under `cfg(target_feature = "neon")`.
    unsafe { wide::stream8(state, counter, body) }
}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[allow(unsafe_code)]
#[inline(always)]
fn poly_wide(p: &mut Poly, data: &[u8]) {
    // SAFETY: as `stream_wide`.
    unsafe { wide::poly_quads(p, data) }
}

/// XOR the keystream from block `counter` on into `body`.
fn stream(state: &[u32; 16], counter: u32, body: &mut [u8]) {
    #[cfg(any(
        target_arch = "wasm32",
        all(target_arch = "aarch64", target_feature = "neon")
    ))]
    {
        let wide = body.len() - body.len() % wide::STEP;
        stream_wide(state, counter, &mut body[..wide]);
        stream_portable(
            state,
            counter.wrapping_add((wide / 64) as u32),
            &mut body[wide..],
        )
    }
    #[cfg(not(any(
        target_arch = "wasm32",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    stream_portable(state, counter, body)
}

/// An XChaCha20-Poly1305 key.
pub struct Cipher {
    key: [u32; 8],
}

impl Drop for Cipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Cipher {
    /// The cipher under `key`, which it copies (and wipes when dropped).
    pub fn new(key: &[u8; 32]) -> Self {
        Cipher {
            key: core::array::from_fn(|i| le32(&key[4 * i..])),
        }
    }

    /// The ChaCha20 state of this nonce's subkey (HChaCha20 over the first 16
    /// nonce bytes, the last 8 as the stream's nonce) and its Poly1305 key
    /// (the first half of block 0).
    fn session(&self, nonce: &[u8; 24]) -> ([u32; 16], Poly) {
        let mut s = [0u32; 16];
        s[..4].copy_from_slice(&SIGMA);
        s[4..12].copy_from_slice(&self.key);
        for i in 0..4 {
            s[12 + i] = le32(&nonce[4 * i..]);
        }
        permute(&mut s);
        let mut state = [0u32; 16];
        state[..4].copy_from_slice(&SIGMA);
        state[4..8].copy_from_slice(&s[..4]);
        state[8..12].copy_from_slice(&s[12..]);
        state[14] = le32(&nonce[16..]);
        state[15] = le32(&nonce[20..]);
        let zero = block(&state, 0);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&zero[..32]);
        (state, Poly::new(&pk))
    }

    fn tag(mut poly: Poly, aad: &[u8], body: &[u8]) -> [u8; TAG] {
        poly.padded(aad);
        poly.padded(body);
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
        lens[8..].copy_from_slice(&(body.len() as u64).to_le_bytes());
        poly.blocks_portable(&lens);
        poly.finish()
    }

    /// Encrypt `body` in place; the tag over `aad` and the ciphertext.
    pub fn seal(&self, nonce: &[u8; 24], aad: &[u8], body: &mut [u8]) -> [u8; TAG] {
        let (state, poly) = self.session(nonce);
        stream(&state, 1, body);
        Self::tag(poly, aad, body)
    }

    /// Decrypt `body` in place if `tag` is its tag; `false` (and `body`
    /// untouched) otherwise.
    #[must_use]
    pub fn open(&self, nonce: &[u8; 24], aad: &[u8], body: &mut [u8], tag: &[u8; TAG]) -> bool {
        let (state, poly) = self.session(nonce);
        let want = Self::tag(poly, aad, body);
        let mut diff = 0u8;
        for (a, b) in want.iter().zip(tag.iter()) {
            diff |= a ^ b;
        }
        if core::hint::black_box(diff) != 0 {
            return false;
        }
        stream(&state, 1, body);
        true
    }
}

/// 0 when this cipher equals the `chacha20poly1305` crate on `rounds`
/// messages — the lengths around every step of both paths first, then
/// random ones; additional data of 24 bytes (the store's) and of random
/// lengths — in ciphertext, tag, the round trip, and a tag with one bit
/// flipped refused with the body untouched. Otherwise 1 + the failing round.
pub fn selftest(rounds: u32) -> u32 {
    use chacha20poly1305::aead::AeadInPlace;
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
    const LENS: [usize; 27] = [
        0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 257, 300, 511, 512, 513,
        1000, 4096, 4097, 65535, 65536, 65537, 70000,
    ];
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..rounds {
        let len = LENS
            .get(round as usize)
            .copied()
            .unwrap_or_else(|| (next() % 9000) as usize);
        let key: [u8; 32] = core::array::from_fn(|_| next() as u8);
        let nonce: [u8; 24] = core::array::from_fn(|_| next() as u8);
        let aad_len = if round % 3 == 0 {
            24
        } else {
            (next() % 70) as usize
        };
        let aad: Vec<u8> = (0..aad_len).map(|_| next() as u8).collect();
        let plain: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let (mut theirs, mut ours) = (plain.clone(), plain.clone());
        let Ok(their_tag) = XChaCha20Poly1305::new(&key.into()).encrypt_in_place_detached(
            &XNonce::from(nonce),
            &aad,
            &mut theirs,
        ) else {
            return 1 + round;
        };
        let cipher = Cipher::new(&key);
        let tag = cipher.seal(&nonce, &aad, &mut ours);
        if theirs != ours || their_tag[..] != tag[..] {
            return 1 + round;
        }
        let mut bad = tag;
        bad[(round % 16) as usize] ^= 1 << (round % 8);
        if cipher.open(&nonce, &aad, &mut ours, &bad) || ours != theirs {
            return 1 + round;
        }
        if !cipher.open(&nonce, &aad, &mut ours, &tag) || ours != plain {
            return 1 + round;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    #[test]
    fn equals_the_crate() {
        assert_eq!(super::selftest(400), 0);
    }

    /// The rate of this cipher and of the `chacha20poly1305` crate's over
    /// the store's chunks, a thread: `cargo test --release -p pnp-store
    /// xchacha::tests::rate -- --ignored --nocapture`. A measurement, not a
    /// gate; the crate's side is whatever backend this build gave it (its
    /// NEON ChaCha20 only under `--cfg chacha20_force_neon`).
    #[test]
    #[ignore = "a measurement"]
    fn rate() {
        use chacha20poly1305::aead::AeadInPlace;
        use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
        const CHUNK: usize = 64 << 10;
        const CHUNKS: usize = 4096; // 256 MiB a pass
        let key = [7u8; 32];
        let nonce = [9u8; 24];
        let mut body = vec![0x5au8; CHUNK];
        let ours = super::Cipher::new(&key);
        let theirs = XChaCha20Poly1305::new(&key.into());
        let gib = (CHUNK * CHUNKS) as f64 / (1u64 << 30) as f64;
        for round in 0..3 {
            let t = std::time::Instant::now();
            let mut tag = [0u8; 16];
            for _ in 0..CHUNKS {
                tag = ours.seal(&nonce, &nonce, &mut body);
            }
            let seal = gib / t.elapsed().as_secs_f64();
            let t = std::time::Instant::now();
            for _ in 0..CHUNKS {
                let tag = ours.seal(&nonce, &nonce, &mut body);
                assert!(ours.open(&nonce, &nonce, &mut body, &tag));
            }
            let both = gib / t.elapsed().as_secs_f64();
            let t = std::time::Instant::now();
            for _ in 0..CHUNKS {
                let _ = theirs
                    .encrypt_in_place_detached(&XNonce::from(nonce), &nonce, &mut body)
                    .unwrap();
            }
            let crate_seal = gib / t.elapsed().as_secs_f64();
            std::hint::black_box(tag);
            println!("round {round}: this crate seals {seal:.2} GiB/s (seal + open of a chunk {both:.2} GiB/s of chunks), the chacha20poly1305 crate {crate_seal:.2} GiB/s; x{:.2}", seal / crate_seal);
        }
    }
}
