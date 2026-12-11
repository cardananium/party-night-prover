// The number-theoretic transform over BLS12-381's scalar field, on the device:
// the bindings and the two kernels. The field (`Fr`, `fr_mont_mul`, `fr_add`,
// `fr_sub`) comes before this text in the module — `fr.wgsl`, or its unrolled
// twin from `src/unroll_fr.rs`, which ships.
//
// What this computes: the size-n DFT of `n` field elements on a primitive
// n-th root of unity `omega` — `out[k] = sum_j a[j] * omega^(j*k)` — which is
// what `pnp_domain::fft` computes on the CPU for one block of a column (the
// in-memory transform that the paged prover's blocked transforms are made of).
// The DFT is one function of its input: any correct evaluation gives the same
// field elements, so a block transformed here is byte for byte the block the
// CPU would have produced, and `tests/ntt.rs` holds it there.
//
// # The field
//
// `Fr` is 8 x 32-bit words, little-endian, Montgomery form with R = 2^256 —
// `blst_fr`'s layout, and `midnight_curves::Fq`'s (which is this field; the
// crate names the scalar field `Fq`). A storage buffer of these is a host
// array of `Fq` with no conversion on either side. Inside `fr_mont_mul` the
// words split into 16 x 16-bit limbs for the same reason `fp.wgsl` splits
// into 24: `a*b + t + C` with every term below 2^16 is at most 2^32-1, so
// the CIOS accumulators fit a u32 without a 64-bit integer, which WGSL does
// not have. The constants are `fp.wgsl`'s derivation on r instead of p and
// are cross-checked against `midnight_curves::Fq` by `shaders.rs`'s tests.
//
// `fr.wgsl` is written rolled, as `fp.wgsl` is: the readable form. What
// ships is unrolled (`src/unroll_fr.rs`), for `src/unroll.rs`'s reason — a
// runtime-indexed local array lives in device memory — and spells the
// multiply on 13-bit limbs with lazy carries (`field_module_comba13`), the
// twiddle table scaled so the elements keep their form. `tests/ntt.rs`
// holds every spelling to the CPU's bytes and times them on a 2^22 block.
//
// # The transform
//
// Iterative radix-2 Cooley-Tukey in place in `data`: `k_ntt_bitrev`
// permutes it into bit-reversed order (thread `i` swaps `i` and `rev(i)`
// when `i < rev(i)`), then
// `k_ntt_stage` runs once per stage s = 1..log_n with `half = 2^(s-1)`:
// butterfly t pairs `i0 = (t / half) * 2 * half + t % half` with
// `i1 = i0 + half` on the twiddle `omega^((t % half) * (n/2)/half)`, from a
// table of `omega^i`, i < n/2, the host builds once per (omega, n). The
// output is in natural order, as `fft_with`'s is.
//
// The linear thread index comes from `p.groups_x`, as every kernel of this
// crate's does (`msm.wgsl` says why `num_workgroups` is not it).

const WGN: u32 = 64u;

struct NttParams {
    n: u32,
    half: u32,
    tw_stride: u32,
    log_n: u32,
    groups_x: u32,
    // The input twist's split (`ntt.rs`: `NttTwist`), 0 for none: element
    // `i` is multiplied by `twist[i & (2^lo - 1)]` and then by
    // `twist[2^lo + (i >> lo)]` as the permutation reads it.
    twist_lo: u32,
    pad1: u32,
    pad2: u32,
}

@group(0) @binding(0) var<storage, read_write> ntt_data: array<u32>;
@group(0) @binding(2) var<storage, read> ntt_tw: array<u32>;
@group(0) @binding(3) var<uniform> np: NttParams;
@group(0) @binding(4) var<storage, read> ntt_twist: array<u32>;

fn ntt_gid(gid: vec3<u32>) -> u32 {
    return gid.y * (np.groups_x * WGN) + gid.x;
}

fn fr_load_data(i: u32) -> Fr {
    var r: Fr;
    for (var k = 0u; k < NWR; k++) { r.w[k] = ntt_data[i * 8u + k]; }
    return r;
}
fn fr_store_data(i: u32, v: Fr) {
    for (var k = 0u; k < NWR; k++) { ntt_data[i * 8u + k] = v.w[k]; }
}
fn fr_load_tw(i: u32) -> Fr {
    var r: Fr;
    for (var k = 0u; k < NWR; k++) { r.w[k] = ntt_tw[i * 8u + k]; }
    return r;
}
fn fr_load_twist(i: u32) -> Fr {
    var r: Fr;
    for (var k = 0u; k < NWR; k++) { r.w[k] = ntt_twist[i * 8u + k]; }
    return r;
}

// Element `i` times its input twist `c · r^i` when the transform has one,
// from the two tables (two multiplies an element; the four-step
// transform's coset twist, twiddle and scale come in this way).
fn ntt_twisted(i: u32, x: Fr) -> Fr {
    var v = x;
    if (np.twist_lo != 0u) {
        let lo_n = 1u << np.twist_lo;
        v = fr_mont_mul(v, fr_load_twist(i & (lo_n - 1u)));
        v = fr_mont_mul(v, fr_load_twist(lo_n + (i >> np.twist_lo)));
    }
    return v;
}

// `data[rev(i)] = data[i] (· c · r^i)` in place: the bit-reversal is a
// product of disjoint swaps, so thread `i` swaps `i` and `r = rev(i)` when
// `i < r`, twisting each element by its own index on the way, twists `i`
// where `i = r`, and does nothing where `i > r` — every element is read and
// written by one thread, so no buffer is needed beside `data`.
//
// Several columns of `2^log_n` elements one after the other (`np.n` is all
// of them, `OP_NTT_MANY`): the index that is reversed and twisted is the
// lane inside the column, `base` the column's first element, so each column
// is permuted and twisted as if it were alone. With one column `lane` is
// `i` and `base` 0: the single transform's program. The stage kernel needs
// nothing of this — a butterfly group is 2·half elements, a divisor
// of the column, so no group crosses one, and `tw_stride` is the column's.
@compute @workgroup_size(WGN)
fn k_ntt_bitrev(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let i = ntt_gid(gid3);
    if (i >= np.n) { return; }
    let lane = i & ((1u << np.log_n) - 1u);
    let base = i - lane;
    let r = reverseBits(lane) >> (32u - np.log_n);
    if (r < lane) { return; }
    let a = ntt_twisted(lane, fr_load_data(i));
    if (r == lane) {
        fr_store_data(i, a);
        return;
    }
    let b = ntt_twisted(r, fr_load_data(base + r));
    fr_store_data(base + r, a);
    fr_store_data(i, b);
}

// One stage: butterfly `t` of `n/2`.
@compute @workgroup_size(WGN)
fn k_ntt_stage(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let t = ntt_gid(gid3);
    if (t >= (np.n >> 1u)) { return; }
    let j = t % np.half;
    let g = t / np.half;
    let i0 = g * 2u * np.half + j;
    let i1 = i0 + np.half;
    let w = fr_load_tw(j * np.tw_stride);
    let u = fr_load_data(i0);
    let v = fr_mont_mul(fr_load_data(i1), w);
    fr_store_data(i0, fr_add(u, v));
    fr_store_data(i1, fr_sub(u, v));
}
