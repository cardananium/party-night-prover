// A transform stays in Montgomery form. Four uint parameters are n, log_n,
// half, twist_lo; zero twist_lo disables the optional split power table.
struct NttParams { uint n, log_n, h, twist_lo; };
inline Fr ntt_twist(Fr a, uint i, device const Fr *twist, uint lo) {
    if (!lo) return a;
    uint low = 1u << lo;
    return fr_mul(fr_mul(a, twist[i & (low - 1u)]), twist[low + (i >> lo)]);
}
kernel void ntt_bitrev(device Fr *a [[buffer(0)]], device const Fr *tw [[buffer(1)]],
    device const Fr *twist [[buffer(2)]], constant NttParams &p [[buffer(3)]], uint i [[thread_position_in_grid]]) {
    if (i >= p.n) return;
    uint r = reverse_bits(i) >> (32u - p.log_n);
    if (i > r) return;
    Fr x = ntt_twist(a[i], i, twist, p.twist_lo);
    if (i < r) {
        Fr y = ntt_twist(a[r], r, twist, p.twist_lo);
        a[i] = y;
    }
    a[r] = x;
}
kernel void ntt_stage(device Fr *a [[buffer(0)]], device const Fr *tw [[buffer(1)]],
    device const Fr *twist [[buffer(2)]], constant NttParams &p [[buffer(3)]], uint t [[thread_position_in_grid]]) {
    if (t >= p.n / 2u) return;
    uint j = t & (p.h - 1u);
    uint i = (t / p.h) * (2u * p.h) + j;
    Fr u = a[i];
    Fr v = fr_mul(a[i + p.h], tw[j * (p.n / (2u * p.h))]);
    a[i] = fr_add(u, v);
    a[i + p.h] = fr_sub(u, v);
}
kernel void ntt_stage2(device Fr *a [[buffer(0)]], device const Fr *tw [[buffer(1)]],
    device const Fr *twist [[buffer(2)]], constant NttParams &p [[buffer(3)]], uint t [[thread_position_in_grid]]) {
    if (t >= p.n / 4u) return;
    uint h = p.h, j = t & (h - 1u), i = (t / h) * (4u * h) + j;
    uint stride = p.n / (2u * h);
    Fr w = tw[j * stride];
    Fr a0 = a[i], a1 = fr_mul(a[i + h], w);
    Fr a2 = a[i + 2u*h], a3 = fr_mul(a[i + 3u*h], w);
    Fr b0 = fr_add(a0, a1), b1 = fr_sub(a0, a1);
    Fr b2 = fr_add(a2, a3), b3 = fr_sub(a2, a3);
    Fr c2 = fr_mul(b2, tw[j * (stride / 2u)]);
    Fr c3 = fr_mul(b3, tw[(j + h) * (stride / 2u)]);
    a[i] = fr_add(b0, c2);
    a[i + 2u*h] = fr_sub(b0, c2);
    a[i + h] = fr_add(b1, c3);
    a[i + 3u*h] = fr_sub(b1, c3);
}
