// Shared sorted buckets: an MSM in which the buckets are shared and sorted, as
// opposed to the private-bucket kernel in curve.metal.
//
// # Why this exists
//
// `bucket_accum` gives every thread a private copy of the whole bucket array.
// Two things follow and both were measured. The window width is pinned to the
// thread count, because widening it multiplies bucket memory by 16 384 rather
// than buying parallelism — so it sits at 4 bits where blst uses 10 to 13. And
// `bucket_reduce` sweeps `nthreads x nbuckets` slots regardless of `n`, a fixed
// 6.77 ms at n=2^13 that is more than the whole accumulation and more than
// blst's entire MSM.
//
// The Vulkan backend sorts instead, and on the same GPU — through MoltenVK,
// i.e. running on Metal underneath — that was 1.4x to 1.9x faster than the
// private-bucket kernel at every size, and crossed blst at 2^15 instead of
// 2^16. That is not an API result; it is the same hardware doing less work.
// This file ports the design.
//
// # The pipeline
//
//   msm_hist     count how many (point, window) pairs land in each bucket
//   scan         exclusive prefix sum -> offs
//   msm_scatter  write point indices into their bucket's run
//   msm_ntasks   ceil(count / cap) sub-tasks per bucket
//   scan         exclusive prefix sum -> taskoff
//   msm_accum    one sub-task = a run of <= cap points in ONE bucket
//   msm_combine  fold a bucket's sub-task partials into the bucket
//   msm_reduce   sum_d d * B[d] per window, in chunks
//
// After the sort every bucket has a single owner, so there is no atomic on a
// 144-byte point anywhere — only on 32-bit counters, where contention is
// proportional to the histogram's skew rather than to the point size.
//
// # Sub-tasks are not an optimisation, they are the census
//
// One real k=13 call carries 7 694 scalars equal to one out of 8 192, so bucket
// (window 0, digit 1) receives 7 694 points while its neighbours receive none.
// One thread per bucket would serialise that call behind 7 694 point additions.
// Splitting each run into ceil(count / cap) sub-tasks bounds the accumulate
// depth at `cap`; the host picks cap near sqrt(n) so accumulate and combine are
// balanced.
//
// # No indirect dispatch, unlike the Vulkan original
//
// There the sub-task count is only known mid-MSM, and reading it back would
// split the submission — which matters on Android, where the driver watches
// submission wall time. Here the count is bounded statically:
//     sum_b ceil(count[b]/cap) <= M + (sum_b count[b])/cap <= M + n*NWINDOWS/cap
// so the host dispatches that bound and the excess threads return immediately.
// One static bound is cheaper than a round trip and much cheaper than a fence.

// Patched from the host, exactly as curve.metal's WBITS is.
#define MSM_WBITS 4
#define MSM_SIGNED 0
#define MSM_XYZZ 1

#if MSM_SIGNED
#define MSM_NBUCKETS (1u << (MSM_WBITS - 1))
#define MSM_NWINDOWS ((256u + MSM_WBITS - 1u) / MSM_WBITS)
#else
#define MSM_NBUCKETS ((1u << MSM_WBITS) - 1u)
#define MSM_NWINDOWS ((255u + MSM_WBITS - 1u) / MSM_WBITS)
#endif

struct MsmParams {
    uint n;   // points
    uint a;   // kernel-specific
    uint b;   // kernel-specific
    uint c;   // kernel-specific
};

// ---------------------------------------------------------------------- digits
//
// Unsigned: the plain w-bit window, digits 0..2^w-1.
//
// Signed (radix-2^w Booth): d = ((u + (u & 1)) >> 1) - ((u >> w) << w) over the
// (w+1)-bit field starting at bit w*i - 1, with bit -1 taken as zero. The point
// of the closed form is that it is LOCAL — no carry crosses windows — which is
// what lets msm_hist and msm_scatter compute the same digit independently
// without communicating. |d| <= 2^(w-1), so the bucket count halves and the
// reduction sweep halves with it.
static inline void get_digit(device const uint *scalars, uint sbase, uint w,
                             thread uint &mag, thread uint &neg) {
#if MSM_SIGNED
    uint u;
    int off = int(w * MSM_WBITS) - 1;
    if (off < 0) {
        u = (scalars[sbase] << 1) & ((1u << (MSM_WBITS + 1u)) - 1u);
    } else {
        uint word = uint(off) >> 5;
        uint sh = uint(off) & 31u;
        u = (word < 8u) ? (scalars[sbase + word] >> sh) : 0u;
        if (sh + MSM_WBITS + 1u > 32u) {
            uint w1 = word + 1u;
            uint hi = (w1 < 8u) ? scalars[sbase + w1] : 0u;
            u |= hi << (32u - sh);
        }
        u &= (1u << (MSM_WBITS + 1u)) - 1u;
    }
    uint d = (u + (u & 1u)) >> 1;
    if ((u >> MSM_WBITS) != 0u) {
        uint m = (1u << MSM_WBITS) - d;
        mag = m;
        neg = (m == 0u) ? 0u : 1u;
    } else {
        mag = d;
        neg = 0u;
    }
#else
    uint bit = w * MSM_WBITS;
    uint word = bit >> 5;
    uint sh = bit & 31u;
    uint v = (word < 8u) ? (scalars[sbase + word] >> sh) : 0u;
    if (sh + MSM_WBITS > 32u && word + 1u < 8u) {
        v |= scalars[sbase + word + 1u] << (32u - sh);
    }
    mag = v & ((1u << MSM_WBITS) - 1u);
    neg = 0u;
#endif
}

// ------------------------------------------------------------------- the sort

kernel void msm_hist(device const uint *scalars           [[buffer(0)]],
                     device atomic_uint *counts           [[buffer(2)]],
                     constant MsmParams &pc                [[buffer(11)]],
                     uint gid [[thread_position_in_grid]]) {
    uint total = pc.n * MSM_NWINDOWS;
    if (gid >= total) return;
    // Point-major within a window, so neighbouring threads read neighbouring
    // scalars.
    uint i = gid % pc.n;
    uint w = gid / pc.n;
    uint mag, neg;
    get_digit(scalars, i * 8u, w, mag, neg);
    if (mag == 0u) return;
    atomic_fetch_add_explicit(&counts[w * MSM_NBUCKETS + (mag - 1u)], 1u,
                              memory_order_relaxed);
}

kernel void msm_scatter(device const uint *scalars        [[buffer(0)]],
                        device const uint *offs           [[buffer(3)]],
                        device atomic_uint *cursor        [[buffer(4)]],
                        device uint *sorted               [[buffer(5)]],
                        constant MsmParams &pc             [[buffer(11)]],
                        uint gid [[thread_position_in_grid]]) {
    uint total = pc.n * MSM_NWINDOWS;
    if (gid >= total) return;
    uint i = gid % pc.n;
    uint w = gid / pc.n;
    uint mag, neg;
    get_digit(scalars, i * 8u, w, mag, neg);
    if (mag == 0u) return;
    uint b = w * MSM_NBUCKETS + (mag - 1u);
    // Arrival order inside a bucket is not deterministic, and that is fine:
    // group addition is commutative, so every order gives the same group
    // element. It gives a different Jacobian representative, but the prover
    // serialises affine coordinates, which are unique.
    uint slot = offs[b] + atomic_fetch_add_explicit(&cursor[b], 1u, memory_order_relaxed);
    sorted[slot] = (i << 1) | neg;
}

kernel void msm_ntasks(device const uint *counts          [[buffer(2)]],
                       device uint *ntask                 [[buffer(9)]],
                       constant MsmParams &pc              [[buffer(11)]],
                       uint gid [[thread_position_in_grid]]) {
    if (gid > pc.a) return;                 // pc.a = M; the array has M+1 slots
    uint c = counts[gid];
    ntask[gid] = (c + pc.b - 1u) / pc.b;    // pc.b = cap
}

// ------------------------------------------------------------- accumulate

// The bucket that owns sub-task slot `s`: the largest b with
// taskoff[b] <= s. Empty buckets have taskoff[b] == taskoff[b+1] and are
// skipped by taking the largest index.
static inline uint subtask_bucket(device const uint *taskoff, uint M, uint s) {
    uint lo = 0u, hi = M;
    while (hi - lo > 1u) {
        uint mid = (lo + hi) >> 1;
        if (taskoff[mid] <= s) lo = mid; else hi = mid;
    }
    return lo;
}

kernel void msm_accum(device const uint *bases            [[buffer(1)]],
                      device const uint *counts           [[buffer(2)]],
                      device const uint *offs             [[buffer(3)]],
                      device const uint *sorted           [[buffer(5)]],
                      device uint *part                   [[buffer(6)]],
                      device const uint *taskoff          [[buffer(10)]],
                      constant MsmParams &pc               [[buffer(11)]],
                      uint gid [[thread_position_in_grid]]) {
    uint M = pc.a;
    if (gid >= taskoff[M]) return;          // the static bound over-dispatches

    uint b = subtask_bucket(taskoff, M, gid);
    uint j = gid - taskoff[b];

    uint cap = pc.b;
    uint start = offs[b] + j * cap;
    uint end = min(offs[b] + counts[b], start + cap);

#if MSM_XYZZ
    P1X acc = p1x_zero();
#else
    P1 acc;
    for (int t = 0; t < NL; t++) { acc.x.l[t] = 0u; acc.y.l[t] = 0u; acc.z.l[t] = 0u; }
#endif
    for (uint k = start; k < end; k++) {
        uint e = sorted[k];
        P1A q = load_p1a(bases, e >> 1);
        if ((e & 1u) != 0u) {
            Fp zero; for (int t = 0; t < NL; t++) zero.l[t] = 0u;
            q.y = fp_sub(zero, q.y);
        }
#if MSM_XYZZ
        acc = p1x_add_affine(acc, q);
#else
        acc = p1_add_affine(acc, q);
#endif
    }
#if MSM_XYZZ
    store_p1(part, gid, p1x_to_p1(acc));
#else
    store_p1(part, gid, acc);
#endif
}

// FOLD: the partial sums of a long run added in place in groups of
// 2^MSM_FOLD_SHIFT, a level at a time, so that no thread of
// `msm_combine_part` walks a long run.
//
// One GPU thread adds points slowly, so a serial run costs its length, not
// its work (`k_fold` in pnp-webgpu's msm.wgsl has the figures). Equal
// scalars share a bucket in every window: all ones at 2^15 is one bucket of
// 2 048 partial sums, and the stride split leaves 256 of them in a row on
// each of its `nsub` threads — measured at 24.4 ms of GPU time against 8.4
// for random scalars, and 4.9 ms folded.
//
// Level L (pc.b = 16^L) has one thread per BLOCK of 16^L consecutive slots
// of the whole sub-task array, counted from slot 0, not from a bucket's
// start: thread u owns slots [u 16^L, (u + 1) 16^L), adds those of them that
// belong to the bucket of its first slot — the sums the level below left
// 16^(L-1) apart — and writes the total to its first slot. After the
// levels, a slot that is a multiple of 16^L holds its bucket's sum from
// itself to the block's end or the bucket's, whichever is first. A bucket
// whose run is pc.c (`min_run`) or shorter is left alone by every level and
// walked by stride in `msm_combine_part`, as before.
//
// Blocks are global on purpose: groups counted from each bucket's start
// need a second scan or a thread a slot with all but the leaders idle, and
// the WebGPU sibling measured that shape slower on uniform scalars.
// Here a block is read and written by its own thread alone and nothing is
// allocated. Exact: another bracketing of the same abelian sum.
#define MSM_FOLD_SHIFT 4u

kernel void msm_fold(device uint *part                    [[buffer(6)]],
                     device const uint *taskoff           [[buffer(10)]],
                     constant MsmParams &pc                [[buffer(11)]],
                     uint gid [[thread_position_in_grid]]) {
    uint M = pc.a, step = pc.b, min_run = pc.c;
    if (gid > 0xffffffffu / step) return;
    uint s = gid * step;
    if (s >= taskoff[M]) return;
    uint b = subtask_bucket(taskoff, M, s);
    uint t1 = taskoff[b + 1u];
    if (t1 - taskoff[b] <= min_run) return;
    uint end = s + min(step, t1 - s);
    uint below = step >> MSM_FOLD_SHIFT;    // where the level below left its sums
    uint k = s + below;
    if (k >= end) return;
    P1 acc = load_p1(part, s);
    for (; k < end; k += below) acc = p1_add(acc, load_p1(part, k));
    store_p1(part, s, acc);
}

// COMBINE, SPLIT IN TWO.
//
// One thread per bucket summing that bucket's run of partial sums is the
// obvious shape and it is far too narrow: M is 512 at w=4 and 1376 at w=6, so
// this kernel was measured at 38.6 % of GPU execution time at k=15 while
// occupying about a thousand lanes. The same disease `msm_reduce` had.
//
// So the run is split across `nsub` threads by stride — thread j of bucket b
// takes partials j, j+nsub, j+2*nsub — into a scratch array, and a second
// kernel folds the nsub values per bucket. The grid becomes M*nsub.
//
// The split is safe because the group is abelian: a different partition of the
// same terms is the same element. It is not merely the same *representative* —
// the sum is exact — so the proof bytes are unchanged, which the census and the
// split-invariance check both verify rather than assume.
//
// Two dispatches instead of one costs nothing measurable: a dispatch is priced
// at 0.002 ms and all fifteen of this pipeline's at 0.037 ms.
//
// A run that `msm_fold` folded (`levels` > 0 and longer than `min_run`) is
// walked by levels instead: a slot that is a multiple of 16^L holds its
// bucket's sum over the next 16^L slots, so each step is as long as the
// position allows. Thread j of the bucket adds the steps j, j + nsub,
// j + 2 nsub of that walk — the stride split again, over the walk's steps
// rather than its slots; every thread walks the positions, which costs
// integer operations, and adds only its own. `ctz(0)` is 32 in MSL, so slot
// 0 takes the top level.
kernel void msm_combine_part(device uint *part                [[buffer(6)]],
                             device uint *scratch             [[buffer(12)]],
                             device const uint *taskoff       [[buffer(10)]],
                             constant MsmParams &pc            [[buffer(11)]],
                             constant uint &levels             [[buffer(15)]],
                             constant uint &min_run            [[buffer(16)]],
                             uint gid [[thread_position_in_grid]]) {
    uint m = pc.a, nsub = pc.b;
    if (gid >= m * nsub) return;
    uint b = gid / nsub, j = gid % nsub;
    uint s0 = taskoff[b], s1 = taskoff[b + 1u];
    P1 acc;
    for (int t = 0; t < NL; t++) { acc.x.l[t] = 0u; acc.y.l[t] = 0u; acc.z.l[t] = 0u; }
    if (levels == 0u || s1 - s0 <= min_run) {
        for (uint s = s0 + j; s < s1; s += nsub) acc = p1_add(acc, load_p1(part, s));
    } else {
        uint i = 0u;
        for (uint s = s0; s < s1; i++) {
            if (i % nsub == j) acc = p1_add(acc, load_p1(part, s));
            uint lv = min(ctz(s) / MSM_FOLD_SHIFT, levels);
            s += 1u << (lv * MSM_FOLD_SHIFT);
        }
    }
    store_p1(scratch, gid, acc);
}

// THERE IS NO FOLD KERNEL. Folding the nsub partial sums back into one value
// per bucket is exactly what `msm_reduce`'s first act already is — it visits
// each bucket once — so a separate kernel to do it would cost 1.15 ms of a
// 6.0 ms pipeline (19 %) re-reading what the next kernel is about to read, at
// M threads, which at w=4 is 512. Reduce folds inline instead, and the bucket
// array disappears with it.

// ------------------------------------------------------- persistent buckets
//
// A commitment whose operands arrive a block at a time (the paged prover) is
// the same Pippenger sum whatever the block: the digit of a
// scalar does not depend on which block the scalar came in, so a bucket
// may accumulate across blocks and be reduced ONCE. This kernel is the
// only thing the streamed pipeline adds: after `msm_combine_part` has left
// a block's per-bucket sums in `scratch` (M x nsub partials), fold them
// into a bucket array that outlives the block. One thread per bucket, M of
// them; nsub + 1 additions each. At the end of the stream `msm_reduce`
// reads this array with nsub = 1 — it IS the bucket array that kernel
// always summed — and nothing after it differs from the whole-slice path.
//
// NOT in place: `prev` is the state after the last COMPLETED submission
// and `next` receives prev + this block, so a submission that faults
// (its outputs must not be read) leaves `prev` exactly as it was and the host
// can finish from it. The two arrays alternate roles per
// block; every slot of `next` is written, so its old contents never matter.
//
// The group is abelian, so the element per bucket is the same whether its
// points arrived in one block or twenty; the proof bytes are the affine
// coordinates, which are unique. What is NOT the same is the Jacobian
// representative, for the same reason it never was (`msm_scatter`'s atomic
// cursor), so the tests compare affine bytes, never raw limbs.
kernel void msm_bucket_fold(device const uint *scratch          [[buffer(12)]],
                            device const uint *prev             [[buffer(13)]],
                            device uint *next                   [[buffer(14)]],
                            constant MsmParams &pc               [[buffer(11)]],
                            uint gid [[thread_position_in_grid]]) {
    uint m = pc.a, nsub = pc.b;
    if (gid >= m) return;
    P1 acc = load_p1(prev, gid);
    for (uint t = 0u; t < nsub; t++) acc = p1_add(acc, load_p1(scratch, gid * nsub + t));
    store_p1(next, gid, acc);
}

// ---------------------------------------------------------------- reduce
//
// A chunk covering bucket indices [clo, chi) computes, from the top down,
//     acc     = sum_j (j - clo + 1) * B[j]
//     running = sum_j B[j]
// and its true contribution sum_j (j + 1) * B[j] is acc + clo * running. The
// small scalar multiple is done here and not on the host, because chunk sums
// returned to Rust would each need a variable-base scalar multiplication,
// serially — the expensive half of the work.

static inline P1 p1_mul_small(P1 p, uint k) {
    P1 acc;
    for (int t = 0; t < NL; t++) { acc.x.l[t] = 0u; acc.y.l[t] = 0u; acc.z.l[t] = 0u; }
    P1 cur = p;
    while (k != 0u) {
        if ((k & 1u) != 0u) acc = p1_add(acc, cur);
        cur = p1_dbl(cur);
        k >>= 1;
    }
    return acc;
}

kernel void msm_reduce(device uint *scratch               [[buffer(12)]],
                       device uint *outp                  [[buffer(8)]],
                       constant MsmParams &pc              [[buffer(11)]],
                       uint gid [[thread_position_in_grid]]) {
    uint nch = pc.a, nsub = pc.b;
    if (gid >= MSM_NWINDOWS * nch) return;
    uint w = gid / nch;
    uint c = gid % nch;

    uint per = (MSM_NBUCKETS + nch - 1u) / nch;
    uint clo = c * per;
    P1 z;
    for (int t = 0; t < NL; t++) { z.x.l[t] = 0u; z.y.l[t] = 0u; z.z.l[t] = 0u; }
    if (clo >= MSM_NBUCKETS) { store_p1(outp, gid, z); return; }
    uint chi = min(clo + per, MSM_NBUCKETS);

    P1 running = z, acc = z;
    for (uint j = chi; j > clo; j--) {
        uint b = w * MSM_NBUCKETS + (j - 1u);
        P1 bb = z;
        for (uint t = 0u; t < nsub; t++) bb = p1_add(bb, load_p1(scratch, b * nsub + t));
        running = p1_add(running, bb);
        acc = p1_add(acc, running);
    }
    if (clo != 0u) acc = p1_add(acc, p1_mul_small(running, clo));
    store_p1(outp, gid, acc);
}

// ------------------------------------------------------------ window fold
//
// `msm_reduce` leaves `nch` partials per window. Reading every one of them
// back and folding them on rayon costs 4 096 points at w=8, 155 648 at w=14,
// 144 bytes and one host addition apiece; reading back 64 per window instead
// was measured 1.3-1.6x faster on the same GPU. This is that fold. Thread
// (w, g) sums the chunks [g*per, (g+1)*per) of window w and writes one point at
// `MSM_NWINDOWS * nch + w * ng + g` — past the chunk array in the same
// buffer, so nothing it writes is anything another thread reads; the host
// sizes `out` for both halves.
//
// Same element per window whatever the association (the note on
// `msm_bucket_fold` says why); the host's own per-window fold runs on rayon,
// in whatever order.
kernel void msm_window_fold(device uint *outp                 [[buffer(8)]],
                            constant MsmParams &pc             [[buffer(11)]],
                            uint gid [[thread_position_in_grid]]) {
    uint nch = pc.a, ng = pc.b;
    if (gid >= MSM_NWINDOWS * ng) return;
    uint w = gid / ng;
    uint g = gid % ng;
    uint per = (nch + ng - 1u) / ng;
    uint lo = g * per;
    uint hi = min(lo + per, nch);
    P1 acc;
    for (int t = 0; t < NL; t++) { acc.x.l[t] = 0u; acc.y.l[t] = 0u; acc.z.l[t] = 0u; }
    for (uint c = lo; c < hi; c++) acc = p1_add(acc, load_p1(outp, w * nch + c));
    store_p1(outp, MSM_NWINDOWS * nch + gid, acc);
}

// ------------------------------------------------------------------- scan
//
// Exclusive prefix sum over M+1 counters. M is at most a few thousand, so this
// is never the cost — but a serial scan on one GPU thread would be, at roughly
// a hundred nanoseconds per dependent load.

#define SCAN_LOCAL 512u

kernel void scan_block(device const uint *sin             [[buffer(0)]],
                       device uint *sout                  [[buffer(1)]],
                       device uint *sums                  [[buffer(2)]],
                       constant MsmParams &pc              [[buffer(11)]],
                       uint gid [[thread_position_in_grid]],
                       uint lid [[thread_position_in_threadgroup]],
                       uint wid [[threadgroup_position_in_grid]],
                       threadgroup uint *tmp              [[threadgroup(0)]]) {
    uint v = (gid < pc.n) ? sin[gid] : 0u;
    tmp[lid] = v;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    for (uint d = 1u; d < SCAN_LOCAL; d <<= 1u) {
        uint x = (lid >= d) ? tmp[lid - d] : 0u;
        threadgroup_barrier(mem_flags::mem_threadgroup);
        tmp[lid] += x;
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }
    uint incl = tmp[lid];
    if (gid < pc.n) sout[gid] = incl - v;
    if (lid == SCAN_LOCAL - 1u) sums[wid] = incl;
}

kernel void scan_add(device uint *sout                    [[buffer(1)]],
                     device const uint *sums              [[buffer(2)]],
                     constant MsmParams &pc                [[buffer(11)]],
                     uint gid [[thread_position_in_grid]]) {
    if (gid >= pc.n) return;
    sout[gid] += sums[gid / SCAN_LOCAL];
}

kernel void msm_zero(device uint *p                       [[buffer(0)]],
                     constant MsmParams &pc                [[buffer(11)]],
                     uint gid [[thread_position_in_grid]]) {
    if (gid < pc.n) p[gid] = 0u;
}
