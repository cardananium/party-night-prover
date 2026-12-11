// The MSM kernels, and the harnesses that make a failure name its layer.
//
// SHARED SORTED BUCKETS, from the start. `pnp-metal` gives every thread a
// PRIVATE bucket array, which ties the window width to the thread count (4 bits,
// where blst uses 10 to 13) and makes the bucket reduction a FIXED cost of
// `nthreads x nbuckets` slots regardless of `n` — measured at 6.77 ms at
// n = 2^13, more than its own accumulation and more than blst's entire MSM.
// `pnp-vulkan` fixed it with a counting sort, measured 1.64 ms against that
// 6.77 ms and flat from 2^10 to 2^17. This is that design, translated:
//
//   1. `k_hist`     counts (point, window) pairs per bucket. `atomicAdd` on a
//                   u32 — never on a 144-byte point, which is the thing that
//                   cannot be afforded.
//   2. a prefix sum turns counts into run offsets (`scan.wgsl`).
//   3. `k_scatter`  writes each point index into its bucket's run.
//   4. `k_ntasks` / `k_indirect` split each run into sub-tasks of at most `cap`
//                   and write the sub-task dispatch's own workgroup count from
//                   the GPU, so the count never comes back to the host mid-MSM.
//   5. `k_accum`    sums one sub-task: contiguous, single-owner, no atomic and
//                   no workgroup memory anywhere.
//   6. `k_combine`  folds a bucket's sub-tasks.
//   7. `k_reduce`   the running sum over buckets, in parallel chunks.
//   8. the host does the per-window sum and the Horner recombination.
//
// # Eight storage buffers, not twelve, and that is a WebGPU constraint
//
// `maxStorageBuffersPerShaderStage` is **8** in WebGPU's default limits, and a
// browser extension on somebody else's phone is the target that cannot
// negotiate. `pnp-vulkan` uses twelve bindings; the five u32 arrays it keeps
// separate are two here, sectioned at 256-byte-aligned offsets carried in
// `Params`:
//
//   cnt   counts[M+1], ntask[M+1], cursor[M+1], and the indirect dispatch args
//   off   offs[M+1], taskoff[M+1]
//
// The split between them is not arbitrary. Every prefix scan reads a section of
// `cnt` and writes a section of `off`, and WebGPU's usage-scope validation is
// per BUFFER, not per range: a buffer bound as writable storage in a dispatch
// may not also be bound read-only in that same dispatch, however disjoint the
// ranges. A single `meta` buffer scanned in place — the direct transliteration
// of the Vulkan crate — is a validation error in the browser.
//
// The indirect arguments live in `cnt` because a buffer may carry both STORAGE
// and INDIRECT usage; the host copies them out to a small dedicated buffer
// before the dispatch that consumes them, for the same usage-scope reason.
//
// Both are `array<atomic<u32>>` throughout, even where the access is a plain
// read, because a WGSL module must give a binding one type and some sections are
// written atomically. `atomicLoad` on a storage atomic is a plain load on every
// implementation.

const WG: u32 = 64u;

struct Params {
    n: u32,
    a: u32,
    b: u32,
    c: u32,
    wbits: u32,
    nwindows: u32,
    nbuckets: u32,
    sgn: u32,
    // Workgroups dispatched in x. See `pnp_gid`.
    groups_x: u32,
    // Section bases, in u32 units: the first four into `cnt`, the last two
    // into `off`.
    counts: u32,
    ntask: u32,
    cursor: u32,
    indirect: u32,
    offs: u32,
    taskoff: u32,
    // k_accum: where the bases start in a resident base buffer. k_fold and
    // k_combine: the longest run of partial sums that is NOT folded.
    pad0: u32,
}

@group(0) @binding(0) var<storage, read>       scalars: array<u32>;
@group(0) @binding(1) var<storage, read>       bases:   array<u32>;   // affine, 24 u32
@group(0) @binding(2) var<storage, read_write> cnt:     array<atomic<u32>>;
@group(0) @binding(3) var<storage, read_write> off:     array<atomic<u32>>;
@group(0) @binding(4) var<storage, read_write> sorted:  array<u32>;   // (index << 1) | sign
@group(0) @binding(5) var<storage, read_write> part:    array<u32>;   // sub-task partials, 36 u32
@group(0) @binding(6) var<storage, read_write> bkt:     array<u32>;   // buckets, 36 u32
@group(0) @binding(7) var<storage, read_write> outp:    array<u32>;   // results, 36 u32
@group(0) @binding(8) var<uniform>             p:       Params;

// --------------------------------------------------------------------- grid
//
// `maxComputeWorkgroupsPerDimension` is 65535 in WebGPU's default limits — the
// same number Vulkan mandates as a floor, and this crate exceeds it at sizes its
// own suite runs: at the default 8-bit signed window there are 32 windows, so
// n = 2^17 is 4 194 304 (point, window) pairs and, at a 64-wide workgroup,
// 65 536 groups. One over.
//
// So the host folds past the limit and every kernel computes its linear index
// HERE. A kernel that reads `global_invocation_id.x` alone is correct until the
// first launch that needs folding and wrong after it, which is the worst failure
// shape there is. The y extent may overshoot the thread count, so each kernel's
// `if (gid >= total) { return; }` is mandatory, not defensive.
//
// `p.groups_x` and not `num_workgroups`: the builtin is not available under an
// indirect dispatch on every backend without wgpu injecting a hidden binding,
// and the one indirect dispatch here is 1-D by construction anyway.
fn pnp_gid(gid: vec3<u32>) -> u32 {
    return gid.y * (p.groups_x * WG) + gid.x;
}

// The load/store helpers are NOT here. They are emitted, unrolled, by
// `pnp_webgpu::unroll::accessors` (the shipping variant) or read from
// `shaders/accessors.wgsl` (the readable one), because
// `for (var k = 0u; k < 12u; k++) { r.x.w[k] = bases[b + k]; }` indexes a local
// `Fp` with a runtime value — which puts the whole point in device memory before
// a single field operation touches it. See `src/unroll.rs` for what that costs.

// ------------------------------------------------------------------- digits
//
// Two recodings, chosen by `p.sgn`.
//
// Unsigned: the plain w-bit window, digits 0..2^w-1, nbuckets = 2^w - 1.
//
// Signed (radix-2^w Booth): d_i = ((u + (u & 1)) >> 1) - ((u >> w) << w), where
// u is the (w+1)-bit field of the scalar starting at bit w*i - 1 and bit -1 is
// zero. That is *local* — no carry propagates between windows — which is what
// lets the histogram and the scatter compute the same digit independently.
// |d| <= 2^{w-1}, so nbuckets halves and the reduction sweep with it. nwindows
// must satisfy nwindows*w >= 256 so the top window's sign bit sits above bit
// 254; scalars are < 2^255, so the recoding is then exact.
struct Digit { mag: u32, neg: u32 }

fn get_digit(sbase: u32, w: u32) -> Digit {
    var d: Digit;
    if (p.sgn != 0u) {
        var u: u32;
        let off = i32(w * p.wbits) - 1;
        if (off < 0) {
            u = (scalars[sbase] << 1u) & ((1u << (p.wbits + 1u)) - 1u);
        } else {
            let word = u32(off) >> 5u;
            let sh = u32(off) & 31u;
            u = select(0u, scalars[sbase + word] >> sh, word < 8u);
            if (sh + p.wbits + 1u > 32u) {
                let w1 = word + 1u;
                let hi = select(0u, scalars[sbase + w1], w1 < 8u);
                u |= hi << (32u - sh);
            }
            u &= (1u << (p.wbits + 1u)) - 1u;
        }
        let dd = (u + (u & 1u)) >> 1u;
        if ((u >> p.wbits) != 0u) {
            let m = (1u << p.wbits) - dd;
            d.mag = m;
            d.neg = select(1u, 0u, m == 0u);
        } else {
            d.mag = dd;
            d.neg = 0u;
        }
    } else {
        let bit = w * p.wbits;
        let word = bit >> 5u;
        let sh = bit & 31u;
        var v = select(0u, scalars[sbase + word] >> sh, word < 8u);
        if (sh + p.wbits > 32u) {
            let w1 = word + 1u;
            let hi = select(0u, scalars[sbase + w1], w1 < 8u);
            v |= hi << (32u - sh);
        }
        d.mag = v & ((1u << p.wbits) - 1u);
        d.neg = 0u;
    }
    return d;
}

// ------------------------------------------------------------------ kernels

// Pass 1 of the sort. Thread gid handles point gid % n of window gid / n, so
// neighbouring threads read neighbouring scalars.
@compute @workgroup_size(WG)
fn k_hist(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let gid = pnp_gid(gid3);
    // p.c is the batch size: 1 for a single MSM, B for a fused one. The pair
    // space gains a job dimension and the bucket index a job stride, so B
    // independent MSMs share one sort, one scan and one accumulate pass. The
    // bases are SHARED across the batch, which is why the sorted-pair payload
    // is still the within-job point index.
    let njobs = max(p.c, 1u);
    let per_job = p.n * p.nwindows;
    let total = per_job * njobs;
    if (gid >= total) { return; }
    let e = gid / per_job;
    let r = gid - e * per_job;
    let i = r % p.n;
    let w = r / p.n;
    let d = get_digit((e * p.n + i) * 8u, w);
    if (d.mag == 0u) { return; }
    atomicAdd(&cnt[p.counts + e * (p.nwindows * p.nbuckets) + w * p.nbuckets + (d.mag - 1u)], 1u);
}

// Pass 2 of the sort. `cursor` starts at zero and is bumped atomically, so the
// slot is offs[b] + (arrival order). The arrival order inside a bucket is not
// deterministic, which is fine and deliberate: group addition is commutative, so
// every order yields the same group element. It yields a different *Jacobian
// representative* of that element, and that is not a problem either — the
// prover serialises affine coordinates, which are unique, and `G1Projective`'s
// equality is the curve's rather than a limb comparison.
@compute @workgroup_size(WG)
fn k_scatter(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let gid = pnp_gid(gid3);
    // p.c is the batch size: 1 for a single MSM, B for a fused one. The pair
    // space gains a job dimension and the bucket index a job stride, so B
    // independent MSMs share one sort, one scan and one accumulate pass. The
    // bases are SHARED across the batch, which is why the sorted-pair payload
    // is still the within-job point index.
    let njobs = max(p.c, 1u);
    let per_job = p.n * p.nwindows;
    let total = per_job * njobs;
    if (gid >= total) { return; }
    let e = gid / per_job;
    let r = gid - e * per_job;
    let i = r % p.n;
    let w = r / p.n;
    let d = get_digit((e * p.n + i) * 8u, w);
    if (d.mag == 0u) { return; }
    let b = e * (p.nwindows * p.nbuckets) + w * p.nbuckets + (d.mag - 1u);
    let slot = atomicLoad(&off[p.offs + b]) + atomicAdd(&cnt[p.cursor + b], 1u);
    sorted[slot] = (i << 1u) | d.neg;
}

// How many sub-tasks each bucket needs.
//
// This is the whole answer to the census's skew: one k=13 call carries 7 694
// scalars equal to one out of 8 192, so bucket (window 0, digit 1) receives
// 7 694 points while its neighbours receive none. One thread per bucket would
// serialise that call behind 7 694 point additions.
@compute @workgroup_size(WG)
fn k_ntasks(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let b = pnp_gid(gid3);
    if (b > p.a) { return; }             // p.a = M, the array has M+1 entries
    let c = atomicLoad(&cnt[p.counts + b]);
    atomicStore(&cnt[p.ntask + b], (c + p.b - 1u) / p.b);   // p.b = cap
}

// Write the sub-task dispatch's workgroup count from the GPU.
//
// The number of sub-tasks is only known after the scan of `ntask`, i.e. in the
// middle of the MSM. Reading it back would split the MSM into two submissions
// and a queue round trip — which on the browser path is not a fence wait but a
// promise, i.e. a return to the event loop in the middle of a proof.
@compute @workgroup_size(WG)
fn k_indirect(@builtin(global_invocation_id) gid3: vec3<u32>) {
    if (pnp_gid(gid3) != 0u) { return; }
    let s = atomicLoad(&off[p.taskoff + p.a]);   // p.a = M
    atomicStore(&cnt[p.indirect + 0u], (s + p.b - 1u) / p.b);   // p.b = WG
    atomicStore(&cnt[p.indirect + 1u], 1u);
    atomicStore(&cnt[p.indirect + 2u], 1u);
}

// The bucket a sub-task belongs to: the largest b with taskoff[b] <= s. Empty
// buckets have taskoff[b] == taskoff[b+1] and are skipped over by taking the
// largest index.
fn subtask_bucket(s: u32, M: u32) -> u32 {
    var lo = 0u;
    var hi = M;
    loop {
        if (hi - lo <= 1u) { break; }
        let mid = (lo + hi) >> 1u;
        if (atomicLoad(&off[p.taskoff + mid]) <= s) { lo = mid; } else { hi = mid; }
    }
    return lo;
}

// `k_fold` adds partial sums in groups of 2^FOLD_SHIFT, a level at a time,
// and only in a bucket whose run of them is longer than `p.pad0` (the fold
// and combine dispatches carry the threshold there; the host's rule is
// `fold_min_run`). A shorter run `k_combine` walks as it is.
const FOLD_SHIFT: u32 = 4u;

// Accumulate one sub-task: a contiguous run of at most `cap` points, all of
// which belong to the same bucket.
//
// Every bucket has a single owner per sub-task and every sub-task has a private
// output slot, so there is no atomic on a point anywhere and no workgroup-memory
// bucket array. That last part is not aesthetic: on many mobile GPUs
// "threadgroup memory" is backed by cache and DRAM rather than a real
// scratchpad, and a browser extension meets such GPUs, so a design that parks
// buckets in workgroup memory does not transfer off desktop.
//
// The dispatch is indirect and therefore 1-D, so this is the one kernel that
// reads `global_invocation_id.x` directly. It is bounded on the host instead:
// see `Inner::msm_one_submission`'s `smax` check.
@compute @workgroup_size(WG)
fn k_accum(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let s = gid3.x;
    let M = p.a;
    if (s >= atomicLoad(&off[p.taskoff + M])) { return; }

    let b = subtask_bucket(s, M);
    let j = s - atomicLoad(&off[p.taskoff + b]);

    let cap = p.b;
    let base = atomicLoad(&off[p.offs + b]);
    let start = base + j * cap;
    let end = min(base + atomicLoad(&cnt[p.counts + b]), start + cap);

    // The running sum in XYZZ (curve.wgsl): ten multiplications an addition
    // where the Jacobian mixed addition takes eleven, two to leave the form.
    var acc = p1x_zero();
    for (var k = start; k < end; k++) {
        let e = sorted[k];
        var q = load_base((e >> 1u) + p.pad0);
        if ((e & 1u) != 0u) { q.y = fp_neg(q.y); }
        acc = p1x_add_affine(acc, q);
    }
    store_p1_part(s, p1x_to_p1(acc));
}

// Fold the partial sums in groups, in place, a level at a time, so that no
// thread of `k_combine` walks a long run alone.
//
// A device runs thousands of threads side by side and each of them slowly:
// one thread adds about 11 700 points a second on an Apple-silicon GPU (86 us
// a `p1_add`), where the device as a whole adds 80 million. A serial run is
// therefore priced by its LENGTH, not by the work in it. A `k_combine` that
// walked a bucket's whole run of partial sums on one thread would pay 256 of
// them a bucket for 2^20 uniform scalars (22 ms of a 270 ms MSM), and 32 768
// when the block's scalars are all one value — 2.8 s for a block whose
// additions are 13 ms of work. Measured on Metal, 2^20 points, without this
// kernel: uniform 270 ms; one constant 3 092; all ones 2 838; booleans 1 426;
// bytes 1 437; 90 % one value 2 813. Witness columns look like the second kind
// (the census's k=13 call with 7 694 ones of 8 192; a padded lookup's
// permuted column), which is why a proof's advice and lookup commitments
// cost what its random-looking ones do, or twice that.
//
// Level L (p.b = 16^L slots) has one thread per BLOCK of 16^L consecutive
// sub-task slots, counted from slot 0 of the whole array, not from a bucket's
// start: thread u owns slots [u * 16^L, (u + 1) * 16^L), adds those of them
// that belong to the bucket of its FIRST slot — walking the level below's
// sums, 16^(L-1) apart — and writes the sum back to its first slot. So after
// the levels, a slot that is a multiple of 16^L holds the sum of its bucket's
// slots from itself to the block's end or the bucket's, whichever is first,
// and `k_combine` walks a bucket in steps as long as its position allows: a
// run of nt costs at most 15 additions a level and nt / 16^L at the top
// (32 768 -> 53; 256 -> about 30). A bucket whose run is `p.pad0` or shorter
// is left alone by every level.
//
// Blocks are global on purpose. A group counted from each bucket's own start
// needs either a second prefix scan (to give every group a thread) or one
// thread a slot with all but the leaders idle — and a device runs a workgroup
// in lockstep, so 15 idle threads in 16 wait for the one that works: that
// shape makes the uniform MSM 1.8x SLOWER (270 -> 476 ms) while fixing the
// skewed ones. Here every thread of a level has a block, nothing is
// allocated, nothing is scanned, a block is read and written by its own
// thread alone, and the sums are exact — another bracketing of the same
// abelian sum.
@compute @workgroup_size(WG)
fn k_fold(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let M = p.a;
    let step = p.b;                       // 16^L
    let u = pnp_gid(gid3);
    if (u > 0xffffffffu / step) { return; }
    let s = u * step;
    if (s >= atomicLoad(&off[p.taskoff + M])) { return; }
    let b = subtask_bucket(s, M);
    let t0 = atomicLoad(&off[p.taskoff + b]);
    let t1 = atomicLoad(&off[p.taskoff + b + 1u]);
    if (t1 - t0 <= p.pad0) { return; }
    let end = s + min(step, t1 - s);
    let below = step >> FOLD_SHIFT;       // where the level below left its sums
    var k = s + below;
    if (k >= end) { return; }
    var acc = load_p1_part(s);
    loop {
        if (k >= end) { break; }
        acc = p1_add(acc, load_p1_part(k));
        k = k + below;
    }
    store_p1_part(s, acc);
}

// Fold a bucket's sub-task partials into the bucket. Writes every bucket,
// including empty ones (as infinity), so nothing has to be zeroed first.
@compute @workgroup_size(WG)
fn k_combine(@builtin(global_invocation_id) gid3: vec3<u32>) {
    // One thread per bucket is too narrow once the window widens. At w=12 the
    // bucket count is 45 056 and such a combine measured 174.7 ms of a 418 ms
    // pipeline — 42 % — against 23.9 ms for the same work on the Metal backend.
    // That, not the accumulate, is what held this backend at w=8: the wide
    // window cuts point additions by 31 % and a one-thread-per-bucket combine
    // gives it all back.
    //
    // p.b threads share a bucket's run of partial sums by stride, writing into
    // a scratch slot each; k_reduce folds the stride back. Safe because the
    // group is abelian and the sums are exact, so a different partition of the
    // same terms is the same element.
    let nsub = max(p.b, 1u);
    let gid = pnp_gid(gid3);
    if (gid >= p.a * nsub) { return; }    // p.a = M (fused across the batch)
    let b = gid / nsub;
    let j = gid % nsub;
    let s0 = atomicLoad(&off[p.taskoff + b]);
    let s1 = atomicLoad(&off[p.taskoff + b + 1u]);
    var acc = p1_zero();
    // p.c = the levels `k_fold` ran. None, or a run too short for it to have
    // touched: the run slot by slot (by stride when nsub threads share it).
    // Otherwise (nsub is 1 then): a slot that is a multiple of 16^L holds its
    // bucket's sum over the next 16^L slots, so each step is as long as the
    // position allows.
    let levels = p.c;
    if (levels == 0u || s1 - s0 <= p.pad0) {
        var s = s0 + j;
        loop {
            if (s >= s1) { break; }
            acc = p1_add(acc, load_p1_part(s));
            s = s + nsub;
        }
    } else if (j == 0u) {
        var s = s0;
        loop {
            if (s >= s1) { break; }
            acc = p1_add(acc, load_p1_part(s));
            let lv = min(countTrailingZeros(s) / FOLD_SHIFT, levels);
            s = s + (1u << (lv * FOLD_SHIFT));
        }
    }
    store_p1_bkt(gid, acc);
}

// Sum_{d=1..nbuckets} d * B[d], per window, in parallel chunks.
//
// A chunk covering bucket indices [clo, chi) computes, from the top down,
//     acc     = sum_j (j - clo + 1) * B[j]
//     running = sum_j B[j]
// and its true contribution sum_j (j + 1) * B[j] is acc + clo * running. The
// small scalar multiple is done here rather than on the host: chunk sums
// returned to Rust would need one variable-base scalar multiplication each,
// serially, which is the expensive half of the work.
@compute @workgroup_size(WG)
fn k_reduce(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let gid = pnp_gid(gid3);
    let nch = p.a;
    // p.c is the batch size; see k_hist. The bucket array carries B jobs back
    // to back, so a reduce thread needs its job as well as its window.
    let njobs = max(p.c, 1u);
    let nsub = max(p.b, 1u);
    let per_job = p.nwindows * nch;
    if (gid >= per_job * njobs) { return; }
    let e = gid / per_job;
    let r = gid - e * per_job;
    let w = r / nch;
    let c = r % nch;

    let per = (p.nbuckets + nch - 1u) / nch;
    let clo = c * per;
    if (clo >= p.nbuckets) { store_p1_out(gid, p1_zero()); return; }
    let chi = min(clo + per, p.nbuckets);

    var running = p1_zero();
    var acc = p1_zero();
    var j = chi;
    loop {
        if (j <= clo) { break; }
        // Fold the combine stride here rather than in a kernel of its own: the
        // reduce already visits each bucket exactly once.
        let bslot = (e * (p.nwindows * p.nbuckets) + w * p.nbuckets + (j - 1u)) * nsub;
        var bb = p1_zero();
        for (var t = 0u; t < nsub; t++) { bb = p1_add(bb, load_p1_bkt(bslot + t)); }
        running = p1_add(running, bb);
        acc = p1_add(acc, running);
        j = j - 1u;
    }
    if (clo != 0u) { acc = p1_add(acc, p1_mul_small(running, clo)); }
    store_p1_out(gid, acc);
}

// Fold a window's reduce partials in groups, so the host reads few points.
//
// `k_reduce` leaves p.a partials a window — 32 at w = 8 — and the host read
// every one back and added them itself: 1 024 projective additions a
// submission whatever the MSM's size. Where the host is wasm that is 2.4 ms a
// submission (in Chrome: 6 % of a k=13 proof, 4 % of a k=15 one), paid while
// the device does nothing. Thread (e, w, g) adds the partials
// [g * per, (g + 1) * per) of window w of job e and writes one point PAST the
// partials, in the same buffer: slot `nwindows * njobs * p.a + gid`. Nothing a
// thread writes is anything another reads, and the host reads that tail alone
// (p.b points a window).
//
// The same sum in another bracketing — exact. How many groups pays is the
// host's rate against a device thread's (`DEFAULT_WINDOW_GROUPS` in lib.rs);
// a configuration of none never dispatches this.
@compute @workgroup_size(WG)
fn k_wfold(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let gid = pnp_gid(gid3);
    let nch = p.a;
    let ng = p.b;
    let njobs = max(p.c, 1u);
    if (gid >= p.nwindows * njobs * ng) { return; }
    let ew = gid / ng;                    // job * nwindows + window
    let g = gid % ng;
    let per = (nch + ng - 1u) / ng;
    let lo = g * per;
    let hi = min(lo + per, nch);
    var acc = p1_zero();
    for (var c = lo; c < hi; c++) { acc = p1_add(acc, load_p1_out(ew * nch + c)); }
    store_p1_out(p.nwindows * njobs * nch + gid, acc);
}

// ---------------------------------------------------------------- harnesses
//
// "The MSM disagrees" is a terrible diagnostic. A field multiply, a point
// addition and a digit recoding each get differentiated against
// `midnight-curves` on their own, so a failure names its layer.

// p.a: 0 mul, 1 add, 2 sub, 3 neg. Operands are raw 12-limb Montgomery words in
// `scalars` and `bases`; results are the same in `outp`.
// Field throughput, as opposed to field latency.
//
// `k_fpop` does ONE operation per thread against 24 loads and 12 stores, so it
// measures the memory path and reports 0.068 G modmul/s. The Metal backend's
// equivalent runs four independent chains of many iterations per thread and
// reports 2.918. Comparing the two gives a 43x ratio that cannot coexist with a
// 1.7x gap in the MSMs they are supposed to explain — two benchmarks, two
// different quantities.
//
// This is the throughput one: CHAINS independent dependency chains so the
// pipeline stays fed, p.b iterations each, one store at the end so nothing is
// optimised away. It is the number that says whether the accumulate kernel is
// arithmetic-bound or memory-bound, which decides whether a faster multiply is
// worth building at all.
// FOUR NAMED CHAINS, NOT AN ARRAY, and no branch inside the loop.
//
// Holding the chains in `array<Fp, 4>` and switching on the op each iteration
// does not work. WGSL has no dynamic register indexing, so the array goes to
// memory and the branch sits in the hot loop — the benchmark then measures the
// memory path it exists to avoid, the same defect as the `k_fpop` harness. That
// form reported 1.390 G modmul/s, which implied the accumulate kernel ran at
// 10.5 effective muls against a formula costing 11 — better than its own
// arithmetic, which is impossible and is how the defect shows.
@compute @workgroup_size(WG)
fn k_fpbench(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let i = pnp_gid(gid3);
    if (i >= p.n) { return; }
    var a0: Fp; var a1: Fp; var a2: Fp; var a3: Fp; var m: Fp;
    for (var k = 0u; k < 12u; k++) {
        a0.w[k] = scalars[i * 12u + k];
        a1.w[k] = scalars[((i + 1u) % p.n) * 12u + k];
        a2.w[k] = scalars[((i + 2u) % p.n) * 12u + k];
        a3.w[k] = scalars[((i + 3u) % p.n) * 12u + k];
        m.w[k] = bases[i * 12u + k];
    }

    if (p.a == 0u) {
        for (var t = 0u; t < p.b; t++) {
            a0 = mont_mul(a0, m);
            a1 = mont_mul(a1, m);
            a2 = mont_mul(a2, m);
            a3 = mont_mul(a3, m);
        }
    } else {
        for (var t = 0u; t < p.b; t++) {
            a0 = fp_add(a0, m);
            a1 = fp_add(a1, m);
            a2 = fp_add(a2, m);
            a3 = fp_add(a3, m);
        }
    }

    let r = fp_add(fp_add(a0, a1), fp_add(a2, a3));
    for (var k = 0u; k < 12u; k++) { outp[i * 12u + k] = r.w[k]; }
}

@compute @workgroup_size(WG)
fn k_fpop(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let i = pnp_gid(gid3);
    if (i >= p.n) { return; }
    var a: Fp;
    var b: Fp;
    for (var k = 0u; k < 12u; k++) {
        a.w[k] = scalars[i * 12u + k];
        b.w[k] = bases[i * 12u + k];
    }
    var r: Fp;
    switch p.a {
        case 0u: { r = mont_mul(a, b); }
        case 1u: { r = fp_add(a, b); }
        case 2u: { r = fp_sub(a, b); }
        default: { r = fp_neg(a); }
    }
    for (var k = 0u; k < 12u; k++) { outp[i * 12u + k] = r.w[k]; }
}

// p.a: 0 add(P,Q), 1 dbl(P), 2 add_affine(P, A). P from `bases` (36 u32), Q
// from `part` (36 u32), A from `sorted` (24 u32).
@compute @workgroup_size(WG)
fn k_p1op(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let i = pnp_gid(gid3);
    if (i >= p.n) { return; }
    var P: P1;
    for (var k = 0u; k < 12u; k++) {
        P.x.w[k] = bases[i * 36u + k];
        P.y.w[k] = bases[i * 36u + 12u + k];
        P.z.w[k] = bases[i * 36u + 24u + k];
    }
    var r: P1;
    if (p.a == 0u) {
        let Q = load_p1_part(i);
        r = p1_add(P, Q);
    } else if (p.a == 1u) {
        r = p1_dbl(P);
    } else {
        var A: P1A;
        for (var k = 0u; k < 12u; k++) {
            A.x.w[k] = sorted[i * 24u + k];
            A.y.w[k] = sorted[i * 24u + 12u + k];
        }
        r = p1x_to_p1(p1x_add_affine(p1x_from_p1(P), A));
    }
    store_p1_out(i, r);
}

// `(|d| << 1) | sign` for every (point, window), laid out window-major.
@compute @workgroup_size(WG)
fn k_digit(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let gid = pnp_gid(gid3);
    let total = p.n * p.nwindows;
    if (gid >= total) { return; }
    let i = gid % p.n;
    let w = gid / p.n;
    let d = get_digit(i * 8u, w);
    outp[w * p.n + i] = (d.mag << 1u) | d.neg;
}

// ---------------------------------------------------------------- self-test
//
// One dispatch, fixed vectors, fixed expected output, compared bitwise on the
// host against `midnight-curves`. See `src/selftest.rs` for what it covers and
// what it structurally cannot.
//
// Layout per vector: `scalars` holds (a, b) as 24 u32; `bases` holds (P, Q) as
// 72 u32; `sorted` holds one affine point as 24 u32; `outp` receives 156 u32.
const ST_WORDS: u32 = 156u;

@compute @workgroup_size(WG)
fn k_selftest(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let i = pnp_gid(gid3);
    if (i >= p.n) { return; }

    var a: Fp;
    var b: Fp;
    for (var k = 0u; k < 12u; k++) {
        a.w[k] = scalars[i * 24u + k];
        b.w[k] = scalars[i * 24u + 12u + k];
    }

    var P: P1;
    var Q: P1;
    for (var k = 0u; k < 12u; k++) {
        P.x.w[k] = bases[i * 72u + k];
        P.y.w[k] = bases[i * 72u + 12u + k];
        P.z.w[k] = bases[i * 72u + 24u + k];
        Q.x.w[k] = bases[i * 72u + 36u + k];
        Q.y.w[k] = bases[i * 72u + 48u + k];
        Q.z.w[k] = bases[i * 72u + 60u + k];
    }

    var A: P1A;
    for (var k = 0u; k < 12u; k++) {
        A.x.w[k] = sorted[i * 24u + k];
        A.y.w[k] = sorted[i * 24u + 12u + k];
    }

    let o = i * ST_WORDS;
    let r0 = mont_mul(a, b);
    let r1 = fp_add(a, b);
    let r2 = fp_sub(a, b);
    let r3 = fp_neg(a);
    for (var k = 0u; k < 12u; k++) {
        outp[o + k] = r0.w[k];
        outp[o + 12u + k] = r1.w[k];
        outp[o + 24u + k] = r2.w[k];
        outp[o + 36u + k] = r3.w[k];
    }

    let s0 = p1_add(P, Q);
    let s1 = p1_dbl(P);
    // The bucket loop's own addition, entered and left through its
    // conversions: the result is a Jacobian representative of the sum, which
    // the host compares as a group element.
    let s2 = p1x_to_p1(p1x_add_affine(p1x_from_p1(P), A));
    for (var k = 0u; k < 12u; k++) {
        outp[o + 48u + k] = s0.x.w[k];
        outp[o + 60u + k] = s0.y.w[k];
        outp[o + 72u + k] = s0.z.w[k];
        outp[o + 84u + k] = s1.x.w[k];
        outp[o + 96u + k] = s1.y.w[k];
        outp[o + 108u + k] = s1.z.w[k];
        outp[o + 120u + k] = s2.x.w[k];
        outp[o + 132u + k] = s2.y.w[k];
        outp[o + 144u + k] = s2.z.w[k];
    }
}
