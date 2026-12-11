// Exclusive prefix sum, on its own three-binding group so the host can point it
// at a different array per level.
//
// The three bindings are *sub-ranges*, not whole buffers: `sin` and `sout` are
// usually two sections of the same `meta` buffer, bound at different
// 256-byte-aligned offsets. That is why `meta`'s sections are aligned at all,
// and it is what keeps the whole MSM inside WebGPU's default limit of eight
// storage buffers per shader stage.
//
// The workgroup is 128 wide because WebGPU guarantees
// `maxComputeInvocationsPerWorkgroup` >= 256 and `maxComputeWorkgroupStorageSize`
// >= 16384 bytes; the shared array is 512 bytes. The scan is over bucket counts,
// so it is a few hundred thousand u32 at worst and never the cost.

const SCAN_LOCAL: u32 = 128u;

struct Params {
    n: u32, a: u32, b: u32, c: u32,
    wbits: u32, nwindows: u32, nbuckets: u32, sgn: u32,
    groups_x: u32,
    counts: u32, offs: u32, cursor: u32, ntask: u32, taskoff: u32, indirect: u32,
    pad0: u32,
}

@group(0) @binding(0) var<storage, read>       sin:  array<u32>;
@group(0) @binding(1) var<storage, read_write> sout: array<u32>;
@group(0) @binding(2) var<storage, read_write> sums: array<u32>;
@group(0) @binding(3) var<uniform>             p:    Params;

var<workgroup> tmp: array<u32, 128>;

// The block scan is deliberately NOT folded into two dimensions: this kernel's
// `sums[workgroup_id.x]` write and the add pass's `sums[gid / 128]` read must
// agree on which block a thread is in, and under a fold `workgroup_id.x` is no
// longer the linear block index. It never needs to be — M + 1 is at most 155 649
// buckets at the widest window this crate accepts, i.e. 1 217 blocks against a
// floor of 65 535 — and `Inner::record_scan` asserts that rather than trusting
// it.
@compute @workgroup_size(128)
fn scan_block(
    @builtin(global_invocation_id) gid3: vec3<u32>,
    @builtin(local_invocation_id) lid3: vec3<u32>,
    @builtin(workgroup_id) wid3: vec3<u32>,
) {
    let gid = gid3.x;
    let lid = lid3.x;
    // `if`, not `select`: WGSL's `select` is a function and evaluates BOTH
    // arms, so `select(0u, tmp[lid - d], lid >= d)` computes `lid - d` for
    // every lane and wraps to ~2^32 on the first 127 of them. WGSL bounds-checks
    // the resulting access rather than corrupting memory, so this reads as a
    // style point and is not one: the clamped read would be a *different lane's*
    // value, and the scan would be silently wrong in its first block.
    var v = 0u;
    if (gid < p.n) { v = sin[gid]; }
    tmp[lid] = v;
    workgroupBarrier();
    var d = 1u;
    loop {
        if (d >= SCAN_LOCAL) { break; }
        var x = 0u;
        if (lid >= d) { x = tmp[lid - d]; }
        workgroupBarrier();
        tmp[lid] = tmp[lid] + x;
        workgroupBarrier();
        d = d << 1u;
    }
    let incl = tmp[lid];
    if (gid < p.n) { sout[gid] = incl - v; }
    if (lid == SCAN_LOCAL - 1u) { sums[wid3.x] = incl; }
}

@compute @workgroup_size(128)
fn scan_add(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let gid = gid3.x;
    if (gid >= p.n) { return; }
    sout[gid] = sout[gid] + sums[gid / SCAN_LOCAL];
}
