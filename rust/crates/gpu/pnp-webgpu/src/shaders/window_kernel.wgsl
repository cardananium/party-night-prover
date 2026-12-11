// The numerator row as a program, run over a window on the device: one
// thread per row, every thread the same straight-line program
// (`pnp_prover::window::WindowProgram`) over that row's bands, selectors
// and `beta_term`. The field (`Fr`, `fr_mont_mul`, `fr_add`, `fr_sub`)
// comes before this text in the module — `fr.wgsl`, or the unrolled CIOS
// spelling from `src/unroll_fr.rs`, which ships: the elements keep their
// form (R = 2^256) through every multiplication, so a register is a host
// `Fq` with no conversion, and the program's ops are the row loop's — the
// same field operations, which are exact — so the rows are the row loop's
// rows and `pnp-prover`'s window test holds the program to it.
//
// # The program
//
// `wp_prog` holds the ops, four words each — `[code, dst, a | b << 16, c]`
// — then the rotation table, `n_rot` words of `i32` bit patterns. Codes:
// 0 CONST (register `dst` = constant `c`), 1 BAND (band `c` at rotation
// slot `a`), 2 LOCAL (local `c`: l0, l_last, l_active, beta_term, at this
// row), 3 NEG, 4 ADD, 5 SUB, 6 MUL (registers `a`, `b`). The register
// file is a private array: WP_NREGS elements, sized by the host at module
// build (a program past it is refused there). A runtime-indexed private
// array lives in device memory, which is the price of one kernel for
// every circuit; a program compiled into straight-line WGSL would avoid
// it at a shader compile per circuit, and is the A/B this kernel invites.
//
// # The rows
//
// Thread `i` is global row `t = start + i`. Band `b` is `band_rows`
// elements from global row `base` (modulo `n`; `mask = n − 1`), so its
// element at rotation `r` of `t` is index `(t + r − base) & mask` — what
// `pnp_prover::core::Band::at` reads — computed once per rotation slot per
// thread. The locals are `rows` elements each, the output `rows` elements.

const WGW: u32 = 64u;
const WP_NREGS: u32 = __WP_NREGS__u;
const WP_MAXROT: u32 = 16u;

struct WindowParams {
    rows: u32,
    mask: u32,
    base: u32,
    start: u32,
    band_rows: u32,
    n_ops: u32,
    n_rot: u32,
    out_reg: u32,
    groups_x: u32,
    pad0: u32,
    pad1: u32,
    pad2: u32,
}

@group(0) @binding(0) var<storage, read> wp_prog: array<u32>;
@group(0) @binding(1) var<storage, read> wp_consts: array<u32>;
@group(0) @binding(2) var<storage, read> wp_bands: array<u32>;
@group(0) @binding(3) var<storage, read> wp_locals: array<u32>;
@group(0) @binding(4) var<storage, read_write> wp_out: array<u32>;
@group(0) @binding(5) var<uniform> wp: WindowParams;

var<private> wp_regs: array<Fr, WP_NREGS>;
var<private> wp_offs: array<u32, WP_MAXROT>;

fn wp_load_const(e: u32) -> Fr {
    var r: Fr;
    for (var k = 0u; k < 8u; k++) { r.w[k] = wp_consts[e * 8u + k]; }
    return r;
}
fn wp_load_band(e: u32) -> Fr {
    var r: Fr;
    for (var k = 0u; k < 8u; k++) { r.w[k] = wp_bands[e * 8u + k]; }
    return r;
}
fn wp_load_local(e: u32) -> Fr {
    var r: Fr;
    for (var k = 0u; k < 8u; k++) { r.w[k] = wp_locals[e * 8u + k]; }
    return r;
}
fn wp_store_out(e: u32, v: Fr) {
    for (var k = 0u; k < 8u; k++) { wp_out[e * 8u + k] = v.w[k]; }
}

@compute @workgroup_size(WGW)
fn k_window(@builtin(global_invocation_id) gid3: vec3<u32>) {
    let i = gid3.y * (wp.groups_x * WGW) + gid3.x;
    if (i >= wp.rows) { return; }
    let t = wp.start + i;
    let rot_at = wp.n_ops * 4u;
    for (var s = 0u; s < wp.n_rot; s++) {
        // `t + r` wraps as the i32 pattern of a negative `r` adds; the mask
        // takes it modulo `n`, which is `rotation_idx`'s rem_euclid.
        wp_offs[s] = (t + wp_prog[rot_at + s] - wp.base) & wp.mask;
    }
    var zero: Fr;
    for (var k = 0u; k < wp.n_ops; k++) {
        let code = wp_prog[k * 4u];
        let dst = wp_prog[k * 4u + 1u];
        let ab = wp_prog[k * 4u + 2u];
        let c = wp_prog[k * 4u + 3u];
        let a = ab & 0xffffu;
        let b = ab >> 16u;
        var r: Fr;
        switch code {
            case 0u: { r = wp_load_const(c); }
            case 1u: { r = wp_load_band(c * wp.band_rows + wp_offs[a]); }
            case 2u: { r = wp_load_local(c * wp.rows + i); }
            case 3u: { r = fr_sub(zero, wp_regs[a]); }
            case 4u: { r = fr_add(wp_regs[a], wp_regs[b]); }
            case 5u: { r = fr_sub(wp_regs[a], wp_regs[b]); }
            default: { r = fr_mont_mul(wp_regs[a], wp_regs[b]); }
        }
        wp_regs[dst] = r;
    }
    wp_store_out(i, wp_regs[wp.out_reg]);
}
