// The readable load and store helpers, for a flat `array<u32>` binding.
//
// This is the reference form. `pnp_webgpu::unroll::accessors` emits the same
// seven functions with the loops unrolled, and that is what ships: a local `Fp`
// indexed by a runtime value cannot live in registers, so the loop below puts
// the whole point in device memory before any arithmetic touches it. See
// `src/unroll.rs` for the measurement and `tests/differential.rs` for the gate
// that holds the two forms to the same bits.

fn load_base(i: u32) -> P1A {
    let b = i * 24u;
    var r: P1A;
    for (var k = 0u; k < 12u; k++) {
        r.x.w[k] = bases[b + k];
        r.y.w[k] = bases[b + 12u + k];
    }
    return r;
}

fn load_p1_bkt(i: u32) -> P1 {
    let b = i * 36u;
    var r: P1;
    for (var k = 0u; k < 12u; k++) {
        r.x.w[k] = bkt[b + k];
        r.y.w[k] = bkt[b + 12u + k];
        r.z.w[k] = bkt[b + 24u + k];
    }
    return r;
}

fn store_p1_bkt(i: u32, v: P1) {
    let b = i * 36u;
    for (var k = 0u; k < 12u; k++) {
        bkt[b + k] = v.x.w[k];
        bkt[b + 12u + k] = v.y.w[k];
        bkt[b + 24u + k] = v.z.w[k];
    }
}

fn load_p1_part(i: u32) -> P1 {
    let b = i * 36u;
    var r: P1;
    for (var k = 0u; k < 12u; k++) {
        r.x.w[k] = part[b + k];
        r.y.w[k] = part[b + 12u + k];
        r.z.w[k] = part[b + 24u + k];
    }
    return r;
}

fn store_p1_part(i: u32, v: P1) {
    let b = i * 36u;
    for (var k = 0u; k < 12u; k++) {
        part[b + k] = v.x.w[k];
        part[b + 12u + k] = v.y.w[k];
        part[b + 24u + k] = v.z.w[k];
    }
}

fn load_p1_out(i: u32) -> P1 {
    let b = i * 36u;
    var r: P1;
    for (var k = 0u; k < 12u; k++) {
        r.x.w[k] = outp[b + k];
        r.y.w[k] = outp[b + 12u + k];
        r.z.w[k] = outp[b + 24u + k];
    }
    return r;
}

fn store_p1_out(i: u32, v: P1) {
    let b = i * 36u;
    for (var k = 0u; k < 12u; k++) {
        outp[b + k] = v.x.w[k];
        outp[b + 12u + k] = v.y.w[k];
        outp[b + 24u + k] = v.z.w[k];
    }
}
