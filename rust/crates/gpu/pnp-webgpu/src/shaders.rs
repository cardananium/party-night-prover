//! The WGSL sources, assembled, and the gate that says their constants are the
//! field's.
//!
//! WGSL has no `#include` and no preprocessor of any kind, which is the one
//! place it is poorer than both GLSL and MSL. There are two ways to live with
//! that: a build script that concatenates, or concatenation at run time from
//! `include_str!`. This crate does the second, and the reason is the browser:
//! `build.rs` cannot run in a browser, and a crate whose shader assembly lives
//! in a build script has a build step that the wasm target has to reproduce.
//! `include_str!` puts the sources in the binary as `&'static str` on every
//! target, and `concat` is a `String` allocation once per process.
//!
//! `pnp-vulkan` needs a three-tier `build.rs` because SPIR-V is a binary format
//! that something has to *compile*. WGSL is source, and WebGPU's contract is
//! that the implementation compiles it. That is one whole tier of build
//! machinery that this backend does not have and Vulkan cannot avoid.

/// The field layer. Included by every module.
pub const FP: &str = include_str!("shaders/fp.wgsl");
/// G1 in Jacobian coordinates. Needs [`FP`].
pub const CURVE: &str = include_str!("shaders/curve.wgsl");
/// The MSM kernels and the harnesses. Needs [`FP`] and [`CURVE`].
pub const MSM: &str = include_str!("shaders/msm.wgsl");
/// The prefix scan. Self-contained.
pub const SCAN: &str = include_str!("shaders/scan.wgsl");
/// The scalar field, rolled (`fr.wgsl`): the readable reference the unrolled
/// twin is held to.
pub const FR: &str = include_str!("shaders/fr.wgsl");
/// The transform's bindings and kernels (`ntt_kernels.wgsl`), after a field.
pub const NTT_KERNELS: &str = include_str!("shaders/ntt_kernels.wgsl");
/// The numerator window kernel (`src/window.rs`), with `__WP_NREGS__` for
/// the register file's size.
pub const WINDOW_KERNEL: &str = include_str!("shaders/window_kernel.wgsl");
/// The readable buffer accessors. Needs [`FP`] and [`CURVE`] and the bindings in
/// [`MSM`].
pub const ACCESSORS: &str = include_str!("shaders/accessors.wgsl");

/// Which spelling of the field layer and the buffer accessors to compile.
///
/// The two compute the same function on the same representation and must produce
/// bit-identical output; `tests/differential.rs` enforces that on the census, so
/// which one a device runs can only change the speed and never the bits. That is
/// the same discipline `pnp-vulkan` applies to its three `FP_VARIANT`s, for the
/// same reason: a variant you cannot switch to safely is a variant you cannot
/// measure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kernels {
    /// Every fixed-count loop unrolled by [`crate::unroll`]. **Ships.** 3.11x on
    /// `mont_mul` and 12.19x on `p1_add`, because a WGSL local array indexed by
    /// a runtime value cannot live in registers.
    #[default]
    Unrolled,
    /// The loops as written in `shaders/fp.wgsl` and `shaders/accessors.wgsl`.
    /// The reference a reviewer reads, and the control the unrolled one is
    /// measured against.
    Rolled,
}

/// The module every pipeline but the scan is built from.
pub fn msm_module(k: Kernels) -> String {
    // The one hook the fault-injection harness needs. Off unless a test has
    // installed a mutant, and `apply` is a no-op then.
    #[cfg(feature = "fault-variants")]
    let finish = crate::mutants::apply;
    #[cfg(not(feature = "fault-variants"))]
    let finish = |s: String| s;

    let mut s = String::with_capacity(128 * 1024);
    match k {
        Kernels::Rolled => s.push_str(FP),
        Kernels::Unrolled => s.push_str(&crate::unroll::field_module()),
    }
    s.push('\n');
    s.push_str(CURVE);
    s.push('\n');
    match k {
        Kernels::Rolled => s.push_str(ACCESSORS),
        Kernels::Unrolled => s.push_str(&crate::unroll::accessors()),
    }
    s.push('\n');
    s.push_str(MSM);
    finish(s)
}

pub fn scan_module() -> String {
    SCAN.to_string()
}

/// The module the NTT pipelines are built from: the scalar field — rolled, or
/// unrolled by [`crate::unroll_fr`], which ships — then the kernels.
/// The scalar-field multiplier the device transform is spelled with — two
/// spellings of one function, both unrolled; `tests/ntt.rs` holds each to
/// the CPU's bytes, and `Kernels::Rolled` ignores this and takes `fr.wgsl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NttMul {
    /// 16-bit limbs, CIOS (`unroll_fr::field_module`): `fp.wgsl`'s shape on
    /// r. The control.
    Cios16,
    /// 13-bit limbs, product scanning with lazy carries
    /// (`unroll_fr::field_module_comba13`): 20 products of 26 bits sum below
    /// 2^31, so the inner loops carry nothing. Reduces by 2^260, which the
    /// twiddle table absorbs. **Ships.**
    #[default]
    Comba13,
}

/// The transform's module: the field in the spelling asked for, then the
/// kernels.
pub fn ntt_module(k: Kernels, mul: NttMul) -> String {
    let mut s = String::with_capacity(96 * 1024);
    match (k, mul) {
        (Kernels::Rolled, _) => s.push_str(FR),
        (Kernels::Unrolled, NttMul::Cios16) => s.push_str(&crate::unroll_fr::field_module()),
        (Kernels::Unrolled, NttMul::Comba13) => {
            s.push_str(&crate::unroll_fr::field_module_comba13())
        }
    }
    s.push('\n');
    s.push_str(NTT_KERNELS);
    s
}

/// The window kernel's module: the scalar field in the CIOS spelling —
/// its multiplication keeps the elements' form, which an interpreter over
/// host elements needs (the Comba spelling reduces by 2^260 and would want
/// a correction per multiply) — then the kernel with a register file of
/// `nregs` elements.
pub fn window_module(k: Kernels, nregs: u32) -> String {
    let mut s = String::with_capacity(64 * 1024);
    match k {
        Kernels::Rolled => s.push_str(FR),
        Kernels::Unrolled => s.push_str(&crate::unroll_fr::field_module()),
    }
    s.push('\n');
    s.push_str(&WINDOW_KERNEL.replace("__WP_NREGS__", &nregs.to_string()));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pull `name`'s `array<u32, N>(...)` initialiser out of the WGSL text.
    fn limbs_n(src: &str, name: &str, n: usize) -> Vec<u32> {
        // Both spellings the file has used: `const NAME = array<u32, N>(` and
        // `var<private> NAME: array<u32, N> = array<u32, N>(`. Accepting both
        // keeps this gate working across an edit that changes the storage class,
        // which is exactly the edit that was made.
        let at = src
            .find(&format!("{name} = array<u32, {n}>("))
            .or_else(|| src.find(&format!("{name}: array<u32, {n}> = array<u32, {n}>(")))
            .unwrap_or_else(|| panic!("{name} not found in the WGSL"));
        let open = src[at..].find('(').unwrap() + at;
        let close = src[open..].find(')').unwrap() + open;
        src[open + 1..close]
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| {
                let t = t.trim_end_matches('u');
                u32::from_str_radix(t.trim_start_matches("0x"), 16).expect("hex limb")
            })
            .collect()
    }

    fn limbs(src: &str, name: &str) -> Vec<u32> {
        limbs_n(src, name, 24)
    }

    fn words12(src: &str, name: &str) -> Vec<u32> {
        limbs_n(src, name, 12)
    }

    fn as_u32_words(x: &midnight_curves::Fp) -> [u32; 12] {
        const _: () = assert!(std::mem::size_of::<midnight_curves::Fp>() == 48);
        // SAFETY: `Fp` is #[repr(transparent)] over `blst_fp`, six little-endian
        // 64-bit Montgomery limbs — the same 48 bytes as twelve little-endian
        // 32-bit limbs.
        unsafe { std::mem::transmute_copy(x) }
    }

    fn split16(w: [u32; 12]) -> Vec<u32> {
        w.iter().flat_map(|x| [x & 0xffff, x >> 16]).collect()
    }

    /// The modulus in the shader is the modulus `midnight-curves` reduces by.
    ///
    /// Not decoration. The 16-bit limb array is a hand-transcription of a
    /// 381-bit constant into 24 hex literals, and a single wrong nibble gives a
    /// backend that computes in the wrong field — every operation
    /// self-consistent, every proof wrong, and no test that does not do exactly
    /// this can tell. `-p` is used because it is the one value whose limbs are
    /// the modulus's: `Fp::ZERO - Fp::ONE` is `p - 1`, so adding one back gives
    /// `p` as a raw limb pattern.
    #[test]
    fn the_shader_modulus_is_the_field_modulus() {
        use ff::Field;
        // p - 1 in raw Montgomery limbs is not p - 1 as an integer, so build the
        // modulus the only way that does not assume anything: R * 1 reduced,
        // then the known 32-bit limbs cross-checked against the 16-bit ones.
        const MODU32: [u32; 12] = [
            0xffff_aaab,
            0xb9fe_ffff,
            0xb153_ffff,
            0x1eab_fffe,
            0xf6b0_f624,
            0x6730_d2a0,
            0xf385_12bf,
            0x6477_4b84,
            0x434b_acd7,
            0x4b1b_a7b6,
            0x397f_e69a,
            0x1a01_11ea,
        ];
        // `MODU32` is itself checked, by reducing it: an element whose raw limbs
        // are the modulus is zero, and `midnight-curves` will say so.
        let as_fp: midnight_curves::Fp = {
            // SAFETY: the layout argument in `as_u32_words`, in reverse. The
            // value is p, which is a non-canonical limb pattern; it is
            // immediately compared, never used in arithmetic.
            let z: midnight_curves::Fp = unsafe { std::mem::transmute_copy(&MODU32) };
            z
        };
        // p as a limb pattern is congruent to zero. Multiplying by one puts it
        // through a Montgomery reduction, which canonicalises it.
        assert_eq!(
            as_fp * midnight_curves::Fp::from(1u64) * midnight_curves::Fp::ONE,
            midnight_curves::Fp::ZERO,
            "the 32-bit modulus this test cross-checks against is not the modulus"
        );

        assert_eq!(
            limbs(FP, "MODU"),
            split16(MODU32),
            "the WGSL 16-bit modulus is not p"
        );
        // And the 32-bit form the add/sub/conditional-subtraction path uses.
        // Two spellings of one constant is two chances to mistype it, so both
        // are checked against the same source and against each other.
        assert_eq!(
            words12(FP, "MODU32"),
            MODU32.to_vec(),
            "the WGSL 32-bit modulus is not p"
        );
        assert_eq!(
            split16(words12(FP, "MODU32").try_into().unwrap()),
            limbs(FP, "MODU"),
            "the WGSL's two spellings of the modulus disagree with each other"
        );
    }

    /// `MONT_ONE_W` is R mod p, i.e. what `Fp::ONE` is in memory.
    #[test]
    fn the_shader_mont_one_is_fp_one() {
        use ff::Field;
        assert_eq!(
            words12(FP, "MONT_ONE_W"),
            as_u32_words(&midnight_curves::Fp::ONE).to_vec(),
            "the WGSL Montgomery one is not Fp::ONE"
        );
    }

    /// `N0` is `-p^{-1} mod 2^16`, and the multiply is wrong in a way nothing
    /// but a full differential catches if it is not.
    #[test]
    fn the_shader_n0_inverts_the_modulus() {
        let at = FP.find("const N0: u32 = ").expect("N0 not found");
        let rest = &FP[at + "const N0: u32 = ".len()..];
        let end = rest.find(';').unwrap();
        let n0 = u32::from_str_radix(
            rest[..end]
                .trim()
                .trim_end_matches('u')
                .trim_start_matches("0x"),
            16,
        )
        .expect("N0 literal");

        // p mod 2^16 is the shader's own limb 0.
        let p0 = limbs(FP, "MODU")[0];
        assert_eq!(
            p0.wrapping_mul(n0) & 0xffff,
            0xffff,
            "N0 = {n0:#06x} does not satisfy p * N0 == -1 (mod 2^16)"
        );
    }

    /// The 16-bit CIOS accumulator reaches exactly `u32::MAX` and never passes
    /// it.
    ///
    /// This is the first reason an earlier evaluation gave for rejecting WebGPU,
    /// as arithmetic. It
    /// runs on a machine with no GPU at all, which is the point: the claim
    /// "16-bit limbs are legal" is a statement about integers, and it should be
    /// checkable without a device.
    #[test]
    fn the_sixteen_bit_accumulator_fits_a_u32_exactly() {
        let m = (1u64 << 16) - 1;
        let peak = m * m + m + m;
        assert_eq!(peak, u32::MAX as u64, "the margin is not zero, it is wrong");
        // And 17 bits does not, which is why the answer is 16 rather than "as
        // wide as possible".
        let m17 = (1u64 << 17) - 1;
        assert!(m17 * m17 + m17 + m17 > u32::MAX as u64);
    }
}

#[cfg(test)]
mod ntt_module_tests {
    use super::*;

    /// Every spelling of the transform's module parses and validates as
    /// WGSL — the gate the generated text passes before a device sees it.
    #[test]
    fn every_ntt_module_validates() {
        for (k, mul) in [
            (Kernels::Rolled, NttMul::Cios16),
            (Kernels::Unrolled, NttMul::Cios16),
            (Kernels::Unrolled, NttMul::Comba13),
        ] {
            let src = ntt_module(k, mul);
            let module = naga::front::wgsl::parse_str(&src)
                .unwrap_or_else(|e| panic!("{k:?}/{mul:?}: {}", e.emit_to_string(&src)));
            naga::valid::Validator::new(
                naga::valid::ValidationFlags::all(),
                naga::valid::Capabilities::all(),
            )
            .validate(&module)
            .unwrap_or_else(|e| panic!("{k:?}/{mul:?}: {e:?}"));
        }
    }

    /// The multiplier that ships.
    #[test]
    fn the_shipping_multiplier_is_comba13() {
        assert_eq!(NttMul::default(), NttMul::Comba13);
    }
}
