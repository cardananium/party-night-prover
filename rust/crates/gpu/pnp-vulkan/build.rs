//! GLSL -> SPIR-V at build time, for the shipping kernels and for every
//! deliberately-broken variant the self-test is measured against.
//!
//! # Why build time and not launch time
//!
//! The MSM prototype compiled its GLSL at startup with `libshaderc` linked into
//! the library. That is three separate defects at once, and the first of them is
//! disqualifying:
//!
//! * **It does not cross-compile.** `shaderc` builds libshaderc from source with
//!   CMake; there is no Android build of it in this toolchain, so a crate that
//!   depends on it at *runtime* cannot be built for `aarch64-linux-android` at
//!   all. Moving it to `[build-dependencies]` makes it a host tool, which is
//!   what it always was.
//! * **It is slow at exactly the wrong moment.** Fourteen GLSL compiles and
//!   fourteen pipelines measured 590–625 ms at backend construction, against
//!   `pnp-metal`'s 31.6–34.9 ms for one MSL library.
//! * **It ships a different compiler to every device.** The variable this crate
//!   exists to control is the driver; adding a second uncontrolled compiler in
//!   front of it is the opposite of that. One SPIR-V blob, produced once, is
//!   what the fleet runs, so it is what CI must test.
//!
//! Nothing is lost by moving it: the window width, the recoding and the
//! workgroup size are all *specialization* constants, so one module per kernel
//! covers every configuration the backend can be built with.
//!
//! # Three tiers
//!
//! 1. An external `glslc` — the Vulkan SDK's, `brew install shaderc`, or the one
//!    inside the Android NDK under `shader-tools/`. The fast path and the
//!    default, with a spirv-opt for the shipping set's limb form (below); a
//!    glslc without one is no compiler here.
//! 2. The `shaderc` crate, behind the `build-shaderc` feature. Correct, and it
//!    builds libshaderc from source, which is slow. It needs a spirv-opt for
//!    the limb form too, and without one the build takes tier 3.
//! 3. Checked-in SPIR-V under `shaders/prebuilt/`. This is what makes the crate
//!    buildable by an integrator with neither, and what CI on a bare container
//!    uses.
//!
//! Tier 3 is a fallback, not a cache. When a compiler is found the shader is
//! recompiled and the fresh module is what gets linked, so the build never
//! silently uses a stale blob. `PNP_VULKAN_FORCE_PREBUILT=1` pins tier 3.
//!
//! Refreshing the checked-in blobs themselves is a SOURCE CHANGE and is opt-in:
//! `PNP_VULKAN_REFRESH_PREBUILT=1 cargo build -p pnp-vulkan`, then review the
//! diff. It used to happen on every build with a `glslc` present, which meant
//! `PNP_VULKAN_SPV_OPT=size cargo build` — a command these very docs suggest —
//! quietly replaced the fallback with size-optimised modules, so a machine
//! without `glslc` would run different SPIR-V from one with it and nothing
//! would say so.
//!
//! # Optimisation level
//!
//! `-O0`, measured rather than assumed, and measured twice — at build time and,
//! more importantly, at *pipeline-creation* time.
//!
//! `spirv-opt`'s exhaustive inliner on this source means inlining a 12x12 CIOS
//! into sixteen multiplies inside `p1_add` inside `p1_mul_small`. The module
//! sizes are not subtle: `k_reduce.spv` is **31 412 bytes (7 853 words) at
//! `-O0` and 489 892 bytes (122 473 words) at `-O`**, a 15.6x expansion, which
//! is what the prototype's build-time figures (4.45 s at `-O` against 45 ms at
//! `-O0`) were the shadow of.
//!
//! The number that decides it is what the *driver* then does with that module.
//! Median of three runs each, on an Apple-silicon laptop through MoltenVK,
//! load average 42–58:
//!
//! | SPIR-V | k_reduce | device + 14 pipelines |
//! |---|---|---|
//! | **`-O0` (ships)** | **31 KB** | **75.6 / 76.1 / 75.3 ms** |
//! | `-O` | 490 KB | 11 755 / 822 / 11 695 ms |
//!
//! So pre-optimising costs about **155x at pipeline creation** and buys nothing
//! measurable afterwards: the driver's own compiler does that work anyway and
//! does it knowing the target, so handing it a pre-inlined half-megabyte module
//! is paying twice and being charged interest. This is a MoltenVK measurement —
//! most of that time is SPIRV-Cross — and it is the direction to re-check on a
//! device rather than a number to carry there.
//!
//! `PNP_VULKAN_SPV_OPT=perf|size` overrides so the choice stays measurable
//! (with the limb form below, `-O` inlines mont_mul before it can be kept a
//! call, and the build says so).
//!
//! # The limb form
//!
//! `-O0` is where the shipping set starts, not where it ends. Handed `-O0`
//! modules, two recent Android phones with different mobile GPU families could
//! not run the MSM: one driver inlines every call, unrolls the ~400 limb loops
//! k_accum then has, and ran out of its process's memory mappings (65 641 of
//! them, 3.4 GB resident) before failing k_accum and aborting on k_fold; the
//! other compiled them all and got `p1_mul_small` wrong and `k_reduce` stuck
//! past the GPU's watchdog. So the shipping set's field
//! arithmetic is compiled with `PNP_LIMB_UNROLL=1` (fp.glsl marks every limb
//! loop `[[unroll]]` and mont_mul's outer loop `[[dont_unroll]]`), spirv-opt
//! then unrolls the marked loops without inlining anything (`LIMB_PASSES`), and
//! mont_mul is marked `DontInline` in the module (`mark_dont_inline`). The
//! driver is handed the data's own loops, straight-line limb code and one
//! mont_mul a kernel; the arithmetic is the same, word for word.
//!
//! What the two phones did with each form (every pipeline compiled in turn,
//! `PNP_VULKAN_COMPILE_EACH`):
//!
//! | form | phone A | phone B |
//! |---|---|---|
//! | `-O0` | k_accum fails, the process aborts | builds; mul_small wrong, k_reduce hangs |
//! | limb loops unrolled, every call inlined | k_accum 30 s, k_combine 196 s, k_reduce unfinished | k_fold over 140 s |
//! | **this form** | **all 22 in 53 s (k_reduce 22 s), every check agrees** | **all 22 in 37 s (k_reduce 16 s), every check agrees** |
//!
//! On an Apple-silicon laptop through MoltenVK the form costs a proof nothing measurable (a
//! transfer's four proofs 1 850 -> 1 872 ms at 8 bits and 1 859 -> 1 846 under
//! `pnp_gpu_auto`, k=22 89.9 -> 89.6 s); an MSM alone is 3-4 % slower, the
//! price of the call. Its pipelines' cold build cannot be timed fairly there:
//! Metal keeps a system cache of its own.
//!
//! `PNP_VULKAN_LIMB_FORM=loops` builds the `-O0` form for an A/B. The form
//! needs spirv-opt (`$SPIRV_OPT`, beside glslc, the Vulkan SDK's, or on
//! `PATH`); a glslc without one is treated as no compiler, so the build takes
//! the checked-in blobs, which carry the form. The phones were measured with
//! the NDK r27 tools (glslc 2022.3, SPIRV-Tools 2022.4) that made the
//! checked-in blobs; a build whose tools make other bytes says so.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

include!("src/mutants.rs");

/// Every compute entry point this crate builds.
type Kernel = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

const KERNELS: &[Kernel] = &[
    ("k_hist", "k_hist.comp", &[]),
    ("k_scatter", "k_scatter.comp", &[]),
    ("k_ntasks", "k_ntasks.comp", &[]),
    ("k_indirect", "k_indirect.comp", &[]),
    ("k_accum", "k_accum.comp", &[]),
    ("k_fold", "k_fold.comp", &[]),
    ("k_combine", "k_combine.comp", &[]),
    ("k_reduce", "k_reduce.comp", &[]),
    ("k_bucket_fold", "k_bucket_fold.comp", &[]),
    ("k_digit", "k_digit.comp", &[]),
    ("k_fpop", "k_fpop.comp", &[]),
    ("k_p1op", "k_p1op.comp", &[]),
    ("k_fpbench", "k_fpbench.comp", &[]),
    ("scan_block", "scan.comp", &[]),
    ("scan_add", "scan.comp", &[("SCAN_ADD", "1")]),
    ("selftest", "selftest.comp", &[]),
    ("ntt_bitrev", "ntt.comp", &[("NTT_KIND", "0")]),
    ("ntt_stage", "ntt.comp", &[("NTT_KIND", "1")]),
    ("ntt_stage2", "ntt.comp", &[("NTT_KIND", "2")]),
    ("window", "window.comp", &[]),
];

/// Files that are `#include`d rather than compiled on their own.
const INCLUDES: &[&str] = &[
    "fp.glsl",
    "curve.glsl",
    "grid.glsl",
    "msm_common.glsl",
    "fr.glsl",
];

/// How one set of blobs is compiled: the optimisation flag (`None` leaves it
/// to `PNP_VULKAN_SPV_OPT`, i.e. `-O0`), extra defines for every kernel, and
/// the directory under `shaders/prebuilt` that carries the checked-in set.
struct Profile {
    opt: Option<&'static str>,
    defines: &'static [(&'static str, &'static str)],
    subdir: &'static str,
    /// The limb form (the crate docs above), unless
    /// `PNP_VULKAN_LIMB_FORM=loops`.
    limb_form: bool,
}

/// What ships: `-O0`, then the limb form.
const PRISTINE: Profile = Profile {
    opt: None,
    defines: &[],
    subdir: "",
    limb_form: true,
};

/// The `fast-spirv` feature's set: spirv-opt's `-O` and the int64 field
/// variant, for devices with `shaderInt64` that are not Apple's. As it was:
/// `-O` inlines every call, the form phone A above could not take.
const FAST: Profile = Profile {
    opt: Some("-O"),
    defines: &[("FP_VARIANT", "1")],
    subdir: "fast",
    limb_form: false,
};

/// spirv-opt's passes for the limb form: the marked loops unrolled (their
/// counters made SSA first, which loop-unroll needs), the limb arrays they
/// then index by constants split into values, and the result cleaned up.
/// Nothing is inlined.
const LIMB_PASSES: &[&str] = &[
    "--eliminate-local-single-block",
    "--eliminate-local-single-store",
    "--ssa-rewrite",
    "--loop-unroll",
    "--scalar-replacement=0",
    "--ssa-rewrite",
    "--ccp",
    "--simplify-instructions",
    "--redundancy-elimination",
    "--eliminate-dead-code-aggressive",
    "--merge-blocks",
    "--eliminate-dead-branches",
    "--merge-blocks",
    "--simplify-instructions",
    "--eliminate-dead-code-aggressive",
];

/// The functions the limb form keeps a call (`DontInline`), by the prefix of
/// their OpName.
const DONT_INLINE: &[&str] = &["mont_mul("];

/// `PNP_VULKAN_LIMB_FORM=loops`: the shipping set as `-O0` alone.
fn limb_form_off() -> bool {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    match std::env::var("PNP_VULKAN_LIMB_FORM").as_deref() {
        Ok("loops") => true,
        Ok(other) if other != "limbs" => {
            if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                println!("cargo:warning=pnp-vulkan: PNP_VULKAN_LIMB_FORM={other:?} is neither `loops` nor `limbs`; building the limb form");
            }
            false
        }
        _ => false,
    }
}

/// An A/B switch asks for other modules than the checked-in ones on purpose.
fn ab_switch_set() -> bool {
    fp_variant().is_some() || opt_flag() != "-O0" || limb_form_off()
}

/// How many functions `mark_dont_inline` has marked in this build script's
/// run, so that a set in the limb form in which none was marked - the names
/// gone, mont_mul inlined - does not pass for the form.
static MARKED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn limb_form(profile: &Profile) -> bool {
    profile.limb_form && !limb_form_off()
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let shader_dir = manifest.join("shaders");
    let prebuilt_dir = shader_dir.join("prebuilt");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    println!("cargo:rerun-if-changed=shaders");
    println!("cargo:rerun-if-changed=src/mutants.rs");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=PNP_VULKAN_FORCE_PREBUILT");
    println!("cargo:rerun-if-env-changed=PNP_VULKAN_SPV_OPT");
    println!("cargo:rerun-if-env-changed=PNP_VULKAN_FP_VARIANT");
    println!("cargo:rerun-if-env-changed=PNP_VULKAN_REFRESH_PREBUILT");
    println!("cargo:rerun-if-env-changed=GLSLC");
    println!("cargo:rerun-if-env-changed=SPIRV_OPT");
    println!("cargo:rerun-if-env-changed=PNP_VULKAN_LIMB_FORM");

    // Read every source once. `sources` is the mutation substrate: a mutant is
    // a textual edit applied to this map, after which the whole affected kernel
    // set is recompiled from the edited text.
    let mut sources: HashMap<String, String> = HashMap::new();
    for f in INCLUDES {
        sources.insert(
            (*f).to_string(),
            std::fs::read_to_string(shader_dir.join(f))
                .unwrap_or_else(|e| panic!("reading {f}: {e}")),
        );
    }
    for (_, file, _) in KERNELS {
        sources.entry((*file).to_string()).or_insert_with(|| {
            std::fs::read_to_string(shader_dir.join(file))
                .unwrap_or_else(|e| panic!("reading {file}: {e}"))
        });
    }

    let forced_prebuilt = std::env::var("PNP_VULKAN_FORCE_PREBUILT").is_ok();
    let glslc = if forced_prebuilt { None } else { find_glslc() };
    // The shipping set's form needs spirv-opt. A glslc without one cannot
    // produce it, so it is no compiler here: the checked-in blobs carry it.
    let spirv_opt = find_spirv_opt(glslc.as_deref());
    let glslc = match (glslc, &spirv_opt) {
        (Some(g), None) if limb_form(&PRISTINE) => {
            println!(
                "cargo:warning=pnp-vulkan: no spirv-opt beside {} (nor $SPIRV_OPT, the Vulkan \
                 SDK's or one on PATH), which the shipping set's limb form needs; using the \
                 checked-in SPIR-V",
                g.display()
            );
            None
        }
        (g, _) => g,
    };
    // The shaderc tier cannot make the form without spirv-opt either.
    let shaderc_ok =
        cfg!(feature = "build-shaderc") && (spirv_opt.is_some() || !limb_form(&PRISTINE));
    match &glslc {
        Some(p) => println!("cargo:warning=pnp-vulkan: compiling GLSL with {}", p.display()),
        None if shaderc_ok => println!("cargo:warning=pnp-vulkan: compiling GLSL with the shaderc crate"),
        None => println!(
            "cargo:warning=pnp-vulkan: no glslc with a spirv-opt (and no shaderc tier that has one); \
             using the checked-in SPIR-V in shaders/prebuilt"
        ),
    }
    if limb_form(&PRISTINE) && (glslc.is_some() || shaderc_ok) && opt_flag() != "-O0" {
        println!(
            "cargo:warning=pnp-vulkan: PNP_VULKAN_SPV_OPT={} inlines mont_mul before the limb form can \
             keep it a call: this set is not the shipping form",
            std::env::var("PNP_VULKAN_SPV_OPT").unwrap_or_default()
        );
    }

    std::fs::create_dir_all(&prebuilt_dir).unwrap();

    // Tier 3 is only as good as the last refresh. A fused-batch change and
    // an fp.glsl change were once made without one, and every host without a
    // `glslc` then ran stale SPIR-V: the census still passed (one job per
    // call was right), fused batches returned zero for every job but the
    // first, and the proof-bytes gate failed. So the blobs carry a digest of
    // the sources they were compiled from, and a fallback whose sources no
    // longer match it refuses to build rather than serve stale kernels under
    // the current name.
    let source_digest = digest_sources(&sources);
    let manifest = prebuilt_dir.join("SOURCES.fnv1a64");
    let compiled_fresh = glslc.is_some() || shaderc_ok;
    if !compiled_fresh {
        let recorded = std::fs::read_to_string(&manifest).unwrap_or_default();
        if recorded.trim() != source_digest
            && std::env::var_os("PNP_VULKAN_ALLOW_STALE_PREBUILT").is_none()
        {
            panic!(
                "pnp-vulkan: no glslc with a spirv-opt beside it (or $SPIRV_OPT) and the checked-in \
                 SPIR-V in {} was compiled from other shader sources, or a switch \
                 (PNP_VULKAN_LIMB_FORM, PNP_VULKAN_FP_VARIANT) asks for another form than the blobs' \
                 (recorded digest {:?}, sources and switches now {source_digest}). Install glslc and SPIRV-Tools (`brew install shaderc \
                 spirv-tools`, your distribution's glslc and spirv-tools, or the NDK's shader-tools, \
                 which has both) and run `PNP_VULKAN_REFRESH_PREBUILT=1 cargo build -p pnp-vulkan` \
                 to regenerate the blobs, or set PNP_VULKAN_ALLOW_STALE_PREBUILT=1 to build \
                 them anyway, knowing the kernels will not be the ones in shaders/.",
                prebuilt_dir.display(),
                recorded.trim()
            );
        }
    }
    println!("cargo:rerun-if-env-changed=PNP_VULKAN_ALLOW_STALE_PREBUILT");

    let fast = std::env::var("CARGO_FEATURE_FAST_SPIRV").is_ok();
    let mut variants: Vec<String> = vec!["pristine".to_string()];
    let mut table = String::from(
        "// generated by build.rs — do not edit\n\
         pub static SPV: &[(&str, &str, &[u8])] = &[\n",
    );

    emit_variant(
        &sources,
        "pristine",
        &glslc,
        &spirv_opt,
        &shader_dir,
        &prebuilt_dir,
        &out_dir,
        &mut table,
        true,
        &PRISTINE,
        shaderc_ok,
    );
    if fast {
        let fast_dir = prebuilt_dir.join(FAST.subdir);
        std::fs::create_dir_all(&fast_dir).unwrap();
        emit_variant(
            &sources,
            "fast",
            &glslc,
            &spirv_opt,
            &shader_dir,
            &fast_dir,
            &out_dir,
            &mut table,
            true,
            &FAST,
            shaderc_ok,
        );
        variants.push("fast".to_string());
    }

    // ANCHOR CHECKING IS UNCONDITIONAL. A mutant whose anchor no longer occurs
    // exactly once has silently stopped mutating anything, and would then be
    // reported as "the gate caught nothing" — indistinguishable from a real
    // hole. That is the failure mode that would make the strength claim rot,
    // and it costs a string search, so it runs on every build whether or not
    // the variants are compiled.
    let mutated_sources: Vec<(&Mutant, HashMap<String, String>)> = MUTANTS
        .iter()
        .map(|m| {
            let mut mutated = sources.clone();
            let src = mutated
                .get_mut(m.file)
                .unwrap_or_else(|| panic!("mutant {}: no such shader {}", m.name, m.file));
            let hits = src.matches(m.from).count();
            assert_eq!(
                hits, 1,
                "mutant {}: anchor occurs {} times in {} (want exactly 1); the \
                 shader was reworded and the mutant is no longer testing anything",
                m.name, hits, m.file
            );
            *src = src.replace(m.from, m.to);
            (m, mutated)
        })
        .collect();

    // COMPILING them is the expensive half, and it is opt-in. One mutant costs
    // a full recompile of all fourteen kernels, so the current catalogue is 476
    // extra shader compiles. Measured from a cleared build directory with an
    // external glslc, load average 32–49: **6 s pristine, 46 s with
    // `--features fault-variants`**. That is pure cost to anyone who is not
    // running `tests/selftest_strength.rs`, which is why CI turns it on and the
    // default does not.
    if std::env::var("CARGO_FEATURE_FAULT_VARIANTS").is_ok() {
        for (m, mutated) in &mutated_sources {
            emit_variant(
                mutated,
                m.name,
                &glslc,
                &spirv_opt,
                &shader_dir,
                &prebuilt_dir,
                &out_dir,
                &mut table,
                false,
                &PRISTINE,
                shaderc_ok,
            );
            variants.push(m.name.to_string());
        }
    }

    if glslc.is_some() && std::env::var_os("PNP_VULKAN_REFRESH_PREBUILT").is_some() {
        std::fs::write(&manifest, format!("{source_digest}\n")).unwrap();
    }

    table.push_str("];\n\npub static VARIANTS: &[&str] = &[\n");
    for v in &variants {
        table.push_str(&format!("    {v:?},\n"));
    }
    table.push_str("];\n");
    std::fs::write(out_dir.join("spv_table.rs"), table).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn emit_variant(
    sources: &HashMap<String, String>,
    variant: &str,
    glslc: &Option<PathBuf>,
    spirv_opt: &Option<PathBuf>,
    shader_dir: &Path,
    prebuilt_dir: &Path,
    out_dir: &Path,
    table: &mut String,
    refresh_prebuilt: bool,
    profile: &Profile,
    shaderc_ok: bool,
) {
    let dir = out_dir.join("spv").join(variant);
    std::fs::create_dir_all(&dir).unwrap();
    let marked_before = MARKED.load(std::sync::atomic::Ordering::Relaxed);
    let mut drifted: Vec<&str> = Vec::new();

    for (name, file, defines) in KERNELS {
        let out = dir.join(format!("{name}.spv"));
        let prebuilt = prebuilt_dir.join(format!("{name}.spv"));

        let spv: Vec<u8> = match glslc {
            Some(exe) => compile_external(
                exe, spirv_opt, sources, shader_dir, file, defines, &out, variant, profile,
            ),
            None if shaderc_ok => {
                compile_shaderc(sources, file, defines, variant, spirv_opt, &out, profile)
            }
            None => read_prebuilt(file, &prebuilt, variant),
        };
        let fresh = glslc.is_some() || shaderc_ok;
        if refresh_prebuilt && fresh && std::fs::read(&prebuilt).ok().is_some_and(|b| b != spv) {
            drifted.push(name);
        }

        assert!(
            spv.len().is_multiple_of(4) && spv.len() >= 20,
            "{name} ({variant}): SPIR-V must be a whole number of words and carry \
             a header, got {} bytes",
            spv.len()
        );
        // 0x07230203 little-endian. Catches a text file or an error message
        // landing here, which otherwise surfaces as a driver crash much later.
        assert_eq!(
            &spv[0..4],
            &[0x03, 0x02, 0x23, 0x07],
            "{name} ({variant}): not a SPIR-V module (bad magic)"
        );

        std::fs::write(&out, &spv).unwrap();

        // Refreshing the checked-in blobs REWRITES THE SOURCE TREE, so it is
        // opt-in and never a side effect of an ordinary build.
        //
        // It used to happen on every pristine build with a `glslc` present,
        // which meant `PNP_VULKAN_SPV_OPT=size cargo build` — a command this
        // crate's own docs suggest — silently replaced the tier-3 fallback with
        // size-optimised modules. A machine with no `glslc` would then get
        // different SPIR-V from a machine with one, and nothing would say so.
        //
        // The blobs are a fallback artefact, not a build output. Regenerate
        // them deliberately: `PNP_VULKAN_REFRESH_PREBUILT=1 cargo build -p
        // pnp-vulkan`, then review the diff like any other source change.
        if refresh_prebuilt
            && glslc.is_some()
            && std::env::var_os("PNP_VULKAN_REFRESH_PREBUILT").is_some()
            && std::fs::read(&prebuilt).ok().as_deref() != Some(&spv[..])
        {
            std::fs::write(&prebuilt, &spv).unwrap();
        }

        table.push_str(&format!(
            "    ({:?}, {:?}, include_bytes!({:?})),\n",
            variant,
            name,
            out.to_str().unwrap()
        ));
    }
    // A set compiled in the limb form at -O0 in which nothing was kept a call
    // is not the form, whatever made it so (the names gone, another compiler).
    let marked = MARKED.load(std::sync::atomic::Ordering::Relaxed) - marked_before;
    if limb_form(profile)
        && (glslc.is_some() || shaderc_ok)
        && profile.opt.unwrap_or_else(opt_flag) == "-O0"
    {
        assert!(
            marked > 0,
            "{variant}: the limb form marked no function DontInline - the set is not in the form"
        );
    }
    // The phones ran the checked-in blobs. Fresh modules that differ from
    // them - shaders changed and not refreshed, or other glslc/spirv-opt
    // releases making other bytes - are not what was measured there.
    if !drifted.is_empty()
        && std::env::var_os("PNP_VULKAN_REFRESH_PREBUILT").is_none()
        && !ab_switch_set()
    {
        println!(
            "cargo:warning=pnp-vulkan: {} of {} {variant} module(s) compiled here differ from the checked-in \
             blobs ({}): changed shaders not yet refreshed, or other glslc/spirv-opt releases than the ones \
             the blobs (and the phones' measurements) came from",
            drifted.len(),
            KERNELS.len(),
            drifted.join(", ")
        );
    }
}

/// FNV-1a over every shader source in name order, plus each kernel's defines:
/// what the prebuilt blobs were compiled from. Not a cryptographic digest and
/// not meant as one — a stale-blob check, stable across Rust versions, with no
/// build dependency.
fn digest_sources(sources: &HashMap<String, String>) -> String {
    let mut names: Vec<&String> = sources.keys().collect();
    names.sort();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for b in bytes {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    };
    for n in names {
        feed(n.as_bytes());
        feed(sources[n].as_bytes());
    }
    if let Some(v) = fp_variant() {
        feed(b"FP_VARIANT");
        feed(v.as_bytes());
    }
    // The shipping set's form: blobs refreshed under PNP_VULKAN_LIMB_FORM=loops
    // read as other sources than the form's.
    if limb_form(&PRISTINE) {
        feed(b"limb form");
        for p in LIMB_PASSES.iter().chain(DONT_INLINE) {
            feed(p.as_bytes());
        }
    }
    // The fast profile's flags, feature or not: the manifest must read the
    // same whether or not a build carries the second set, or a build
    // without glslc and without the feature would call the blobs stale.
    feed(b"profile:fast");
    feed(FAST.opt.unwrap_or("").as_bytes());
    for (k, v) in FAST.defines {
        feed(k.as_bytes());
        feed(v.as_bytes());
    }
    for (name, file, defines) in KERNELS {
        feed(name.as_bytes());
        feed(file.as_bytes());
        for (k, v) in defines.iter() {
            feed(k.as_bytes());
            feed(v.as_bytes());
        }
    }
    format!("{h:016x}")
}

/// `PNP_VULKAN_FP_VARIANT=0|1|2` selects fp.glsl's field variant for every
/// kernel (0 ships; 1 needs shaderInt64; 2 is the carry-idiom control), for
/// an A/B on one device. The digest records it, so a refresh under it is
/// visible in the manifest.
fn fp_variant() -> Option<String> {
    std::env::var("PNP_VULKAN_FP_VARIANT")
        .ok()
        .filter(|v| matches!(v.as_str(), "0" | "1" | "2"))
}

fn opt_flag() -> &'static str {
    match std::env::var("PNP_VULKAN_SPV_OPT").as_deref() {
        Ok("perf") => "-O",
        Ok("size") => "-Os",
        _ => "-O0",
    }
}

/// Compile through an external `glslc`.
///
/// The (possibly mutated) sources are written into a scratch tree first, so
/// `#include` resolves against the same text the mutation produced rather than
/// against the pristine file on disk. That is the whole reason this does not
/// just point glslc at `shaders/`.
#[allow(clippy::too_many_arguments)]
fn compile_external(
    glslc: &Path,
    spirv_opt: &Option<PathBuf>,
    sources: &HashMap<String, String>,
    _shader_dir: &Path,
    file: &str,
    defines: &[(&str, &str)],
    out: &Path,
    variant: &str,
    profile: &Profile,
) -> Vec<u8> {
    let scratch = out.parent().unwrap().join("src");
    std::fs::create_dir_all(&scratch).unwrap();
    for (name, text) in sources {
        std::fs::write(scratch.join(name), text).unwrap();
    }

    let mut cmd = Command::new(glslc);
    // `--target-env=vulkan1.0` on purpose. Vulkan 1.0 is the floor on the
    // Android fleet, and OpIAddCarry / OpISubBorrow / OpUMulExtended are core
    // SPIR-V 1.0 with no capability bit, so nothing this backend needs asks for
    // more. Compiling to 1.1+ would silently accept a shader a 1.0-only driver
    // rejects at pipeline creation, on a device that will never get a driver
    // update.
    cmd.args([
        "-fshader-stage=compute",
        "--target-env=vulkan1.0",
        profile.opt.unwrap_or_else(opt_flag),
    ])
    .arg("-I")
    .arg(&scratch);
    for (k, v) in defines.iter().chain(profile.defines) {
        cmd.arg(format!("-D{k}={v}"));
    }
    // The environment's field variant is an A/B knob for the shipped set;
    // a profile that fixes the variant is not overridden.
    if profile.defines.is_empty() {
        if let Some(v) = fp_variant() {
            cmd.arg(format!("-DFP_VARIANT={v}"));
        }
    }
    if limb_form(profile) {
        cmd.arg("-DPNP_LIMB_UNROLL=1");
    }
    let o = cmd
        .arg(scratch.join(file))
        .arg("-o")
        .arg(out)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", glslc.display()));
    if !o.status.success() {
        panic!(
            "glslc failed on {file} (variant {variant}):\n{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
    }
    if limb_form(profile) {
        let opt = spirv_opt
            .as_deref()
            .expect("main() takes no glslc without spirv-opt for the limb form");
        return to_limb_form(opt, out, file, variant);
    }
    std::fs::read(out).unwrap()
}

/// The limb form, in place: spirv-opt's `LIMB_PASSES` over the module at
/// `out`, then `DONT_INLINE`'s functions marked. Returns the module.
fn to_limb_form(spirv_opt: &Path, out: &Path, file: &str, variant: &str) -> Vec<u8> {
    let o = Command::new(spirv_opt)
        .args(LIMB_PASSES)
        .arg(out)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", spirv_opt.display()));
    if !o.status.success() {
        panic!(
            "spirv-opt failed on {file} (variant {variant}):\n{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
    }
    let mut spv = std::fs::read(out).unwrap();
    mark_dont_inline(&mut spv, file, variant);
    std::fs::write(out, &spv).unwrap();
    // The patched module validated as Vulkan 1.0, where a spirv-val is at hand.
    let val = spirv_opt.with_file_name(format!("spirv-val{}", std::env::consts::EXE_SUFFIX));
    if let Ok(o) = Command::new(&val)
        .args(["--target-env", "vulkan1.0"])
        .arg(out)
        .output()
    {
        if !o.status.success() {
            panic!(
                "spirv-val refuses {file} (variant {variant}) in the limb form:\n{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
        }
    }
    spv
}

/// Sets `DontInline` (FunctionControl bit 0x2) on every OpFunction whose
/// OpName begins with one of `DONT_INLINE`'s prefixes. glslang has no way to
/// say it and spirv-opt no pass that does; it is one word of the module. Every
/// such name a module carries must be a function, and marked.
fn mark_dont_inline(spv: &mut [u8], file: &str, variant: &str) {
    const OP_NAME: u32 = 5;
    const OP_FUNCTION: u32 = 54;
    const DONT_INLINE_BIT: u32 = 0x2;
    let word = |spv: &[u8], i: usize| u32::from_le_bytes(spv[4 * i..4 * i + 4].try_into().unwrap());
    let n = spv.len() / 4;
    let mut named: Vec<u32> = Vec::new();
    let mut marked = 0usize;
    let mut i = 5; // past the header
    while i < n {
        let (len, op) = ((word(spv, i) >> 16) as usize, word(spv, i) & 0xffff);
        assert!(
            len >= 1 && i + len <= n,
            "{file} ({variant}): a malformed instruction at word {i}"
        );
        if op == OP_NAME && len >= 3 {
            let name: Vec<u8> = spv[4 * (i + 2)..4 * (i + len)]
                .iter()
                .copied()
                .take_while(|&c| c != 0)
                .collect();
            if DONT_INLINE.iter().any(|p| name.starts_with(p.as_bytes())) {
                named.push(word(spv, i + 1));
            }
        }
        // OpFunction: result type, result id, function control, function type.
        if op == OP_FUNCTION && len == 5 && named.contains(&word(spv, i + 2)) {
            let control = word(spv, i + 3) | DONT_INLINE_BIT;
            spv[4 * (i + 3)..4 * (i + 4)].copy_from_slice(&control.to_le_bytes());
            marked += 1;
        }
        i += len;
    }
    assert_eq!(
        marked,
        named.len(),
        "{file} ({variant}): {} name(s) of functions to keep a call, {marked} function(s) marked",
        named.len()
    );
    MARKED.fetch_add(marked, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(feature = "build-shaderc")]
#[allow(clippy::too_many_arguments)]
fn compile_shaderc(
    sources: &HashMap<String, String>,
    file: &str,
    defines: &[(&str, &str)],
    variant: &str,
    spirv_opt: &Option<PathBuf>,
    out: &Path,
    profile: &Profile,
) -> Vec<u8> {
    let compiler = shaderc::Compiler::new().expect("shaderc: no compiler");
    let mut opts = shaderc::CompileOptions::new().expect("shaderc options");
    opts.set_target_env(
        shaderc::TargetEnv::Vulkan,
        shaderc::EnvVersion::Vulkan1_0 as u32,
    );
    opts.set_target_spirv(shaderc::SpirvVersion::V1_0);
    opts.set_optimization_level(match profile.opt.unwrap_or_else(opt_flag) {
        "-O" => shaderc::OptimizationLevel::Performance,
        "-Os" => shaderc::OptimizationLevel::Size,
        _ => shaderc::OptimizationLevel::Zero,
    });
    for (k, v) in defines.iter().chain(profile.defines) {
        opts.add_macro_definition(k, Some(v));
    }
    if profile.defines.is_empty() {
        if let Some(v) = fp_variant() {
            opts.add_macro_definition("FP_VARIANT", Some(v.as_str()));
        }
    }
    if limb_form(profile) {
        opts.add_macro_definition("PNP_LIMB_UNROLL", Some("1"));
    }
    let owned = sources.clone();
    opts.set_include_callback(move |requested, _ty, _from, _depth| {
        owned
            .get(requested)
            .map(|content| shaderc::ResolvedInclude {
                resolved_name: requested.to_string(),
                content: content.clone(),
            })
            .ok_or_else(|| format!("no such include: {requested}"))
    });
    let spv = compiler
        .compile_into_spirv(
            &sources[file],
            shaderc::ShaderKind::Compute,
            file,
            "main",
            Some(&opts),
        )
        .unwrap_or_else(|e| panic!("shaderc failed on {file} (variant {variant}): {e}"))
        .as_binary_u8()
        .to_vec();
    if !limb_form(profile) {
        return spv;
    }
    let opt = spirv_opt
        .as_deref()
        .expect("main() takes no shaderc tier without spirv-opt for the limb form");
    std::fs::write(out, &spv).unwrap();
    to_limb_form(opt, out, file, variant)
}

#[cfg(not(feature = "build-shaderc"))]
fn compile_shaderc(
    _sources: &HashMap<String, String>,
    _file: &str,
    _defines: &[(&str, &str)],
    _variant: &str,
    _spirv_opt: &Option<PathBuf>,
    _out: &Path,
    _profile: &Profile,
) -> Vec<u8> {
    unreachable!("no shaderc tier without the build-shaderc feature")
}

/// Tier 3: the checked-in blob.
fn read_prebuilt(file: &str, prebuilt: &Path, variant: &str) -> Vec<u8> {
    // Tier 3 cannot produce a *mutated* module: the fault variants exist only
    // to be compiled, so there is nothing checked in for them and nothing
    // meaningful to fall back to. Say so, rather than serving the pristine
    // blob under a mutant's name — which would report every fault as escaped.
    assert!(
        variant == "pristine" || variant == "fast",
        "the fault-variants feature needs a shader compiler: no glslc with a spirv-opt \
         was found and no shaderc tier has one, so mutant {variant} cannot be built. \
         Install glslc and SPIRV-Tools (`brew install shaderc spirv-tools`, or use \
         $ANDROID_NDK/shader-tools/*/, which has both), or turn off `fault-variants`."
    );
    std::fs::read(prebuilt).unwrap_or_else(|e| {
        panic!(
            "pnp-vulkan: no glslc with a spirv-opt, no shaderc tier with one, and \
             {} could not be read ({e}) for {file}. Install glslc and SPIRV-Tools \
             (`brew install shaderc spirv-tools`, or use $ANDROID_NDK/shader-tools/*/), \
             or restore the prebuilt SPIR-V.",
            prebuilt.display()
        )
    })
}

fn find_glslc() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("GLSLC") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from("glslc")];
    if let Ok(sdk) = std::env::var("VULKAN_SDK") {
        candidates.push(Path::new(&sdk).join("bin").join("glslc"));
    }
    // The NDK ships glslc under shader-tools/<host-tag>/glslc.
    for var in ["ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME"] {
        if let Ok(ndk) = std::env::var(var) {
            let tools = Path::new(&ndk).join("shader-tools");
            if let Ok(entries) = std::fs::read_dir(&tools) {
                for e in entries.flatten() {
                    candidates.push(e.path().join("glslc"));
                }
            }
        }
    }
    candidates.into_iter().find(|c| {
        Command::new(c)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

/// spirv-opt: `$SPIRV_OPT`, the one beside `glslc` (the NDK's shader-tools
/// and the Vulkan SDK ship both), the Vulkan SDK's, or one on `PATH`.
fn find_spirv_opt(glslc: Option<&Path>) -> Option<PathBuf> {
    let exe = format!("spirv-opt{}", std::env::consts::EXE_SUFFIX);
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("SPIRV_OPT") {
        candidates.push(PathBuf::from(p));
    }
    // A bare `glslc` found on PATH has no directory to look beside.
    if let Some(dir) = glslc
        .and_then(Path::parent)
        .filter(|d| !d.as_os_str().is_empty())
    {
        candidates.push(dir.join(&exe));
    }
    if let Ok(sdk) = std::env::var("VULKAN_SDK") {
        candidates.push(Path::new(&sdk).join("bin").join(&exe));
    }
    candidates.push(PathBuf::from(&exe));
    candidates.into_iter().find(|c| {
        Command::new(c)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}
