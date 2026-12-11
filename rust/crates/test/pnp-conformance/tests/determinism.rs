//! Is the prover a pure function of its inputs?
//!
//! Everything downstream depends on the answer being yes. If proof bytes vary
//! run to run, no golden value can exist and no refactor can be checked.
//!
//! These tests establish that empirically rather than by reading the source.
//! Reading the source was in fact reassuring — `construct_intermediate_sets`
//! uses `HashMap` but only for key lookups, deriving every ordering from
//! insertion order and a `BTreeMap` — and reassurance is not evidence.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_proof-hash");

fn hash_via_subprocess(size: u32, seed: u64, threads: Option<usize>) -> String {
    hash_with(size, seed, threads, None)
}

/// The same, on the 0.7.1 line — the prover the deployed network verifies.
///
/// Its determinism is not inherited from the 0.8 line's. The two lines are
/// one prover (`pnp-prover`) over two curve versions, and the test stays
/// because each line still has its own field type, its own goldens and its
/// own adapter through the seam, so a nondeterminism in one line's adapter
/// would not show on the other.
fn v1_hash_via_subprocess(size: u32, seed: u64, threads: Option<usize>) -> String {
    let mut cmd = Command::new(BIN);
    cmd.args([
        "--line",
        "v1",
        "--size",
        &size.to_string(),
        "--seed",
        &seed.to_string(),
    ]);
    if let Some(t) = threads {
        cmd.args(["--threads", &t.to_string()]);
    }
    let out = cmd.output().expect("run proof-hash --line v1");
    assert!(
        out.status.success(),
        "proof-hash --line v1 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_owned()
}

fn hash_with(size: u32, seed: u64, threads: Option<usize>, cap: Option<usize>) -> String {
    hash_full(size, seed, threads, cap, false)
}

fn hash_full(
    size: u32,
    seed: u64,
    threads: Option<usize>,
    cap: Option<usize>,
    class_major: bool,
) -> String {
    let mut cmd = Command::new(BIN);
    if class_major {
        cmd.arg("--class-major");
    }
    cmd.args(["--size", &size.to_string(), "--seed", &seed.to_string()]);
    if let Some(t) = threads {
        cmd.args(["--threads", &t.to_string()]);
    }
    if let Some(c) = cap {
        cmd.args(["--capped", &c.to_string()]);
    }
    let out = cmd.output().expect("run proof-hash");
    assert!(
        out.status.success(),
        "proof-hash failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_owned()
}

#[test]
fn same_seed_gives_the_same_bytes_within_one_process() {
    let a = pnp_conformance::proof_hash(24, 7).unwrap();
    let b = pnp_conformance::proof_hash(24, 7).unwrap();
    assert_eq!(
        a, b,
        "two proofs from one seed differ inside a single process"
    );
}

#[test]
fn different_seeds_give_different_bytes() {
    // Guards against the whole suite passing vacuously, e.g. if the hash were
    // computed over something constant.
    let a = pnp_conformance::proof_hash(24, 7).unwrap();
    let b = pnp_conformance::proof_hash(24, 8).unwrap();
    assert_ne!(a, b, "changing the seed must change the proof");
}

#[test]
fn same_seed_gives_the_same_bytes_across_processes() {
    // Catches per-process randomness leaking into the transcript — a randomly
    // seeded `HashMap` whose iteration order reaches the output would show up
    // here and nowhere else.
    let a = hash_via_subprocess(24, 7, None);
    let b = hash_via_subprocess(24, 7, None);
    assert_eq!(
        a, b,
        "the same seed produced different proofs in two processes"
    );
}

#[test]
fn thread_count_does_not_change_the_synthetic_proof() {
    // The synthetic circuit has no lookups, so this pins the *core* prover
    // rather than the lookup argument. Both were broken upstream; both are
    // fixed by our prover, and each needs its own guard.
    let mut cmd_single = Command::new(BIN);
    cmd_single.args(["--synthetic", "--seed", "7", "--threads", "1"]);
    let mut cmd_many = Command::new(BIN);
    cmd_many.args(["--synthetic", "--seed", "7", "--threads", "8"]);

    let run = |cmd: &mut Command| {
        let out = cmd.output().expect("run proof-hash");
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };

    assert_eq!(
        run(&mut cmd_single),
        run(&mut cmd_many),
        "the core prover's output depends on the thread count"
    );
}

#[test]
fn thread_count_does_not_change_the_proof() {
    // The strongest of these: if parallel scheduling reached the output, the
    // prover would not be safe to restructure at all, and no amount of care in
    // the fork would fix it.
    let single = hash_via_subprocess(24, 7, Some(1));
    let many = hash_via_subprocess(24, 7, Some(8));
    assert_eq!(
        single, many,
        "proof depends on the thread count: parallel scheduling is leaking into the transcript"
    );
}

#[test]
fn the_thread_capped_msm_backend_produces_the_same_proof() {
    // The backend a phone runs under a power policy chunks the MSM across our
    // own rayon pool instead of handing it to blst's private one. That is a
    // different decomposition of the same group sum, so it must be invisible in
    // the proof — and until this test existed, no golden or determinism run had
    // ever taken that path.
    let uncapped = hash_with(24, 7, Some(8), None);
    for cap in [1usize, 2, 4, 8] {
        assert_eq!(
            hash_with(24, 7, Some(8), Some(cap)),
            uncapped,
            "capping the MSM at {cap} threads changed the proof"
        );
    }
}

#[test]
fn the_class_major_quotient_produces_the_same_proof() {
    // The class-major evaluator holds n values per column instead of c*n and
    // never builds the extended cosets — peak footprint 402 -> 238 MiB at k=15.
    // It is a re-schedule of the same arithmetic, so it must be invisible in the
    // proof. A comment once claimed the goldens covered this; nothing did, so
    // here it is.
    //
    // Both processes are spawned with the flag explicitly set or explicitly
    // cleared, so the test does not depend on the environment it inherits.
    for size in [24u32, 128, 512] {
        let index_major = hash_full(size, 7, None, None, false);
        let class_major = hash_full(size, 7, None, None, true);
        assert_eq!(
            index_major, class_major,
            "class-major evaluation changed the proof at witness size {size}"
        );
    }
}

/// The 0.7 line is a pure function of its seed, in one process.
#[test]
fn the_0_7_line_repeats_itself_within_one_process() {
    let a = pnp_conformance::v1::proof_hash(24, 7).unwrap();
    let b = pnp_conformance::v1::proof_hash(24, 7).unwrap();
    assert_eq!(
        a, b,
        "the 0.7 prover produced two different proofs from one seed in a single process —          the BTreeMap and blinding-chunk patches did not take on the 0.7 tree"
    );
}

/// And across processes, which is where a randomly seeded hasher would show.
#[test]
fn the_0_7_line_repeats_itself_across_processes() {
    let a = v1_hash_via_subprocess(24, 7, None);
    let b = v1_hash_via_subprocess(24, 7, None);
    assert_eq!(
        a, b,
        "the 0.7 line produced different proofs in two processes"
    );
}

/// And across thread counts, which is where the blinding-chunk bug lived.
///
/// This is the dimension that matters most for a library that runs on a phone
/// at one thread count and on a desktop at another, and it is exactly the one a
/// single-process repetition cannot see.
#[test]
fn thread_count_does_not_change_the_0_7_proof() {
    let one = v1_hash_via_subprocess(24, 7, Some(1));
    let four = v1_hash_via_subprocess(24, 7, Some(4));
    assert_eq!(
        one, four,
        "the 0.7 proof depends on the thread count: 1 thread gave {one}, 4 gave {four}"
    );
}
