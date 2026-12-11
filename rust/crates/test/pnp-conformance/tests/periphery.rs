//! The seam periphery, gated the only way that matters: the bytes.
//!
//! Two changes ship here, and they went in together because individually
//! each is inside the +-10 % inter-process wall noise:
//!
//! * the **SRS affine cache** — `params.g` and `params.g_lagrange` are constant
//!   for the life of a proving key and are batch-normalised once instead of on
//!   every one of the ~31 prover MSMs;
//! * the **guarded zero-scalar filter** — a zero-scalar term contributes the
//!   group identity, so it is dropped before it costs an inversion, a
//!   Montgomery conversion or a Pippenger bucket. Guarded, because compacting a
//!   call that has no zeros is a pure loss.
//!
//! Both are pure cost changes. If either ever changes a group element it
//! changes a proof byte, and this file is where that surfaces:
//!
//! 1. `..._actually_fires_...` — the hooks are reached during a real proof on
//!    each line. Without this the hash tests below would pass by proving that
//!    dead code changes nothing.
//! 2. `..._does_not_change_the_proof` — the same witness, the same seed, the
//!    periphery on and then off at runtime, in separate processes: identical
//!    SHA-256, on both lines and at both golden sizes.
//!
//! The committed goldens in `tests/goldens.rs` are the third leg: they were
//! recorded before this work and are unchanged by it.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_proof-hash");

/// `(stdout hash, stderr)` for one proof, in its own process.
///
/// `flags` are the binary's switches of the periphery (`--no-srs-cache`,
/// `--no-zero-filter`). A subprocess rather than a library call, so that each
/// arm starts from nothing cached and with the switches as given.
fn run(line: &str, size: u32, seed: u64, flags: &[&str]) -> (String, String) {
    let mut cmd = Command::new(BIN);
    cmd.args(["--size", &size.to_string(), "--seed", &seed.to_string()]);
    if line == "v1" {
        cmd.args(["--line", "v1"]);
    }
    cmd.arg("--periphery");
    cmd.args(flags);
    let out = cmd.output().expect("run proof-hash");
    assert!(
        out.status.success(),
        "proof-hash failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8(out.stdout)
            .expect("utf8")
            .trim()
            .to_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Pull one `name=<u64>` out of the `--periphery` stderr line.
fn counter(stderr: &str, name: &str) -> u64 {
    let needle = format!("{name}=");
    stderr
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix(&needle))
        .unwrap_or_else(|| panic!("no counter {name} in {stderr:?}"))
        .parse()
        .expect("counter is a number")
}

/// Is the periphery compiled into this build at all?
///
/// A runtime question, not a `cfg!`: features are per-crate and this crate does
/// not have them — the one knob is `pnp-accel-core`'s `default`. Nothing in
/// this process turns the cache off, so this reports the feature.
fn cache_compiled_in() -> bool {
    pnp_accel_core::srs_cache_enabled()
}

fn filter_compiled_in() -> bool {
    pnp_accel_core::zero_filter_enabled()
}

/// Both halves reach a real proof on the 0.8 line.
///
/// The interesting number is `cached_calls`: every commitment in the proof went
/// through the affine cache rather than re-normalising the SRS. `builds` is 2 —
/// `g` and `g_lagrange`, once each — and it is the whole point that it is not
/// once per call.
#[test]
fn the_periphery_actually_fires_on_the_0_8_line() {
    let (_, err) = run("v2", 24, 7, &[]);
    if !cache_compiled_in() {
        // Built with the periphery compiled out. Assert the complement rather
        // than skipping, so this test says something in both configurations:
        // nothing may fire, and in particular `Srs`'s hook must have fallen
        // through to the projective path rather than half-running.
        assert_eq!(
            counter(&err, "builds"),
            0,
            "cache built with the feature off: {err}"
        );
        assert_eq!(
            counter(&err, "cached_calls"),
            0,
            "cached calls with the feature off: {err}"
        );
        assert_eq!(
            counter(&err, "compacted"),
            0,
            "compaction with the feature off: {err}"
        );
        return;
    }
    assert!(
        counter(&err, "builds") >= 1,
        "the SRS affine cache was never built: {err}"
    );
    assert!(
        counter(&err, "cached_calls") >= 10,
        "commitments did not go through the cache: {err}"
    );
    assert!(
        counter(&err, "seen") > 0,
        "the zero filter never looked at a call: {err}"
    );
}

/// The same on the deployed 0.7.1 line, which is the one with 38.8-40.0 % zero
/// scalars because it has no filter of its own.
///
/// Asserted separately rather than by symmetry: the lines are one prover
/// over two curve versions, but the per-line adapter in `pnp-accel` is a
/// place the two could diverge, and a hook missing on one line would leave a
/// prover that still builds, still proves and silently pays the old cost.
#[test]
fn the_periphery_actually_fires_on_the_0_7_line() {
    let (_, err) = run("v1", 24, 7, &[]);
    if !cache_compiled_in() {
        assert_eq!(
            counter(&err, "builds"),
            0,
            "cache built with the feature off: {err}"
        );
        assert_eq!(
            counter(&err, "cached_calls"),
            0,
            "cached calls with the feature off: {err}"
        );
        return;
    }
    assert!(
        counter(&err, "builds") >= 1,
        "the SRS affine cache was never built on 0.7: {err}"
    );
    assert!(
        counter(&err, "cached_calls") >= 10,
        "commitments did not go through the cache on 0.7: {err}"
    );
    if !filter_compiled_in() {
        return;
    }
    assert!(
        counter(&err, "compacted") >= 1,
        "the filter never compacted on the line that hands over 40 % zeros: {err}"
    );
    let dropped = counter(&err, "dropped");
    let seen = counter(&err, "seen");
    assert!(
        dropped * 5 >= seen,
        "expected a substantial zero fraction on 0.7, got {dropped}/{seen}"
    );
}

/// THE GATE. Periphery on, periphery off, byte-identical proof.
///
/// Off is the stock path: `msm_specific_cached` returns `None`, `commit` falls
/// through to the unmodified `msm_specific`, and the seam normalises per call
/// and keeps every zero. If the cached bases or the filtered MSM differed by
/// one bit from that, these hashes would differ.
#[test]
fn switching_the_periphery_off_does_not_change_the_proof() {
    let off = ["--no-srs-cache", "--no-zero-filter"];
    for line in ["v2", "v1"] {
        for size in pnp_conformance::GOLDEN_SIZES {
            let (on_hash, on_err) = run(line, *size, 7, &[]);
            let (off_hash, off_err) = run(line, *size, 7, &off);
            assert_eq!(
                on_hash, off_hash,
                "line {line} size {size}: the periphery changed the proof\n on: {on_err} off: {off_err}"
            );
            // And the "off" arm really was off, so this is not two identical
            // runs of the same code path.
            assert_eq!(
                counter(&off_err, "builds"),
                0,
                "--no-srs-cache still built a cache: {off_err}"
            );
            assert_eq!(
                counter(&off_err, "compacted"),
                0,
                "--no-zero-filter still compacted: {off_err}"
            );
        }
    }
}

/// Each half on its own, too — so a future change that breaks only one of them
/// cannot hide behind the other.
#[test]
fn each_half_of_the_periphery_is_byte_neutral_alone() {
    for line in ["v2", "v1"] {
        let baseline = run(line, 24, 7, &[]).0;
        for flag in ["--no-srs-cache", "--no-zero-filter"] {
            let (hash, err) = run(line, 24, 7, &[flag]);
            assert_eq!(hash, baseline, "line {line} with {flag}: {err}");
        }
    }
}
