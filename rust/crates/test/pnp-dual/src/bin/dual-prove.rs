//! One process, two prover lines, one MSM seam.
//!
//! Run:
//!
//! ```sh
//! cargo run --release -p pnp-dual --bin dual-prove
//! cargo run --release -p pnp-dual --bin dual-prove -- 24 128   # witness sizes
//! ```
//!
//! What it demonstrates, in order:
//!
//! 1. Both `midnight-proofs` versions are linked and reachable.
//! 2. The MSM backend slot is shared: one install, and MSMs from *both* lines
//!    land on it. That is the claim the whole `pnp-accel-core` split exists to
//!    support, so it is measured rather than asserted — the observer's call
//!    count rises across both proofs.
//! 3. The same relation source, the same seed and the same SRS produce
//!    different proof bytes on the two lines.
//! 4. Each line's verifier accepts its own proof.
//! 5. Both lines' hashes equal their committed goldens —
//!    `rust/crates/test/pnp-conformance/goldens/proofs.txt` for 0.8 and `proofs-v1.txt`
//!    for 0.7, read from disk rather than copied here. The 0.8 half matching is
//!    what says linking a second prover line did not disturb the first.

use std::time::Instant;

use pnp_accel_core::{observer::Observer, CpuBackend};

use pnp_dual::SEED;

fn main() {
    // Install ONE observer over the CPU reference. Nothing here says which
    // prover line it is for, because there is only one slot and it serves both.
    let obs: &'static Observer<CpuBackend> =
        Box::leak(Box::new(Observer::new(CpuBackend::default())));
    if pnp_accel_core::set_backend(Box::new(obs)).is_err() {
        panic!("a backend was already installed");
    }

    // Both golden files, read from `rust/crates/test/pnp-conformance/goldens/` rather than
    // copied here — the same records `cargo test` gates against.
    let goldens_v2 = pnp_dual::goldens_v2();
    let goldens_v1 = pnp_dual::goldens_v1();

    let sizes: Vec<u32> = {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.is_empty() {
            goldens_v2.iter().map(|(n, _)| *n).collect()
        } else {
            args.iter()
                .map(|a| a.parse().expect("witness size"))
                .collect()
        }
    };

    println!("pnp-dual: two midnight-proofs lines in one process");
    println!("  0.7 line: midnight-proofs 0.7.1 + curves 0.2.0 + circuits 6.1.0 + zk-stdlib 1.1.0");
    println!("  0.8 line: midnight-proofs 0.8.2 + curves 0.3.1 + circuits 7.2.4 + zk-stdlib 2.3.5");
    println!(
        "  MSM backend: {} (one slot, both lines)",
        pnp_accel::v2::backend_name()
    );
    println!();

    let mut failures: Vec<String> = Vec::new();

    for size in sizes {
        println!("=== witness {size} bytes, seed {SEED} ===");

        // Three passes: 0.7 alone, then 0.8 shown the 0.7 proof, then 0.7 shown
        // the 0.8 proof. The third pass also re-proves on the 0.7 line, so its
        // hash matching the first pass is an in-process determinism check for
        // the 0.7 half of the patch set.
        let before = obs.calls().len();
        let wall = Instant::now();
        let v1 = run_v1(size, SEED, None);
        let v1_wall = wall.elapsed().as_secs_f64() * 1e3;
        let v1_calls = obs.calls().len() - before;

        let before = obs.calls().len();
        let wall = Instant::now();
        let v2 = run_v2(size, SEED, Some(&v1.bytes));
        let v2_wall = wall.elapsed().as_secs_f64() * 1e3;
        let v2_calls = obs.calls().len() - before;

        let v1_again = run_v1(size, SEED, Some(&v2.bytes));

        println!(
            "  0.7  k={:<3} {:>7} bytes  setup {:>7.1} ms  prove {:>7.1} ms  \
             verify {:>5.1} ms  wall {:>7.1} ms  {:>4} MSMs  self-verify {}",
            v1.k,
            v1.bytes.len(),
            v1.setup_ms,
            v1.prove_ms,
            v1.verify_ms,
            v1_wall,
            v1_calls,
            if v1.self_verifies { "OK" } else { "FAILED" }
        );
        println!("       sha256 {}", v1.hash);
        println!(
            "  0.8  k={:<3} {:>7} bytes  setup {:>7.1} ms  prove {:>7.1} ms  \
             verify {:>5.1} ms  wall {:>7.1} ms  {:>4} MSMs  self-verify {}",
            v2.k,
            v2.bytes.len(),
            v2.setup_ms,
            v2.prove_ms,
            v2.verify_ms,
            v2_wall,
            v2_calls,
            if v2.self_verifies { "OK" } else { "FAILED" }
        );
        println!("       sha256 {}", v2.hash);

        if v1_again.hash != v1.hash {
            failures.push(format!(
                "witness {size}: the 0.7 line produced two different proofs from the \
                 same seed in one process ({} then {}) — its determinism patches \
                 are not doing their job",
                v1.hash, v1_again.hash
            ));
        } else {
            println!("  0.7 reproduced its own proof byte-for-byte in-process");
        }

        match (v2.foreign_accepted, v1_again.foreign_accepted) {
            (Some(false), Some(false)) => {
                println!("  each line's verifier REJECTED the other line's proof");
            }
            (a, b) => failures.push(format!(
                "witness {size}: cross-verification was supposed to fail both ways; \
                 0.8-verifier-on-0.7-proof = {a:?}, 0.7-verifier-on-0.8-proof = {b:?}"
            )),
        }

        // Common ground: params.rs is byte-identical between the two releases,
        // so a seeded setup must give the same SRS. If this ever differs, the
        // proof comparison below means nothing.
        if v1.srs == v2.srs {
            println!("  SRS  identical on both lines: {}", &v1.srs[..16]);
        } else {
            failures.push(format!(
                "witness {size}: the two lines built DIFFERENT SRS ({} vs {}) — \
                 the proof comparison is not controlled",
                &v1.srs[..16],
                &v2.srs[..16]
            ));
        }

        if v1.hash == v2.hash {
            failures.push(format!(
                "witness {size}: the two lines produced the SAME proof bytes, which \
                 contradicts the multi_open ordering difference at \
                 poly/kzg/mod.rs:139"
            ));
        } else {
            println!("  proof bytes differ, as the two formats require");
        }

        if !v1.self_verifies {
            failures.push(format!(
                "witness {size}: the 0.7 line rejected its own proof"
            ));
        }
        if !v2.self_verifies {
            failures.push(format!(
                "witness {size}: the 0.8 line rejected its own proof"
            ));
        }

        if let Some((_, want)) = goldens_v2.iter().find(|(n, _)| *n == size) {
            if v2.hash == *want {
                println!(
                    "  golden  0.8 matches rust/crates/test/pnp-conformance/goldens/proofs.txt"
                );
            } else {
                failures.push(format!(
                    "witness {size}: 0.8 hash {} != committed golden {want}",
                    v2.hash
                ));
            }
        }
        if let Some((_, want)) = goldens_v1.iter().find(|(n, _)| *n == size) {
            if v1.hash == *want {
                println!(
                    "  golden  0.7 matches rust/crates/test/pnp-conformance/goldens/proofs-v1.txt"
                );
            } else {
                failures.push(format!(
                    "witness {size}: 0.7 hash {} != committed golden {want}",
                    v1.hash
                ));
            }
        }

        println!("  cost model 0.7: {}", v1.cost_model);
        println!("  cost model 0.8: {}", v2.cost_model);
        println!();
    }

    let calls = obs.calls();
    println!(
        "one MSM seam served {} calls across both lines ({} points total)",
        calls.len(),
        calls.iter().map(|c| c.shape.n).sum::<usize>()
    );
    assert!(
        !pnp_accel_core::default_was_used() || pnp_accel_core::backend_installed(),
        "backend bookkeeping"
    );

    if failures.is_empty() {
        println!("\nALL CHECKS PASSED");
    } else {
        println!("\nFAILURES:");
        for f in &failures {
            println!("  - {f}");
        }
        std::process::exit(1);
    }
}

// The const generic has to be resolved somewhere; these two functions are the
// only per-size code in the binary.
fn run_v1(size: u32, seed: u64, foreign: Option<&[u8]>) -> pnp_relation::v1::Run {
    match size {
        24 => pnp_relation::v1::run::<24>(seed, foreign),
        128 => pnp_relation::v1::run::<128>(seed, foreign),
        512 => pnp_relation::v1::run::<512>(seed, foreign),
        n => panic!("witness size {n} is not instantiated; add it to dual-prove.rs"),
    }
}

fn run_v2(size: u32, seed: u64, foreign: Option<&[u8]>) -> pnp_relation::v2::Run {
    match size {
        24 => pnp_relation::v2::run::<24>(seed, foreign),
        128 => pnp_relation::v2::run::<128>(seed, foreign),
        512 => pnp_relation::v2::run::<512>(seed, foreign),
        n => panic!("witness size {n} is not instantiated; add it to dual-prove.rs"),
    }
}
