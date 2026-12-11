//! Print the hex SHA-256 of a proof, for a given witness size, seed and thread
//! count.
//!
//! A separate binary rather than a library call so the determinism tests can
//! compare across *processes*. Anything that leaks per-process state into the
//! proof — a randomly seeded hasher, address-dependent ordering — is invisible
//! from inside a single run and obvious across two.
//!
//! ```sh
//! proof-hash --size 24 --seed 7 --threads 1
//! proof-hash --size 24 --seed 7 --threads 1 --line v1
//! ```
//!
//! `--line v1` switches to the 0.7.1 prover — the line the deployed network
//! verifies. `--class-major` proves on the class-major quotient (the 0.8
//! line), and `--no-zero-filter` switches the seam's zero-scalar filter off
//! for the periphery gate. Both lines are linked into this one binary, and both dispatch
//! their MSMs through the same `pnp-accel` slot, so `--capped` applies to
//! either.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let get = |name: &str| -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1).cloned())
    };

    let size: u32 = get("--size").and_then(|v| v.parse().ok()).unwrap_or(24);
    let seed: u64 = get("--seed").and_then(|v| v.parse().ok()).unwrap_or(7);
    let v1 = get("--line").as_deref() == Some("v1");

    if let Some(threads) = get("--threads").and_then(|v| v.parse::<usize>().ok()) {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build_global()
            .expect("thread pool");
    }

    // `--capped N` installs the thread-capped MSM backend — the path a phone
    // runs under a power policy. Without this, every golden and determinism run
    // goes through blst's own pool at full core count, so the shipped-on-device
    // path was never the one being pinned.
    if let Some(cap) = get("--capped").and_then(|v| v.parse::<usize>().ok()) {
        pnp_accel::set_backend(Box::new(pnp_accel::CpuBackend {
            thread_cap: Some(cap),
        }))
        .map_err(|_| ())
        .expect("backend already installed");
    }

    // `--hex` dumps the whole transcript so two runs can be diffed byte-wise,
    // which localises a divergence to a stage of the proof.
    if args.iter().any(|a| a == "--hex") {
        let bytes = if v1 {
            pnp_conformance::v1::proof_bytes(size, seed)
        } else {
            pnp_conformance::proof_bytes(size, seed)
        };
        match bytes {
            Some(proof) => println!("{}", pnp_conformance::hex(&proof)),
            None => {
                eprintln!("unsupported witness size {size}");
                std::process::exit(1);
            }
        }
        return;
    }

    if args.iter().any(|a| a == "--synthetic") {
        println!("{}", pnp_conformance::synthetic_proof_hash(12, seed));
        return;
    }

    // `--periphery` reports the seam-periphery counters on stderr after the
    // proof, so a test can assert the SRS cache and the zero filter actually
    // fired in a real proof rather than assuming the hook is reachable. Reset
    // first: key generation commits too, and those calls are not the claim.
    let periphery = args.iter().any(|a| a == "--periphery");
    if periphery {
        pnp_accel_core::reset_periphery_counters();
    }

    // `--no-zero-filter`: the seam keeps every zero; `--no-srs-cache`: the
    // SRS is normalised per call (the periphery gate's "off" arm).
    if args.iter().any(|a| a == "--no-zero-filter") {
        pnp_accel_core::set_zero_filter_policy(pnp_accel_core::ZeroFilterPolicy::Off);
    }
    if args.iter().any(|a| a == "--no-srs-cache") {
        pnp_accel_core::set_srs_cache_for_test(false);
    }
    // `--class-major` is how the determinism tests ask a child for one
    // quotient path or the other; inside, it is a parameter.
    let quotient = if args.iter().any(|a| a == "--class-major") {
        pnp_prover::Quotient::ClassMajor
    } else {
        pnp_prover::Quotient::IndexMajor
    };
    let hash = if v1 {
        pnp_conformance::v1::proof_hash(size, seed)
    } else {
        pnp_conformance::proof_hash_mode(size, seed, quotient)
    };
    if periphery {
        let (builds, cached, compacted, skipped, dropped, seen) =
            pnp_accel_core::periphery_counters();
        eprintln!(
            "periphery builds={builds} cached_calls={cached} compacted={compacted} \
             skipped={skipped} dropped={dropped} seen={seen} \
             cache_bytes={}",
            pnp_accel_core::srs_cache_bytes()
        );
    }
    match hash {
        Some(hash) => println!("{hash}"),
        None => {
            eprintln!("unsupported witness size {size}");
            std::process::exit(1);
        }
    }
}
