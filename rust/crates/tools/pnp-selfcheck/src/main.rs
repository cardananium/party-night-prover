//! Does the memory machinery work on THIS host, and does the prover finish
//! inside a budget?
//!
//! One binary, the same output on macOS, Linux, Android and the iOS simulator,
//! because the questions are the same everywhere and the answers are not:
//!
//! 1. what the platform will tell us about memory at all;
//! 2. what the planner says about each circuit size given this device's budget;
//! 3. whether a real proof completes and comes out byte-identical;
//! 4. whether freed memory actually goes back to the OS.
//!
//! ```text
//!   pnp-selfcheck                         sections 1-4, no imposed limit
//!   pnp-selfcheck --limit-mib 400         the same, with RLIMIT_AS at 400 MiB
//!   pnp-selfcheck --find-floor            and bisect for the smallest limit that works
//!
//!   pnp-selfcheck --deployed midnight/zswap/spend
//!                                         a deployed circuit through the shipped key,
//!                                         key and SRS resident (the control); golden
//!                                         and the shipped verifying key decide
//!   pnp-selfcheck --deployed midnight/zswap/spend --paged --budget-mib 256 --json
//!                                         the same through the paged prover under a
//!                                         budget; one `PNP_RUN {...}` line
//!   pnp-selfcheck --synthetic-k 18 --write-key --key-dir K
//!   pnp-selfcheck --synthetic-k 18 --paged --budget-mib 128 --key-dir K --json
//!                                         the synthetic circuit at any k, whose key is
//!                                         made once and kept
//! ```
//!
//! A proof runs in this process, once. A hard ceiling is the caller's:
//! `ci/linux-ceiling.sh` starts each proof in a container under a cgroup memory
//! limit, and exit status 137 is the kernel's kill.
//!
//! Exit status: 0 the check passed; 1 the built-in proof is not the committed
//! one; 2 a usage error or a missing key or artefact; 3 the limit could not be
//! imposed for a floor-search step; 4 no proof was produced; 5 the proof is not
//! the committed one or the shipped verifying key rejects it.

mod args;
mod measure;
mod proof;
mod sections;

use args::{Args, Target};

// The allocator under test. A `#[global_allocator]` is a link-time fact: this
// binary is the thing being measured, so it installs the allocator a shipping
// host installs.
#[global_allocator]
static ALLOC: pnp_alloc::Mmap = pnp_alloc::Mmap;

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match args::parse(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pnp-selfcheck: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        usage();
        return;
    }
    std::process::exit(run(&args));
}

fn run(args: &Args) -> i32 {
    if let Some(t) = args.threads {
        // Before anything touches rayon: the pool is global and built once.
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(t)
            .build_global();
        // And the CPU's MSMs with it. Unbound they run on the curve library's
        // own pool, which takes every core of the machine whatever `--threads`
        // says.
        pnp_accel::set_thread_cap(Some(t));
    }
    if args.floor_step {
        return floor_step(args);
    }
    match &args.target {
        None => {
            sections::banner();
            sections::run(args.limit_mib, args.limit_data, args.find_floor)
        }
        Some(Target::Synthetic(k)) if args.write_key => match proof::write_key(*k, &args.key_dir) {
            Ok(path) => {
                println!("key written: {}", path.display());
                0
            }
            Err(e) => {
                eprintln!("write-key failed: {e}");
                2
            }
        },
        Some(target) => prove(args, target),
    }
}

/// One proof, and its record.
fn prove(args: &Args, target: &Target) -> i32 {
    if !args.json {
        sections::banner();
    }
    measure::impose(args.limit_mib, args.limit_data);
    match proof::run_one(args, target) {
        Ok(r) => {
            if !args.json {
                proof::print_human(&r);
            }
            println!("PNP_RUN {r}");
            if r["ok"] == true {
                0
            } else {
                5
            }
        }
        Err(e) => {
            eprintln!("the proof failed: {}", e.message);
            let line = serde_json::json!({
                "error": e.message,
                "mode": if args.paged { "paged" } else { "resident" },
                "ok": false,
            });
            println!("PNP_RUN {line}");
            // A missing key or artefact is the caller's to fix; the rest is the
            // prover's.
            if e.input {
                2
            } else {
                4
            }
        }
    }
}

/// One candidate of the floor search: the built-in proof under the limit, its
/// hash on stdout. A process that has hit its limit cannot reliably continue,
/// so each candidate is its own process and the parent reads the exit status.
fn floor_step(args: &Args) -> i32 {
    if let Some(m) = args.limit_mib {
        if let Err(e) = measure::set_memory_limit(m, args.limit_data) {
            eprintln!("could not set the limit: {e}");
            return 3;
        }
    }
    match sections::prove_once() {
        Some((hash, _)) => {
            println!("{hash}");
            0
        }
        None => 4,
    }
}

/// `--help`: the flags, and nothing else. A container smoke test runs this.
fn usage() {
    println!(
        "pnp-selfcheck {}: does the memory machinery work here, and does a proof finish inside a budget",
        env!("CARGO_PKG_VERSION")
    );
    println!();
    println!("  pnp-selfcheck                         platform, planner, a proof, memory return");
    println!(
        "  pnp-selfcheck --limit-mib M [--limit-data]   the same under RLIMIT_AS (or RLIMIT_DATA)"
    );
    println!("  pnp-selfcheck --find-floor            bisect the smallest limit that proves (a fresh child per step)");
    println!();
    println!("one proof, one `PNP_RUN {{json}}` line (peak RSS, cgroup peak, stores' I/O, walls, sha256, verdict):");
    println!("  --deployed LOC                        a circuit the network runs (midnight/zswap/spend, midnight/zswap/output,");
    println!("                                        midnight/dust/spend), 0.7 proof line, keys from the parameter cache");
    println!("  --synthetic-k K                       the narrow synthetic circuit at k, 0.8 proof line; needs its key file");
    println!("  --synthetic-k K --write-key           make that file (--key-dir) against the published SRS, and stop");
    println!("  --paged                               the paged prover: key index, SRS and scratch on files, sized from --budget-mib");
    println!("                                        (default: the resident prover, the control)");
    println!(
        "  --budget-mib M                        the paged prover's resident bytes (default 1024)"
    );
    println!("  --scratch-dir D --key-index-dir I --key-dir K   where the scratch, the key index (both temporary)");
    println!("                                        and the synthetic key live (defaults: the temp dir, D/key-index, D)");
    println!(
        "  --sealed                              seal the scratch, as the hosts do (with --paged)"
    );
    println!("  --threads T  --seed S                 worker threads and the CPU's MSM cap; the prover RNG seed byte (42: the goldens')");
    println!("  --json                                print only the PNP_RUN line");
    println!("  --limit-mib M [--limit-data]          impose the limit before the proof (not on Apple platforms)");
    println!();
    println!("a deployed circuit's hash is held to goldens/deployed.txt and its proof to the shipped verifying key;");
    println!("the synthetic circuit has neither (compare the sha256 of the two provers). The parameter cache is");
    println!("MIDNIGHT_PP, else the platform's cache directory (ci/fetch-artefacts.sh fills it).");
}
