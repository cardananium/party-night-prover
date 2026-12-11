//! The built-in check: what the platform says about memory, what the planner
//! says about it, whether a real proof completes and comes out byte-identical,
//! and whether freed memory goes back to the OS.
//!
//! The proof is the point. Everything before it is instrumentation, and an
//! instrument that reports the wrong variable is worse than none, which is why
//! the memory-return check is its own section rather than being assumed from
//! the readings.

use std::time::Instant;

use pnp_metrics::{mib, Snapshot};

use crate::measure::{can_impose_a_limit, current_footprint, proc_status_bytes, set_memory_limit};

/// The size of the witness the built-in proof uses, in bytes.
const WITNESS: u32 = 24;
/// Its seed.
const SEED: u64 = 7;

/// `goldens/proofs.txt` of the conformance crate, embedded: this binary runs on
/// a phone or in a simulator with no repository beside it.
const GOLDENS: &str = include_str!("../../../test/pnp-conformance/goldens/proofs.txt");

/// The committed hash of the proof of `witness_bytes` bytes with `seed`.
fn golden(witness_bytes: u32, seed: u64) -> Option<String> {
    GOLDENS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .find_map(|l| {
            let mut it = l.split_whitespace();
            let (w, s, h) = (it.next()?, it.next()?, it.next()?);
            (w.parse() == Ok(witness_bytes) && s.parse() == Ok(seed)).then(|| h.to_string())
        })
}

/// What was built and linked: the host, and the allocator under test.
///
/// Printed once before every mode, so that each says which allocator produced
/// its numbers. A `#[global_allocator]` is a link-time fact: this binary installs
/// the allocator a shipping host installs.
pub fn banner() {
    println!("=== pnp self-check ===");
    println!(
        "target     {} / {} / {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::env::consts::FAMILY
    );
    println!("quotient   class-major");
    println!(
        "allocator  pnp_alloc::Mmap (anonymous), threshold {} KiB, page {} KiB",
        pnp_alloc::threshold() / 1024,
        pnp_alloc::page_size() / 1024
    );
}

/// Sections 1 to 4, and 5 on request. Returns the exit status: 0, or 1 when the
/// built-in proof is not the committed one.
pub fn run(limit_mib: Option<u64>, use_data: bool, find_floor: bool) -> i32 {
    section_1_what_the_platform_says();
    section_2_what_the_planner_says();

    if let Some(m) = limit_mib {
        println!();
        match set_memory_limit(m, use_data) {
            Ok(()) => println!(
                "imposed {} = {m} MiB on this process",
                if use_data { "RLIMIT_DATA" } else { "RLIMIT_AS" }
            ),
            Err(e) => println!("NO LIMIT IMPOSED, the proof below is unconstrained: {e}"),
        }
    }
    let proved = section_3_a_real_proof();
    if limit_mib.is_some() {
        println!();
        println!("[4] skipped: a limit is imposed and this section deliberately");
        println!("    allocates 632 MiB. Under a limit it aborts, cleanly, through");
        println!("    handle_alloc_error, because pnp_alloc returns null on MAP_FAILED");
        println!("    rather than crashing, but it takes the check with it.");
        return proved;
    }
    // Last, and deliberately. It spikes 632 MiB on purpose, and the peak
    // footprint is a lifetime high-water mark: running it before the proof
    // would make the proof's own peak unreadable.
    section_4_does_memory_go_back();

    if find_floor {
        section_5_find_the_floor(use_data);
    }
    proved
}

fn section_1_what_the_platform_says() {
    println!();
    println!("[1] what this platform will tell us");
    let s = Snapshot::now();
    println!(
        "    phys_footprint       {:>10.1} MiB",
        mib(s.phys_footprint)
    );
    println!(
        "    peak_phys_footprint  {:>10.1} MiB",
        mib(s.peak_phys_footprint)
    );
    println!("    resident             {:>10.1} MiB", mib(s.resident));
    match pnp_metrics::available_memory() {
        Some(v) => println!("    available_memory     {:>10.1} MiB", mib(v)),
        None => println!(
            "    available_memory          none: this platform exposes no \
             per-process budget, so the planner has no kill line to plan against"
        ),
    }
    // The trap this rules out: an iOS simulator reports the host Mac's RAM and
    // returns 0 from os_proc_available_memory, so a budget computed here is a
    // desktop number wearing a phone's label.
    if cfg!(target_os = "ios") && pnp_metrics::available_memory().is_none() {
        println!();
        println!("    !! iOS with no available_memory. On a device this is");
        println!("       os_proc_available_memory() and it is THE budget. It returns 0 in");
        println!("       the simulator, which also reports the host Mac's RAM, so every");
        println!("       budget below is a desktop number with a phone's label on it.");
        println!("       Set PNP_CAPS_AVAILABLE_MEMORY to a real device budget to");
        println!("       exercise the planner, or run this on hardware.");
    }
    // Virtual size is not memory and must not be read as memory, but it is
    // what RLIMIT_AS counts, and on Android the gap between the two is the
    // difference between a usable limit and a useless one.
    if let Some(v) = proc_status_bytes("VmSize") {
        println!(
            "    VmSize (address space) {:>8.1} MiB  (reserved, not used)",
            mib(v)
        );
    }
}

fn section_2_what_the_planner_says() {
    println!();
    println!("[2] what the planner says for this device");
    let caps = pnp_caps::Capabilities::probe();
    println!(
        "    platform {:?}, reclaim {:?}",
        caps.platform, caps.memory.reclaim
    );
    println!("    profile  {:?}", pnp_policy::allocator_for(&caps));
    let table = pnp_policy::PolicyTable::default();
    println!();
    println!("     k    budget MiB   predicted MiB     feasibility threads  what actually happens");
    println!("    {}", "-".repeat(82));
    for k in [13u32, 15, 18, 20, 22, 25] {
        let shape = pnp_policy::CircuitShape::production_shaped(k);
        // `plan_and_resolve`, not `plan_for`: "RequiresSpill" is a prediction
        // and not an outcome. What the runtime does with it depends on whether
        // this platform kills or pages, so the last column is the honest answer
        // and the feasibility column is only the arithmetic.
        let (plan, decision) = pnp_policy::plan_and_resolve(
            &caps,
            &shape,
            pnp_policy::Intent::Interactive,
            &table,
            &pnp_policy::fallback::NoSpillYet,
        );
        let outcome = match &decision {
            None => "runs".to_string(),
            Some(pnp_policy::fallback::FallbackDecision::ProceedAnyway { .. }) => {
                "runs, over budget".to_string()
            }
            Some(pnp_policy::fallback::FallbackDecision::Spill { live_set_bytes, .. }) => {
                format!("spills, holding {:.0} MiB", mib(*live_set_bytes))
            }
            Some(pnp_policy::fallback::FallbackDecision::Refuse { .. }) => "REFUSED".to_string(),
            Some(other) => format!("{other:?}"),
        };
        println!(
            "    {k:>2} {:>13} {:>15} {:>15} {:>7} {}",
            plan.budget_bytes
                .map(|b| format!("{:.0}", mib(b)))
                .unwrap_or_else(|| "none".into()),
            plan.predicted_peak_bytes
                .map(|b| format!("{:.0}", mib(b)))
                .unwrap_or_else(|| "?".into()),
            format!("{:?}", plan.feasibility),
            plan.threads,
            outcome,
        );
    }
    println!();
    println!("    The fallback here is `NoSpillYet`: a resident plan that says");
    println!("    RequiresSpill is refused where the OS kills and run anyway where");
    println!("    it pages. The answer to a proof larger than memory is the paged");
    println!("    prover (--paged), not a spill layer under the resident one.");
}

/// Returns the exit status: 0 unless the proof is not the committed one.
fn section_3_a_real_proof() -> i32 {
    println!();
    println!("[3] a real proof, and is it the same proof?");
    let before = Snapshot::now();
    let t = Instant::now();
    match prove_once() {
        Some((hash, len)) => {
            let ms = t.elapsed().as_secs_f64() * 1e3;
            let after = Snapshot::now();
            println!("    witness {WITNESS}, seed {SEED}: {len} bytes in {ms:.0} ms");
            println!("    sha256 {hash}");
            let status = match golden(WITNESS, SEED) {
                Some(g) if g == hash => {
                    println!("    MATCHES the committed golden");
                    0
                }
                Some(g) => {
                    println!("    DOES NOT MATCH the golden {g}");
                    1
                }
                None => {
                    println!("    no golden recorded for this size");
                    0
                }
            };
            println!(
                "    peak footprint {:.1} MiB (was {:.1} before), resident now {:.1} MiB",
                mib(after.peak_phys_footprint),
                mib(before.peak_phys_footprint),
                mib(after.resident)
            );
            status
        }
        None => {
            println!("    the prover did not produce a proof");
            1
        }
    }
}

fn section_4_does_memory_go_back() {
    println!();
    println!("[4] does freed memory go back to the OS?");
    // The shape the prover produces: dozens of multi-megabyte polynomial
    // buffers allocated and freed in sequence. Touched, not just allocated:
    // untouched anonymous pages are never resident, and releasing them would
    // prove nothing.
    let before = current_footprint();
    let mut bufs: Vec<Vec<u8>> = Vec::new();
    for i in 0..40 {
        let n = (8 + (i % 3) * 8) * 1024 * 1024;
        let mut v = vec![0u8; n];
        for p in (0..n).step_by(4096) {
            v[p] = 1;
        }
        bufs.push(v);
    }
    let held = current_footprint();
    drop(bufs);
    let released = pnp_metrics::release_cached_memory();
    let after = current_footprint();

    println!("    before 40 buffers    {:>10.1} MiB", mib(before));
    println!(
        "    holding them         {:>10.1} MiB  (+{:.1})",
        mib(held),
        mib(held.saturating_sub(before))
    );
    println!(
        "    after freeing        {:>10.1} MiB  (+{:.1} vs before)",
        mib(after),
        mib(after.saturating_sub(before))
    );
    println!(
        "    release_cached_memory returned {:.1} MiB",
        mib(released)
    );
    let grew = held.saturating_sub(before);
    let kept = after.saturating_sub(before);
    if grew == 0 {
        println!("    INCONCLUSIVE: the instrument never saw the buffers arrive.");
    } else if kept * 4 < grew {
        println!(
            "    VERDICT: memory goes back, {:.0}% of it was returned.",
            100.0 - 100.0 * kept as f64 / grew as f64
        );
    } else {
        println!(
            "    VERDICT: memory does NOT go back, {:.1} MiB of {:.1} retained.",
            mib(kept),
            mib(grew)
        );
        // Before blaming the allocator, rule out the instrument. A `resident`
        // that never falls is a high-water mark wearing the name of a current
        // value, and it produces exactly this verdict for an allocator that is
        // working perfectly.
        let s = Snapshot::now();
        if s.phys_footprint == 0 && s.resident == s.peak_phys_footprint {
            println!("    ...but resident still equals the lifetime peak, so this may be");
            println!("    the INSTRUMENT and not the allocator. Check that pnp_metrics");
            println!("    reads a CURRENT rss on this target.");
        }
    }
}

/// `--find-floor`: bisect the smallest limit that still proves. Each candidate
/// is a fresh child process (`--floor-step`): a parent that has hit its limit
/// cannot be trusted to carry on and report honestly.
fn section_5_find_the_floor(use_data: bool) {
    let which = if use_data { "RLIMIT_DATA" } else { "RLIMIT_AS" };
    println!();
    println!("[5] the smallest {which} that still proves");
    if !can_impose_a_limit() {
        println!("    Not available on this platform. Darwin aliases RLIMIT_AS to");
        println!("    RLIMIT_RSS and setrlimit returns EINVAL for it, so there is no");
        println!("    hard cap to bisect. Compare section 3's peak against section");
        println!("    1's available_memory instead; on iOS that is the real budget.");
        return;
    }
    println!("    Each candidate is a fresh child process: a parent that has hit");
    println!("    its limit cannot be trusted to carry on and report honestly.");
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            println!("    cannot re-invoke self: {e}");
            return;
        }
    };
    let works = |mib_limit: u64| -> bool {
        let mut c = std::process::Command::new(&exe);
        c.arg("--floor-step")
            .arg("--limit-mib")
            .arg(mib_limit.to_string());
        if use_data {
            c.arg("--limit-data");
        }
        c.output().map(|o| o.status.success()).unwrap_or(false)
    };
    // The lower bound is below any floor seen so far: a search whose bound is
    // its answer is not a measurement.
    let mut lo = 16u64;
    let mut hi = 8192u64;
    if !works(hi) {
        println!("    even {hi} MiB does not prove; not bisecting");
        return;
    }
    println!("    {hi} MiB proves; bisecting down to {lo} MiB");
    while hi - lo > 8 {
        let mid = (lo + hi) / 2;
        let ok = works(mid);
        println!(
            "      {mid:>5} MiB  {}",
            if ok { "proves" } else { "fails" }
        );
        if ok {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    println!(
        "    floor is between {lo} and {hi} MiB of {}",
        if use_data {
            "committable memory (RLIMIT_DATA: brk + anonymous mmap)"
        } else {
            "address space (RLIMIT_AS, which counts untouched reservations)"
        }
    );
}

/// One proof, hashed once. Not `proof_bytes` followed by a second proof for the
/// hash: on a phone the second run is a minute of wall clock and a second peak
/// for nothing.
pub fn prove_once() -> Option<(String, usize)> {
    use sha2::Digest;
    let bytes = pnp_conformance::proof_bytes(WITNESS, SEED)?;
    let len = bytes.len();
    Some((pnp_conformance::hex(&sha2::Sha256::digest(&bytes)), len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_goldens_cover_the_built_in_proof() {
        let g = golden(WITNESS, SEED).expect("a golden for the built-in proof");
        assert_eq!(g.len(), 64);
        assert!(g.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(golden(WITNESS, SEED + 1), None);
    }
}
