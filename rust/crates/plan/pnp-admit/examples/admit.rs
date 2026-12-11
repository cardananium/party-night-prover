//! Ask whether this machine can prove the circuit behind a proving key.
//!
//!   cargo run -p pnp-admit --example admit -- <path-to.prover> [--have-key] [--have-srs K]
//!       [--memory BYTES] [--threads N] [--k K] [--scratch-dir DIR] [--verifier PATH] [--json]
//!       [--tiered] [--auto]
//!
//! `--tiered` asks for the route a host with a tiered scratch store takes
//! (what every host does) — `--memory` is
//! then the whole memory budget, split between the prover and the RAM tier, and
//! the verdict is "in core (tiered)" or "needs paging" with the disk I/O
//! the tier leaves. `--auto` prints that verdict for the key at three
//! device memories, 512 MiB, 1 GiB and 4 GiB, through the policy's own
//! reserve (as `pnp-ffi`'s auto context derives its total), and exits.
//!
//! Reads the head and the trailer of the file and nothing else, so pointing it
//! at an eleven-megabyte key costs eight kilobytes. Prints the descriptor with
//! the IR walk and the shape, then **both models**: the in-core forecast and
//! the paged one, each on its own line, then the admission's
//! verdict. `--k` re-sizes the circuit (the shape is the key's, the domain is
//! yours) — the way to see zswap/spend at k=25 before such a key exists.
//! `--json` prints the whole answer, including the plan's trace and the
//! calibration's `measured` flags, which is what a bug report should carry.

use std::io::{Read, Seek, SeekFrom};

use pnp_admit::{
    admit, descriptor::HEAD_BYTES, Intent, KeyDescriptor, PolicyTable, Resources, Route,
};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!(
            "usage: admit <path-to.prover> [--have-key] [--have-srs K] [--memory BYTES] [--threads N] \
             [--k K] [--scratch-dir DIR] [--verifier PATH] [--deadline-ms MS] [--json]"
        );
        std::process::exit(2);
    };
    let mut res = Resources::nothing_cached();
    let mut json = false;
    let mut threads: u32 = 1;
    let mut k_override: Option<u32> = None;
    let mut verifier: Option<String> = None;
    let mut auto = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--tiered" => res.tiered_store = true,
            "--auto" => auto = true,
            "--have-key" => res.have_proving_key = true,
            "--have-srs" => res.have_srs_k = args.next().and_then(|v| v.parse().ok()),
            "--memory" => res.memory_bytes = args.next().and_then(|v| v.parse().ok()),
            "--deadline-ms" => res.deadline_ms = args.next().and_then(|v| v.parse().ok()),
            "--threads" => threads = args.next().and_then(|v| v.parse().ok()).unwrap_or(1),
            "--k" => k_override = args.next().and_then(|v| v.parse().ok()),
            "--scratch-dir" => res.scratch_dir = args.next(),
            "--verifier" => verifier = args.next(),
            "--json" => json = true,
            other => {
                eprintln!("unknown argument {other}");
                std::process::exit(2);
            }
        }
    }

    // The two reads, and only these two.
    let mut f = std::fs::File::open(&path).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        std::process::exit(1)
    });
    let len = f.metadata().expect("stat").len();
    let mut head = vec![0u8; HEAD_BYTES.min(len as usize)];
    f.read_exact(&mut head).expect("read head");
    f.seek(SeekFrom::End(-4)).expect("seek");
    let mut t = [0u8; 4];
    f.read_exact(&mut t).expect("read trailer");

    let mut d = match KeyDescriptor::from_prover_head(&head, len, u32::from_le_bytes(t)) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{path}: {e}");
            std::process::exit(1)
        }
    };
    if let Some(k) = k_override {
        d.k = k;
        d.circuit = None;
        d.notes.push(format!(
            "k overridden to {k} on the command line; the shape is the key's"
        ));
    }
    let mut caps = pnp_caps::Capabilities::probe();
    if let Some(dir) = &res.scratch_dir {
        caps.refresh_storage(dir);
    }
    if auto {
        print_auto(&d, &caps, &res, threads);
        return;
    }
    let a = admit(
        &d,
        &caps,
        &res,
        Intent::Interactive,
        &PolicyTable::default(),
    );

    if json {
        println!("{}", a.to_json());
        return;
    }
    let mib = |b: u64| b as f64 / 1_048_576.0;
    let read = head.len() + 8;
    println!(
        "{}  k={} columns={} {}",
        d.circuit.as_deref().unwrap_or("(unrecognised circuit)"),
        d.k,
        d.columns
            .total()
            .map_or("unknown".into(), |c| c.to_string()),
        match d.columns {
            pnp_admit::Columns::Known { fixed, permutation } =>
                format!("({fixed} fixed + {permutation} permutation)"),
            _ => String::new(),
        }
    );
    println!(
        "read {read} bytes of {len} ({}x less than the key)",
        len / read as u64
    );
    if let Some(ir) = &d.ir {
        println!(
            "ir: {} bytes, {} instructions, {} inputs; arch jubjub={} poseidon={} sha2_256={}",
            ir.bytes,
            ir.instructions,
            ir.num_inputs,
            ir.arch.jubjub,
            ir.arch.poseidon,
            ir.arch.sha2_256
        );
    }
    match &d.shape {
        Some(s) => println!(
            "shape ({:?}): {} advice, {} instance, {} fixed + {} selectors, {} permutation, {} lookups, {} trashcans, \
             degree {}, bf {}; S={} sets, Z={}, c={}, qd={}, reach {}, Q={}, {} commitments/proof",
            s.source, s.advice, s.instance, s.fixed, s.selectors, s.permutation, s.lookups, s.trashcans, s.degree,
            s.blinding_factors, s.numerator_sets(), s.permutation_sets(), s.classes(), s.limbs(), s.reach(),
            s.point_sets, s.commitments()
        ),
        None => println!("shape: none — {}", d.notes.last().map_or("", |n| n.as_str())),
    }
    if let Some(vpath) = verifier {
        match std::fs::read(&vpath)
            .map_err(|e| e.to_string())
            .and_then(|b| KeyDescriptor::from_verifier(&b).map_err(|e| e.to_string()))
        {
            Ok(v) => println!(
                "verifier: k={} columns={:?} arch={:?} agrees={}",
                v.k,
                v.columns.total(),
                v.arch.map(|a| (a.jubjub, a.poseidon, a.sha2_256)),
                v.columns == d.columns && v.arch == d.arch && (k_override.is_some() || v.k == d.k)
            ),
            Err(e) => println!("verifier: {vpath}: {e}"),
        }
    }
    match d.forecast_with(threads) {
        Some(f) => println!(
            "in-core: peak {:.0} MiB, key {:.0} MiB resident, linear {:.0} MiB, {} at {} thread(s) ({:.2}x)",
            mib(f.prove_peak_bytes),
            mib(f.key_resident_bytes),
            mib(f.linear_memory_bytes),
            when(f.prove_ms),
            f.threads,
            f.thread_speedup
        ),
        None => println!("in-core: none — the key's columns could not be confirmed"),
    }
    let budget = a.plan.budget_bytes.or(res.memory_bytes);
    match (budget, &a.paged) {
        (Some(b), Some(p)) => {
            println!(
                "paged:   floor {:.0} MiB at a {:.0} MiB budget ({}) = {} {:.0} + fixed {:.0} ({:?} constants; {:.0} MiB as a process); \
                 B={} W={} msm={} (advice {}, limbs {}) permute={} products={} lincomb={} sort run {}",
                mib(p.floor.total),
                mib(b),
                if p.fits { "fits" } else { "does not fit" },
                p.floor.largest_phase,
                mib(p.floor.working_set),
                mib(p.floor.fixed),
                p.host,
                mib(p.floor.process_total),
                p.blocks.block_rows,
                p.blocks.window_rows,
                p.blocks.msm_block_rows,
                p.blocks.advice_msm_block_rows,
                p.blocks.limb_msm_block_rows,
                p.blocks.permute_block_rows,
                p.blocks.products_block_rows,
                p.blocks.lincomb_block_rows,
                p.blocks.sort_run_rows
            );
            println!(
                "         phases: {}",
                p.floor
                    .phases()
                    .iter()
                    .map(|(n, v)| format!("{n} {:.1}", mib(*v)))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!(
                "         disk: scratch {} ({} columns), key index {} ({} Lagrange only), SRS {}",
                size(p.disk.scratch_bytes),
                p.disk.scratch_columns,
                size(p.disk.key_index_bytes),
                size(p.disk.key_index_lagrange_only_bytes),
                size(p.disk.srs_bytes)
            );
            println!(
                "         I/O: {} ({:.0} volumes: {:.0} class transforms at {:.0}x, {:.0} witness, {:.0} quotient, {:.0} MSM, {:.0} other)",
                size(p.io.total_bytes),
                p.io.total_volumes,
                p.io.class_transforms,
                p.io.transform_volumes + 2.0,
                p.io.witness_transforms,
                p.io.quotient,
                p.io.commitments,
                p.io.numerator_rows + p.io.sorts + p.io.row_maps + p.io.evaluations + p.io.multi_open
            );
            println!(
                "         time: {} = compute {} + I/O {} + MSM blocks {} ({} doublings) + SRS decode {} at {} thread(s); unmeasured: {}",
                when(p.time.total_ms),
                when(p.time.compute_ms),
                when(p.time.io_ms),
                when(p.time.msm_penalty_ms),
                p.time.msm_doublings,
                when(p.time.srs_decode_ms),
                p.threads,
                p.unmeasured.join(", ")
            );
        }
        (None, _) => println!("paged:   no budget known on this host; pass --memory"),
        (_, None) => println!("paged:   none — no shape"),
    }
    println!(
        "plan: {} thread(s), {:?}, {:?}, peak ~{:.0} MiB, ~{:.0} ms  [{:?}]",
        a.plan.threads,
        a.plan.backend,
        a.plan.quotient,
        mib(a.plan.predicted_peak_bytes.unwrap_or(0)),
        a.plan.predicted_ms.unwrap_or(0.0),
        a.feasibility,
    );
    if let Some(t) = &a.tier {
        println!(
            "tier:    total {:.0} MiB -> resident budget {:.0} MiB (floor {:.0}, {}; need {:.0}), RAM tier {:.0} MiB of a {:.0} MiB scratch estimate, \
             spare {:.0} MiB (index {}), {:.0} MiB of scratch on disk, ~{} disk I/O",
            mib(t.total_bytes),
            mib(t.budget_bytes),
            mib(t.floor_bytes),
            t.largest_phase,
            mib(t.need_bytes),
            mib(t.ram_tier_bytes),
            mib(t.scratch_estimate_bytes),
            mib(t.spare_bytes),
            if t.index_in_ram { "in memory" } else { "on disk" },
            mib(t.scratch_on_disk_bytes),
            size(t.disk_io_bytes)
        );
    }
    println!("route: {:?}; {}", a.route, a.verdict);
    if a.ok() {
        println!(
            "READY{}",
            if a.route == Route::Paged {
                " (paged)"
            } else {
                ""
            }
        );
    } else {
        println!("NOT READY:");
        for m in &a.missing {
            println!("  {m}");
        }
        if a.ok_after_fetch() {
            println!("  -> ready after fetching {:.1} MiB", mib(a.fetch_bytes));
        }
    }
}

fn size(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e12 {
        format!("{:.2} TB", b / 1e12)
    } else if b >= 1_073_741_824.0 {
        format!("{:.1} GiB", b / 1_073_741_824.0)
    } else {
        format!("{:.1} MiB", b / 1_048_576.0)
    }
}

fn when(ms: f64) -> String {
    if ms > 3_600_000.0 {
        format!("~{:.1} h", ms / 3_600_000.0)
    } else if ms > 90_000.0 {
        format!("~{:.0} min", ms / 60_000.0)
    } else {
        format!("~{:.0} s", ms / 1000.0)
    }
}

/// The auto verdict at three device memories: the policy's reserve taken
/// off each (10 %, at least 32 MiB; 20 % where the platform kills), the
/// rest split as `pnp-ffi`'s auto context and the loader split it.
fn print_auto(d: &KeyDescriptor, caps: &pnp_caps::Capabilities, res: &Resources, threads: u32) {
    let mib = |b: u64| b as f64 / 1_048_576.0;
    println!(
        "auto (tiered) verdicts for {} k={} at {} thread(s), the policy's reserve taken off each device memory:",
        d.circuit.as_deref().unwrap_or("(unrecognised circuit)"),
        d.k,
        threads.max(1)
    );
    for &device in &[512u64 << 20, 1 << 30, 4 << 30] {
        let mut caps = caps.clone();
        caps.memory.available = Some(device);
        caps.memory.process_cap = None;
        caps.memory.injected_process_cap = None;
        caps.memory.in_use = Some(0);
        caps.cpu.logical = threads.max(1) as usize;
        caps.cpu.allowed = threads.max(1) as usize;
        caps.cpu.performance = threads.max(1) as usize;
        let res = Resources {
            tiered_store: true,
            memory_bytes: None,
            ..res.clone()
        };
        let a = admit(d, &caps, &res, Intent::Interactive, &PolicyTable::default());
        let budget = a.plan.budget_bytes.unwrap_or(0);
        println!(
            "  device {:>5.0} MiB -> memory budget {:>5.0} MiB: route {:?}; {}",
            mib(device),
            mib(budget),
            a.route,
            a.verdict
        );
        if let Some(t) = &a.tier {
            println!(
                "        resident budget {:.0} MiB (floor {:.0}, {}), RAM tier {:.0} MiB / scratch {:.0} MiB, spare {:.0} MiB, index {}, disk I/O {}",
                mib(t.budget_bytes),
                mib(t.floor_bytes),
                t.largest_phase,
                mib(t.ram_tier_bytes),
                mib(t.scratch_estimate_bytes),
                mib(t.spare_bytes),
                if t.index_in_ram { "in memory" } else { "on disk" },
                size(t.disk_io_bytes)
            );
        }
        for m in &a.missing {
            println!("        {m}");
        }
    }
}
