//! The paged model against every peak measured so far (the constants are
//! measured by the paged k-sweep, not chosen).
//!
//! Each row is one measurement of the paged prover — the key, `k`, the budget,
//! the threads, the host, the meter and the number — and the assertion is
//! that the model's floor bounds it: `floor.total` for an allocator-level
//! meter (a counting `#[global_allocator]`, dlmalloc's live bytes),
//! `floor.process_total` for a process-level one (`phys_footprint`, a
//! cgroup's RSS, wasm linear memory). The ratio measured/bound is printed for
//! every row and is the margin; a row taken on the prover *before* the later
//! fixes (the sort merge at `64·n`, `commit_cols` at `32·K·B`, the products
//! at `B`) is printed, not asserted, where those fixes moved what it
//! measured.
//!
//! Sources: this package's `tests/paged_peak.rs` (counting allocator, 16
//! threads, the current prover; deployed keys at k=13..15, the proxy at k=18 and
//! k=20 — byte-identical to the goldens and to the self-check's digests) —
//! taken twice, on the first paged prover and on the prover after the
//! multi-open fix (Kate and the forward evaluations at the
//! linear-combination block, the pools drained on either side of each
//! commitment, the transform scratch freed after the quotient's transforms),
//! with the self-check's rows likewise; the self-check's stage snapshots
//! (`phys_footprint`, this package, same prover); `paged_peak` at 8 MiB, proxy
//! k=16/17; a counting-allocator run of the prover before the fixes; a Linux
//! cgroup v2 run (8 threads, the prover before the fixes); a Node 24 run of
//! the prover before the fixes at k=15 (whose holdings at 96 and 256 MiB are
//! the current prover's, `B = n` at k=15); and the four-step prover's tables on
//! a quiet machine — the disk-only sweep, native `phys_footprint` at k=13..25
//! (16 threads; the max over the fresh processes of a cell), the cgroup run,
//! the Linux cgroup's VmHWM (8
//! threads, Docker), the Node sweep, Node 24 (4 wasm threads, peak live and
//! linear memory, the bigkeys with the published SRS), and the extension run,
//! the Chrome extension (4
//! threads, its own `maxPages`).

use pnp_admit::paged::Host;
use pnp_admit::{Arch, Calibration, PagedForecast, Shape};

const MIB: f64 = 1_048_576.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Meter {
    /// A counting allocator: live bytes, the model's own quantity.
    Allocator,
    /// A process meter: `phys_footprint`, a cgroup's RSS, wasm linear memory.
    Process,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ProverEra {
    /// The current prover — the tree the byte gate is green on.
    Current,
    /// An earlier prover, where later fixes changed what the point holds.
    PreFix,
    /// The prover before the multi-open fix, on a point whose peak
    /// was the phase the fix took apart: the multi-open's Kate blocks at
    /// the transform block beside the linear-combination pool, the final
    /// commitment and the transform scratch (or the quotient's commitment
    /// under that scratch). The multi-open and evaluation terms now state
    /// what the fixed prover holds, which is less than these points
    /// measured; they are printed, not asserted, and the same points
    /// re-measured on the fixed prover are asserted where they were taken
    /// (natively below; the browser rows await a rebuilt module).
    Earlier,
}

struct Point {
    source: &'static str,
    key: &'static str,
    shape: Shape,
    k: u32,
    budget_mib: u64,
    threads: u32,
    host: Host,
    meter: Meter,
    prover_era: ProverEra,
    /// What was measured, MiB.
    measured_mib: f64,
    /// What the key cannot tell the model about, MiB: circuit-owned
    /// synthesis state (the SHA proxy's 20 B/row), and on the extension the
    /// host's own holdings in linear memory (the GPU bridge's base cache).
    synthesis_extra_mib: f64,
    /// The scratch's RAM tier, MiB: what
    /// the `TieredBlob` held at the proof's peak — never more than the
    /// scratch high-water — beside the prover's floor. 0 for a file-backed
    /// scratch. The floor is the prover's at the SPLIT's resident budget
    /// (`budget_mib` below is that budget, not the total); the tier is
    /// added to the bound as the number it is, since `Budget::split` sizes
    /// it from the scratch estimate and the store fills it column by column.
    tier_mib: f64,
}

fn zswap_spend() -> Shape {
    Arch::from_ir(true, true, true).shape().unwrap()
}
fn dust_spend() -> Shape {
    Arch::from_ir(false, true, false).shape().unwrap()
}
fn proxy() -> Shape {
    Arch::from_ir(false, false, true).shape().unwrap()
}
fn sha_state(k: u32) -> f64 {
    (20u64 << k) as f64 / MIB
}

fn points() -> Vec<Point> {
    let mut v = Vec::new();
    let mut push = |source,
                    key,
                    shape: Shape,
                    k,
                    budget_mib,
                    threads,
                    host,
                    meter,
                    prover_era,
                    measured_mib,
                    synthesis_extra_mib| {
        v.push(Point {
            source,
            key,
            shape,
            k,
            budget_mib,
            threads,
            host,
            meter,
            prover_era,
            measured_mib,
            synthesis_extra_mib,
            tier_mib: 0.0,
        });
    };
    // -- this package, counting allocator, current prover, 16 threads
    let a = "paged_peak, first paged prover";
    for (b, m) in [(2, 3.1), (64, 16.9), (256, 16.9), (1024, 16.9)] {
        push(
            a,
            "dust/spend",
            dust_spend(),
            13,
            b,
            16,
            Host::Native,
            Meter::Allocator,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(2, 5.9), (64, 24.7), (256, 47.2), (1024, 46.7)] {
        push(
            a,
            "zswap/output",
            zswap_spend(),
            14,
            b,
            16,
            Host::Native,
            Meter::Allocator,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(2, 10.2), (64, 26.2), (256, 87.2), (1024, 86.2)] {
        push(
            a,
            "zswap/spend",
            zswap_spend(),
            15,
            b,
            16,
            Host::Native,
            Meter::Allocator,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(64, 87.2), (256, 195.1), (1024, 293.1)] {
        push(
            a,
            "proxy",
            proxy(),
            18,
            b,
            16,
            Host::Native,
            Meter::Allocator,
            ProverEra::Current,
            m,
            sha_state(18),
        );
    }
    for (b, m, prover_era) in [
        (64, 87.2, ProverEra::Current),
        (96, 220.2, ProverEra::Earlier),
        (512, 388.2, ProverEra::Current),
    ] {
        push(
            a,
            "proxy",
            proxy(),
            20,
            b,
            16,
            Host::Native,
            Meter::Allocator,
            prover_era,
            m,
            sha_state(20),
        );
    }
    // -- the same rig on the prover after the multi-open fix (this package's
    //    paged_peak, load 17–30 from concurrent tests)
    let ab = "paged_peak (ProverEra)";
    for (b, m) in [(2, 3.3), (64, 16.9), (256, 16.9), (1024, 16.9)] {
        push(
            ab,
            "dust/spend",
            dust_spend(),
            13,
            b,
            16,
            Host::Native,
            Meter::Allocator,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(2, 5.6), (64, 24.7), (256, 46.7), (1024, 46.2)] {
        push(
            ab,
            "zswap/output",
            zswap_spend(),
            14,
            b,
            16,
            Host::Native,
            Meter::Allocator,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(2, 10.2), (64, 26.2), (256, 86.4), (1024, 86.7)] {
        push(
            ab,
            "zswap/spend",
            zswap_spend(),
            15,
            b,
            16,
            Host::Native,
            Meter::Allocator,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(64, 63.1), (256, 195.1), (1024, 293.1)] {
        push(
            ab,
            "proxy",
            proxy(),
            18,
            b,
            16,
            Host::Native,
            Meter::Allocator,
            ProverEra::Current,
            m,
            sha_state(18),
        );
    }
    for (b, m) in [(64, 63.1), (96, 172.1), (512, 357.6)] {
        push(
            ab,
            "proxy",
            proxy(),
            20,
            b,
            16,
            Host::Native,
            Meter::Allocator,
            ProverEra::Current,
            m,
            sha_state(20),
        );
    }
    // -- paged_peak at 8 MiB, proxy k=16/17, counting allocator
    push(
        "paged_peak at 8 MiB",
        "proxy",
        proxy(),
        16,
        8,
        16,
        Host::Native,
        Meter::Allocator,
        ProverEra::Current,
        16.9,
        sha_state(16),
    );
    push(
        "paged_peak at 8 MiB",
        "proxy",
        proxy(),
        17,
        8,
        16,
        Host::Native,
        Meter::Allocator,
        ProverEra::Current,
        19.2,
        sha_state(17),
    );
    // -- the self-check's stage snapshots (this package), phys_footprint peak,
    //    current prover, 16 threads, 3 fresh processes per cell (the max)
    let r = "self-check, first paged prover";
    for (b, m) in [(64, 26.8), (256, 26.8), (1024, 26.6)] {
        push(
            r,
            "dust/spend",
            dust_spend(),
            13,
            b,
            16,
            Host::Native,
            Meter::Process,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(64, 35.9), (256, 58.3), (1024, 57.4)] {
        push(
            r,
            "zswap/output",
            zswap_spend(),
            14,
            b,
            16,
            Host::Native,
            Meter::Process,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(64, 37.9), (256, 99.8), (1024, 98.4)] {
        push(
            r,
            "zswap/spend",
            zswap_spend(),
            15,
            b,
            16,
            Host::Native,
            Meter::Process,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(64, 96.0), (256, 186.7), (1024, 302.7)] {
        push(
            r,
            "proxy",
            proxy(),
            18,
            b,
            16,
            Host::Native,
            Meter::Process,
            ProverEra::Current,
            m,
            sha_state(18),
        );
    }
    for (b, m, prover_era) in [
        (64, 96.5, ProverEra::Current),
        (96, 228.6, ProverEra::Earlier),
        (512, 396.1, ProverEra::Current),
    ] {
        push(
            r,
            "proxy",
            proxy(),
            20,
            b,
            16,
            Host::Native,
            Meter::Process,
            prover_era,
            m,
            sha_state(20),
        );
    }
    // -- the prover before the fixes under the self-check (phys_footprint)
    for (b, m) in [(64, 183.5), (256, 182.0), (1024, 300.4)] {
        push(
            "self-check, before the fixes",
            "proxy",
            proxy(),
            18,
            b,
            16,
            Host::Native,
            Meter::Process,
            ProverEra::PreFix,
            m,
            sha_state(18),
        );
    }
    for (b, m) in [(64, 188.1), (512, 591.0)] {
        push(
            "self-check, before the fixes",
            "proxy",
            proxy(),
            20,
            b,
            16,
            Host::Native,
            Meter::Process,
            ProverEra::PreFix,
            m,
            sha_state(20),
        );
    }
    // -- the pre-fix prover, counting allocator, deployed keys (equal
    //    holdings at B = n; more at 2 MiB)
    push(
        "counting allocator, before the fixes",
        "dust/spend",
        dust_spend(),
        13,
        2,
        16,
        Host::Native,
        Meter::Allocator,
        ProverEra::PreFix,
        5.4,
        0.0,
    );
    push(
        "counting allocator, before the fixes",
        "dust/spend",
        dust_spend(),
        13,
        64,
        16,
        Host::Native,
        Meter::Allocator,
        ProverEra::Current,
        16.6,
        0.0,
    );
    push(
        "counting allocator, before the fixes",
        "zswap/output",
        zswap_spend(),
        14,
        2,
        16,
        Host::Native,
        Meter::Allocator,
        ProverEra::PreFix,
        6.6,
        0.0,
    );
    push(
        "counting allocator, before the fixes",
        "zswap/output",
        zswap_spend(),
        14,
        1024,
        16,
        Host::Native,
        Meter::Allocator,
        ProverEra::Current,
        47.2,
        0.0,
    );
    push(
        "counting allocator, before the fixes",
        "zswap/spend",
        zswap_spend(),
        15,
        2,
        16,
        Host::Native,
        Meter::Allocator,
        ProverEra::PreFix,
        11.2,
        0.0,
    );
    push(
        "counting allocator, before the fixes",
        "zswap/spend",
        zswap_spend(),
        15,
        64,
        16,
        Host::Native,
        Meter::Allocator,
        ProverEra::Current,
        25.2,
        0.0,
    );
    push(
        "counting allocator, before the fixes",
        "zswap/spend",
        zswap_spend(),
        15,
        1024,
        16,
        Host::Native,
        Meter::Allocator,
        ProverEra::Current,
        86.2,
        0.0,
    );
    // -- Linux cgroup v2 (Docker, 8 threads), VmHWM, prover before the fixes
    //    — the k=15 and k=18 cells hold what the current prover holds
    //    (B = n, M = n); the k=20 cell held the earlier commit_cols.
    let c = "cgroup, before the fixes";
    push(
        c,
        "zswap/spend",
        zswap_spend(),
        15,
        768,
        8,
        Host::Native,
        Meter::Process,
        ProverEra::Current,
        88.6,
        0.0,
    );
    push(
        c,
        "zswap/spend",
        zswap_spend(),
        15,
        64,
        8,
        Host::Native,
        Meter::Process,
        ProverEra::Current,
        31.4,
        0.0,
    );
    push(
        c,
        "proxy",
        proxy(),
        18,
        256,
        8,
        Host::Native,
        Meter::Process,
        ProverEra::Current,
        167.7,
        sha_state(18),
    );
    push(
        c,
        "proxy",
        proxy(),
        20,
        512,
        8,
        Host::Native,
        Meter::Process,
        ProverEra::PreFix,
        605.8,
        sha_state(20),
    );
    // -- the browser, Node 24, k=15 proxy, peak live and linear
    //    memory; 96 and 256 MiB are the current prover's holdings, 2 MiB the
    //    earlier prover's.
    let w = "k-sweep --paged, Node 24";
    for (t, b, live, linear, prover_era) in [
        (1, 256, 70.1, 73.5, ProverEra::Current),
        (1, 96, 36.1, 37.7, ProverEra::Current),
        (1, 2, 9.6, 12.2, ProverEra::PreFix),
        (4, 256, 76.9, 78.4, ProverEra::Current),
        (4, 96, 43.4, 44.9, ProverEra::Current),
        (4, 2, 15.6, 18.3, ProverEra::PreFix),
    ] {
        push(
            w,
            "proxy",
            proxy(),
            15,
            b,
            t,
            Host::Wasm,
            Meter::Allocator,
            prover_era,
            live,
            sha_state(15),
        );
        push(
            w,
            "proxy",
            proxy(),
            15,
            b,
            t,
            Host::Wasm,
            Meter::Process,
            prover_era,
            linear,
            sha_state(15),
        );
    }
    // -- The disk-only sweep: native phys_footprint, four-step prover, 16 threads,
    //    the max of 3 fresh processes to k=22 and single runs above
    let t1 = "disk-only sweep";
    for (b, m) in [(64, 26.5), (256, 26.7), (1024, 26.6)] {
        push(
            t1,
            "dust/spend",
            dust_spend(),
            13,
            b,
            16,
            Host::Native,
            Meter::Process,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(64, 35.9), (256, 58.8), (1024, 58.9)] {
        push(
            t1,
            "zswap/output",
            zswap_spend(),
            14,
            b,
            16,
            Host::Native,
            Meter::Process,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    for (b, m) in [(64, 38.1), (256, 99.3), (1024, 98.9)] {
        push(
            t1,
            "zswap/spend",
            zswap_spend(),
            15,
            b,
            16,
            Host::Native,
            Meter::Process,
            ProverEra::Current,
            m,
            0.0,
        );
    }
    // The 1 GiB rows from k=22 up (940–942 MiB, the same peak at every k:
    // the multi-open's stack at block 2^22) are the prover before the
    // multi-open fix; the fixed prover's k=22 rows at 1 GiB are the "fixed-prover series,
    // native" source below.
    for (k, b, m) in [
        (18, 64, 95.7),
        (18, 256, 187.0),
        (18, 1024, 301.7),
        (19, 1024, 324.6),
        (20, 64, 96.2),
        (20, 256, 300.5),
        (20, 1024, 533.8),
        (21, 256, 300.8),
        (21, 1024, 589.5),
        (22, 256, 301.3),
        (22, 1024, 940.5),
        (23, 256, 301.3),
        (23, 1024, 940.1),
        (24, 256, 302.1),
        (24, 1024, 941.5),
        (25, 256, 530.9),
        (25, 1024, 941.7),
    ] {
        let prover_era = if b == 1024 && k >= 22 {
            ProverEra::Earlier
        } else {
            ProverEra::Current
        };
        push(
            t1,
            "proxy",
            proxy(),
            k,
            b,
            16,
            Host::Native,
            Meter::Process,
            prover_era,
            m,
            sha_state(k),
        );
    }
    // -- The cgroup run: Linux cgroup v2 (Docker, 8 threads), VmHWM, every
    //    run completed under its maximum memory (512 MiB at k=18, 1 GiB above)
    let t2 = "cgroup run";
    for (k, b, m) in [
        (18, 256, 154.6),
        (20, 512, 364.6),
        (21, 512, 514.3),
        (22, 512, 511.8),
        (23, 512, 514.5),
        (24, 512, 519.4),
        (25, 512, 533.8),
    ] {
        push(
            t2,
            "proxy",
            proxy(),
            k,
            b,
            8,
            Host::Native,
            Meter::Process,
            ProverEra::Current,
            m,
            sha_state(k),
        );
    }
    // -- The Node sweep: Node 24, pnp_wasm_threads on 4 threads under
    //    pagedMaxPages(budget, 4); dlmalloc's peak live and the linear
    //    memory, the max of 3 fresh processes to k=19 (identical to 0.1 MiB)
    // The rows from k=20 up whose peak was the multi-open's stack (k=20 at
    // 256 MiB, k=21..25 at 1 GiB — the same 866–868 MiB live at every k
    // from 22, the stack at block 2^22) are the prover before the multi-open fix: the
    // fixed prover was not re-run in Node at these k (k=24 is an hour a run);
    // its k=15 and k=18 rows on the rebuilt module are the "fixed-prover series,
    // Node" source below.
    let t3 = "Node sweep";
    for (k, b, t, live, linear) in [
        (13, 1024, 4, 25.7, 27.5),
        (14, 1024, 4, 43.4, 45.1),
        (15, 1024, 4, 78.9, 80.5),
        (15, 1024, 1, 71.6, 73.8),
        (16, 1024, 4, 147.9, 149.6),
        (17, 1024, 4, 286.2, 289.6),
        (18, 1024, 4, 296.2, 299.8),
        (19, 1024, 4, 316.2, 321.9),
        (20, 1024, 4, 521.6, 531.7),
        (20, 256, 4, 274.2, 280.6),
        (21, 1024, 4, 585.9, 657.2),
        (22, 1024, 4, 866.4, 915.0),
        (23, 1024, 4, 866.7, 933.1),
        (24, 1024, 4, 867.3, 937.8),
        (25, 1024, 4, 868.4, 933.2),
    ] {
        let prover_era = if (k == 20 && b == 256) || (b == 1024 && k >= 21) {
            ProverEra::Earlier
        } else {
            ProverEra::Current
        };
        push(
            t3,
            "proxy",
            proxy(),
            k,
            b,
            t,
            Host::Wasm,
            Meter::Allocator,
            prover_era,
            live,
            sha_state(k),
        );
        push(
            t3,
            "proxy",
            proxy(),
            k,
            b,
            t,
            Host::Wasm,
            Meter::Process,
            prover_era,
            linear,
            sha_state(k),
        );
    }
    // -- The extension run: the Chrome extension, 4 threads, the paged proof
    //    alone in the instance under pagedMaxPages(budget, 4)
    //    The extension's instance also holds the GPU bridge (`gpuInstall`):
    //    a base-table cache of `executionProfile.baseCacheBytes` = 6 MiB plus
    //    its staging — measured against Node's figures for the same key and
    //    budget as +6.0 MiB at k=15 and +16.0 MiB at k=20; 16 MiB is the
    //    host's memory budget here, as the SHA state is the circuit's.
    let t4 = "extension run";
    let gpu_bridge = 16.0;
    // k=20 at 256 MiB and k=22 at 512 MiB: the multi-open's stack, the
    // prover before the multi-open fix (not re-run in Chrome here).
    for (k, b, live, linear) in [
        (15, 256, 84.9, 87.7),
        (18, 256, 144.3, 148.6),
        (20, 256, 290.2, 302.5),
        (22, 512, 546.4, 582.1),
    ] {
        let prover_era = if k >= 20 {
            ProverEra::Earlier
        } else {
            ProverEra::Current
        };
        push(
            t4,
            "proxy",
            proxy(),
            k,
            b,
            4,
            Host::Wasm,
            Meter::Allocator,
            prover_era,
            live,
            sha_state(k) + gpu_bridge,
        );
        push(
            t4,
            "proxy",
            proxy(),
            k,
            b,
            4,
            Host::Wasm,
            Meter::Process,
            prover_era,
            linear,
            sha_state(k) + gpu_bridge,
        );
    }
    // -- The auto-split series: the fastest path natively — the self-check's paged auto run at a
    //    total budget T, the total T split by `Budget::split` into the prover's budget (the
    //    `budget_mib` here) and a RAM tier under the scratch
    //    (`TieredBlob<FileBlob>`); phys_footprint, 16 threads, the max of 3
    //    fresh processes. The tier column
    //    is what the tier held at the peak: the scratch high-water where the
    //    tier covers it, the tier's cap where it does not. CPU backends only —
    //    the Metal backends hold the device's buffers beside the split
    //    (+480 MiB at k=18) and the model has no term for them.
    let z1 = "auto-split series, auto";
    let mut tiered = |key, shape: Shape, k, resident_budget_mib, measured_mib, tier_mib, extra| {
        v.push(Point {
            source: z1,
            key,
            shape,
            k,
            budget_mib: resident_budget_mib,
            threads: 16,
            host: Host::Native,
            meter: Meter::Process,
            prover_era: ProverEra::Current,
            measured_mib,
            synthesis_extra_mib: extra,
            tier_mib,
        });
    };
    // deployed keys: the tier is the whole scratch (16.2 / 50.5 / 101.0 MiB)
    tiered("dust/spend", dust_spend(), 13, 1004, 42.4, 16.2, 0.0);
    tiered("dust/spend", dust_spend(), 13, 4076, 42.7, 16.2, 0.0);
    tiered("zswap/output", zswap_spend(), 14, 969, 109.0, 50.5, 0.0);
    tiered("zswap/output", zswap_spend(), 14, 4041, 109.1, 50.5, 0.0);
    tiered("zswap/spend", zswap_spend(), 15, 914, 200.0, 101.0, 0.0);
    tiered("zswap/spend", zswap_spend(), 15, 3986, 200.1, 101.0, 0.0);
    // the proxy: 1 GiB and 4 GiB totals
    tiered("proxy", proxy(), 18, 232, 899.5, 712.0, sha_state(18));
    tiered("proxy", proxy(), 18, 3304, 1282.5, 712.0, sha_state(18));
    tiered("proxy", proxy(), 20, 880, 799.2, 372.0, sha_state(20));
    tiered("proxy", proxy(), 20, 928, 3276.6, 2848.0, sha_state(20));
    tiered("proxy", proxy(), 22, 640, 833.1, 276.0, sha_state(22));
    tiered("proxy", proxy(), 22, 2560, 4064.5, 2676.0, sha_state(22));
    // -- The Node auto-split series: the same in Node 24 (paged auto prove, 1299 MiB maximum memory, 4
    //    threads): the total (1 024 MiB) split by `pnpw_budget_split`, the tier in
    //    linear memory (`TieredBlob` over the host blob) and the key index
    //    copied into memory when the spare holds it (`pnpw_key_to_ram`, one
    //    exact-size allocation: 21 → 328 MiB at k=13..17, on disk from k=18).
    //    dlmalloc's peak live over the proof, 4 threads, identical to 0.1 MiB
    //    across the 3 processes at k ≤ 18. The `tier_mib` term here is the
    //    tier held PLUS the index copy — both are holdings the split placed
    //    in memory beside the prover. The linear memory is printed, not
    //    asserted: with 684 MiB of tier + index at k=17 dlmalloc's slack
    //    over live bytes is 16 MiB where the wasm calibration's `linear −
    //    live` constant is 3 — a prover-sized constant, not a tier-sized one.
    let z3 = "Node auto-split series";
    let mut node = |k, resident_budget_mib, live, tier_plus_index| {
        v.push(Point {
            source: z3,
            key: "proxy",
            shape: proxy(),
            k,
            budget_mib: resident_budget_mib,
            threads: 4,
            host: Host::Wasm,
            meter: Meter::Allocator,
            prover_era: ProverEra::Current,
            measured_mib: live,
            synthesis_extra_mib: sha_state(k),
            tier_mib: tier_plus_index,
        });
    };
    node(13, 999, 69.2, 22.2 + 20.5);
    node(14, 974, 129.4, 44.5 + 41.0);
    node(15, 925, 249.9, 89.0 + 82.0);
    node(16, 826, 489.9, 178.0 + 164.0);
    node(17, 628, 836.2, 356.0 + 328.0);
    node(18, 232, 825.2, 712.0);
    node(19, 440, 915.0, 721.8);
    node(20, 880, 876.0, 449.8);
    // -- The fixed-prover series: the gaps closed, the same rig on the fixed prover with the
    //    re-derived product terms — the self-check's paged run (auto or
    //    disk-only) at a total budget T, phys_footprint, 16 threads, the max
    //    of 3 fresh processes, the machine alone (load 13–25: the runs' own
    //    16 threads and a desktop VM). The k=22 rows
    //    are the ones the disk-only sweep's 940 MiB rows above stood in for: at block n
    //    the prover holds 717 MiB (disk-only, no tier), 971 with the split's
    //    372 MiB tier, and the split hands it block n on a 1 GiB total.
    let fin = "fixed-prover series, native";
    v.push(Point {
        source: fin,
        key: "proxy",
        shape: proxy(),
        k: 22,
        budget_mib: 1024,
        threads: 16,
        host: Host::Native,
        meter: Meter::Process,
        prover_era: ProverEra::Current,
        measured_mib: 717.4,
        synthesis_extra_mib: sha_state(22),
        tier_mib: 0.0,
    });
    let mut fin_tiered = |k, resident_budget_mib, measured_mib, tier_mib| {
        v.push(Point {
            source: fin,
            key: "proxy",
            shape: proxy(),
            k,
            budget_mib: resident_budget_mib,
            threads: 16,
            host: Host::Native,
            meter: Meter::Process,
            prover_era: ProverEra::Current,
            measured_mib,
            synthesis_extra_mib: sha_state(k),
            tier_mib,
        });
    };
    fin_tiered(22, 1024, 971.4, 372.0);
    fin_tiered(22, 2560, 4064.5, 2676.0);
    fin_tiered(20, 880, 798.6, 372.0);
    // -- The fixed-prover series, Node: Node 24 on the modules rebuilt from this tree (paged auto
    //    prove, 4 threads, the same maximum memory as the Node auto-split series), dlmalloc's peak live, the max of 3 fresh
    //    processes (identical to 0.1 MiB); the key written by `real_key`
    //    (seed 7, its own SRS), the digests equal to the native proofs of
    //    the same key. `tier_mib` is the tier held plus the index copy where
    //    the spare held it (k=15: 89 + 82; k=18: the index stays on disk).
    let fnode = "fixed-prover series, Node";
    let mut fin_node = |k, resident_budget_mib, live, tier_plus_index| {
        v.push(Point {
            source: fnode,
            key: "proxy",
            shape: proxy(),
            k,
            budget_mib: resident_budget_mib,
            threads: 4,
            host: Host::Wasm,
            meter: Meter::Allocator,
            prover_era: ProverEra::Current,
            measured_mib: live,
            synthesis_extra_mib: sha_state(k),
            tier_mib: tier_plus_index,
        });
    };
    fin_node(15, 917, 249.9, 89.0 + 82.0);
    fin_node(18, 220, 809.2, 712.0);
    v
}

#[test]
fn the_floor_bounds_every_measured_peak_with_a_stated_margin() {
    let mut rows = Vec::new();
    let mut failures = Vec::new();
    let mut tightest: Option<(f64, String)> = None;
    for p in points() {
        let cal = match p.host {
            Host::Native => Calibration::native(),
            Host::Wasm => Calibration::wasm(),
        };
        let f = PagedForecast::new(&p.shape, p.k, p.budget_mib << 20, p.threads, &cal);
        let bound = match p.meter {
            Meter::Allocator => f.floor.total as f64 / MIB,
            Meter::Process => f.floor.process_total as f64 / MIB,
        } + p.synthesis_extra_mib
            + p.tier_mib;
        // The margin is the MODEL's: on a tiered row the tier is a known
        // quantity on both sides (what the store held, not what the floor
        // predicted), so the ratio is taken on the prover's part — otherwise
        // 342 MiB of tier and index beside a 148 MiB resident budget reads as 0.995
        // where the floor's own margin is the same 2.4 MiB it is at 0.984.
        let ratio = (p.measured_mib - p.tier_mib) / (bound - p.tier_mib);
        assert!(
            p.measured_mib <= bound || ratio > 1.0,
            "a tiered row over its bound must show as SHORT"
        );
        let verdict = match p.prover_era {
            ProverEra::Current if ratio <= 1.0 => "bound",
            ProverEra::Current => "SHORT",
            ProverEra::PreFix if ratio <= 1.0 => "bound (pre-fix)",
            ProverEra::PreFix => "pre-fix prover, not asserted",
            ProverEra::Earlier if ratio <= 1.0 => "bound (pre-multi-open fix)",
            ProverEra::Earlier => "before the multi-open fix, not asserted",
        };
        rows.push(format!(
            "| {} | {} | {} | {}{} | {} | {:?} | {:?} | {:.1} | {:.1} ({}{}) | {:.2} | {} |",
            p.source,
            p.key,
            p.k,
            p.budget_mib,
            if p.tier_mib > 0.0 {
                format!(" + tier {:.0}", p.tier_mib)
            } else {
                String::new()
            },
            p.threads,
            p.host,
            p.meter,
            p.measured_mib,
            bound,
            f.floor.largest_phase,
            if p.tier_mib > 0.0 { " + tier" } else { "" },
            ratio,
            verdict
        ));
        if p.prover_era == ProverEra::Current {
            if ratio > 1.0 {
                failures.push(format!(
                    "{} {} k={} at {} MiB / {} threads ({:?}): {:.1} MiB measured, {:.1} modelled",
                    p.source, p.key, p.k, p.budget_mib, p.threads, p.meter, p.measured_mib, bound
                ));
            }
            if tightest.as_ref().is_none_or(|t| ratio > t.0) {
                tightest = Some((
                    ratio,
                    format!(
                        "{} {} k={} at {} MiB ({:?})",
                        p.source, p.key, p.k, p.budget_mib, p.meter
                    ),
                ));
            }
        }
    }
    eprintln!("| source | key | k | budget MiB | threads | host | meter | measured MiB | model MiB (largest phase) | measured/model (the prover's part on a tiered row) | |");
    eprintln!("|---|---|---|---:|---:|---|---|---:|---:|---:|---|");
    for r in &rows {
        eprintln!("{r}");
    }
    let (ratio, which) = tightest.expect("points");
    eprintln!("tightest bound on the current prover: {ratio:.3} at {which}");
    assert!(
        failures.is_empty(),
        "the floor is short:\n{}",
        failures.join("\n")
    );
    // The tightest point is bounded with at least 1 % to spare — it was
    // 0.959 on the first points; the browser at k=17 (the Node sweep, 286.2 MiB live
    // against 290.6 modelled) sits at 0.985, the 4 MiB fixed term being
    // 1.4 % of the numerator's window there.
    assert!(ratio <= 0.99, "{ratio} at {which}");
}

/// The walls the time model is fitted to, and the residual at each — the
/// machine's load was 8–20 on the native points (concurrent builds) and
/// 15–25 on the browser's, so ±35 % is what the fit can claim.
#[test]
fn the_time_model_reproduces_the_measured_walls_within_the_stated_residual() {
    struct Wall {
        source: &'static str,
        key: &'static str,
        shape: Shape,
        k: u32,
        budget_mib: u64,
        threads: u32,
        host: Host,
        /// Measured wall, seconds: (min, max) over the runs.
        secs: (f64, f64),
        /// Whether the fit is held to this row (a row taken on a machine at
        /// load 24–38 is printed for the record, not asserted).
        asserted: bool,
    }
    let walls = [
        Wall {
            source: "self-check, first paged prover, load 8",
            key: "dust/spend",
            shape: dust_spend(),
            k: 13,
            budget_mib: 64,
            threads: 16,
            host: Host::Native,
            secs: (0.385, 0.406),
            asserted: true,
        },
        Wall {
            source: "self-check, first paged prover, load 9",
            key: "zswap/output",
            shape: zswap_spend(),
            k: 14,
            budget_mib: 64,
            threads: 16,
            host: Host::Native,
            secs: (0.998, 1.196),
            asserted: true,
        },
        Wall {
            source: "self-check, first paged prover, load 12–16",
            key: "zswap/spend",
            shape: zswap_spend(),
            k: 15,
            budget_mib: 256,
            threads: 16,
            host: Host::Native,
            secs: (1.617, 2.397),
            asserted: true,
        },
        Wall {
            source: "paged_peak, first paged prover, load 10–11",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 256,
            threads: 16,
            host: Host::Native,
            secs: (6.5, 7.5),
            asserted: true,
        },
        Wall {
            source: "paged_peak, first paged prover, load 12–19",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 512,
            threads: 16,
            host: Host::Native,
            secs: (33.9, 38.7),
            asserted: true,
        },
        Wall {
            source: "paged_peak, first paged prover, load 12–19",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 64,
            threads: 16,
            host: Host::Native,
            secs: (34.6, 56.8),
            asserted: true,
        },
        Wall {
            source: "self-check, first paged prover, load 24–56",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 256,
            threads: 16,
            host: Host::Native,
            secs: (16.0, 22.1),
            asserted: false,
        },
        Wall {
            source: "self-check, before the fixes, load 31–37",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 256,
            threads: 16,
            host: Host::Native,
            secs: (26.2, 29.9),
            asserted: false,
        },
        Wall {
            source: "self-check, before the fixes, load 11–12",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 512,
            threads: 16,
            host: Host::Native,
            secs: (35.3, 45.0),
            asserted: true,
        },
        Wall {
            source: "k-sweep --paged, Node 24, load 15–25",
            key: "proxy",
            shape: proxy(),
            k: 15,
            budget_mib: 256,
            threads: 1,
            host: Host::Wasm,
            secs: (25.0, 35.7),
            asserted: true,
        },
        Wall {
            source: "k-sweep --paged, Node 24, load 15–25",
            key: "proxy",
            shape: proxy(),
            k: 15,
            budget_mib: 96,
            threads: 1,
            host: Host::Wasm,
            secs: (24.1, 25.2),
            asserted: true,
        },
        Wall {
            source: "k-sweep --paged, Node 24, load 15–25",
            key: "proxy",
            shape: proxy(),
            k: 15,
            budget_mib: 256,
            threads: 4,
            host: Host::Wasm,
            secs: (7.0, 8.6),
            asserted: true,
        },
        Wall {
            source: "k-sweep --paged, Node 24, load 15–25",
            key: "proxy",
            shape: proxy(),
            k: 15,
            budget_mib: 96,
            threads: 4,
            host: Host::Wasm,
            secs: (7.2, 7.7),
            asserted: true,
        },
        // The four-step prover on a quiet machine (load 4–19 from a desktop
        // session): the disk-only sweep, 16 threads, min–max of 3 fresh processes to
        // k=22, single runs above.
        Wall {
            source: "disk-only sweep, load 10–16",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (6.78, 6.89),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 12–14",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (25.40, 26.09),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 10–14",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 256,
            threads: 16,
            host: Host::Native,
            secs: (28.95, 30.19),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 18–22",
            key: "proxy",
            shape: proxy(),
            k: 21,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (54.71, 55.55),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 11–14",
            key: "proxy",
            shape: proxy(),
            k: 21,
            budget_mib: 256,
            threads: 16,
            host: Host::Native,
            secs: (78.23, 81.38),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 13–17",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (118.51, 122.54),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 15–19",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 256,
            threads: 16,
            host: Host::Native,
            secs: (133.80, 137.40),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 13",
            key: "proxy",
            shape: proxy(),
            k: 23,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (322.0, 331.6),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 12",
            key: "proxy",
            shape: proxy(),
            k: 23,
            budget_mib: 256,
            threads: 16,
            host: Host::Native,
            secs: (313.1, 313.1),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 12–19",
            key: "proxy",
            shape: proxy(),
            k: 24,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (580.1, 618.0),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 11",
            key: "proxy",
            shape: proxy(),
            k: 24,
            budget_mib: 256,
            threads: 16,
            host: Host::Native,
            secs: (664.9, 664.9),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 14",
            key: "proxy",
            shape: proxy(),
            k: 25,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (1216.3, 1216.3),
            asserted: true,
        },
        Wall {
            source: "disk-only sweep, load 17",
            key: "proxy",
            shape: proxy(),
            k: 25,
            budget_mib: 256,
            threads: 16,
            host: Host::Native,
            secs: (1358.0, 1358.0),
            asserted: true,
        },
        // The Node sweep: Node 24, 4 wasm threads, 1 GiB, the bigkeys (min–max of 3 to k=19).
        Wall {
            source: "Node sweep, load 5",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 1024,
            threads: 4,
            host: Host::Wasm,
            secs: (50.6, 51.4),
            asserted: true,
        },
        Wall {
            source: "Node sweep, load 5–6",
            key: "proxy",
            shape: proxy(),
            k: 19,
            budget_mib: 1024,
            threads: 4,
            host: Host::Wasm,
            secs: (98.7, 99.5),
            asserted: true,
        },
        Wall {
            source: "Node sweep, load 6",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 1024,
            threads: 4,
            host: Host::Wasm,
            secs: (198.2, 198.2),
            asserted: true,
        },
        Wall {
            source: "Node sweep, load 6",
            key: "proxy",
            shape: proxy(),
            k: 21,
            budget_mib: 1024,
            threads: 4,
            host: Host::Wasm,
            secs: (419.7, 419.7),
            asserted: true,
        },
        Wall {
            source: "Node sweep, load 3",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 1024,
            threads: 4,
            host: Host::Wasm,
            secs: (873.5, 873.5),
            asserted: true,
        },
        Wall {
            source: "Node sweep, load 5",
            key: "proxy",
            shape: proxy(),
            k: 23,
            budget_mib: 1024,
            threads: 4,
            host: Host::Wasm,
            secs: (1989.7, 1989.7),
            asserted: true,
        },
        Wall {
            source: "Node sweep, load 5",
            key: "proxy",
            shape: proxy(),
            k: 24,
            budget_mib: 1024,
            threads: 4,
            host: Host::Wasm,
            secs: (3770.2, 3770.2),
            asserted: true,
        },
        Wall {
            source: "Node sweep, load 4–5",
            key: "proxy",
            shape: proxy(),
            k: 25,
            budget_mib: 1024,
            threads: 4,
            host: Host::Wasm,
            secs: (7740.8, 7740.8),
            asserted: true,
        },
        // The auto-split series: the auto split natively, 16 threads, the machine alone (load
        // 7–17: the runs themselves), min–max of 3 fresh processes.
        // `budget_mib` is the split's BODY budget; the tier is I/O the model
        // prices at the machine's rate and the tier makes free,
        // which at 11 GB/s is nothing the fit can see. The same tree's
        // disk-only rows sit beside them (the same walls within 3 %).
        Wall {
            source: "auto-split series, auto (1 GiB total, tier 792)",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 232,
            threads: 16,
            host: Host::Native,
            secs: (6.54, 6.63),
            asserted: true,
        },
        Wall {
            source: "auto-split series, auto (4 GiB total, tier 792)",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 3304,
            threads: 16,
            host: Host::Native,
            secs: (6.47, 6.52),
            asserted: true,
        },
        Wall {
            source: "auto-split series, disk-only",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (6.66, 6.87),
            asserted: true,
        },
        Wall {
            source: "auto-split series, auto (1 GiB total, tier 372)",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 880,
            threads: 16,
            host: Host::Native,
            secs: (24.30, 24.66),
            asserted: true,
        },
        Wall {
            source: "auto-split series, auto (4 GiB total, tier 3168)",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 928,
            threads: 16,
            host: Host::Native,
            secs: (23.27, 23.66),
            asserted: true,
        },
        Wall {
            source: "auto-split series, disk-only",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (24.82, 25.01),
            asserted: true,
        },
        Wall {
            source: "auto-split series, disk-only",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 96,
            threads: 16,
            host: Host::Native,
            secs: (36.79, 37.37),
            asserted: true,
        },
        // k=22 on a 1 GiB total: the split's prover is 640 MiB (block 2^21, the
        // model's floor at 2^22 being 1 068 MiB), N_b = 2 on the transform
        // path — the wall the model must reproduce is the
        // half-n block's, 1.31× the 1 GiB disk-only prover's (block n).
        Wall {
            source: "auto-split series, auto (1 GiB total, tier 276, block 2^21)",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 640,
            threads: 16,
            host: Host::Native,
            secs: (146.50, 147.14),
            asserted: true,
        },
        Wall {
            source: "auto-split series, auto (4 GiB total, tier 2676)",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 2560,
            threads: 16,
            host: Host::Native,
            secs: (108.24, 109.80),
            asserted: true,
        },
        Wall {
            source: "auto-split series, disk-only",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (111.04, 114.45),
            asserted: true,
        },
        // The Metal backends (`--gpu`, the sorted backend windowed for n, the
        // bucket-keeping stream): printed, not asserted — the model has no
        // GPU term (`msm_share_of_compute` is unmeasured), and these are the
        // walls it would need one for: 0.77–0.87× of the CPU backends.
        Wall {
            source: "auto-split series, auto + Metal (1 GiB total)",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 232,
            threads: 16,
            host: Host::Native,
            secs: (5.12, 5.30),
            asserted: false,
        },
        Wall {
            source: "auto-split series, auto + Metal (4 GiB total)",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 928,
            threads: 16,
            host: Host::Native,
            secs: (19.07, 19.24),
            asserted: false,
        },
        Wall {
            source: "auto-split series, auto + Metal (4 GiB total)",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 2560,
            threads: 16,
            host: Host::Native,
            secs: (103.32, 115.09),
            asserted: false,
        },
        Wall {
            source: "auto-split series, disk-only + Metal",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 96,
            threads: 16,
            host: Host::Native,
            secs: (34.08, 34.34),
            asserted: false,
        },
        // The Node auto-split series: Node 24, 4 wasm threads, the auto split under the Node sweep's maximum memory —
        // the walls are the sweep's to within 3 % (the browser was never I/O-bound
        // here); `budget_mib` is the split's resident budget.
        Wall {
            source: "Node auto-split series, load 7",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 232,
            threads: 4,
            host: Host::Wasm,
            secs: (50.77, 51.25),
            asserted: true,
        },
        Wall {
            source: "Node auto-split series, load 7",
            key: "proxy",
            shape: proxy(),
            k: 19,
            budget_mib: 440,
            threads: 4,
            host: Host::Wasm,
            secs: (102.06, 102.06),
            asserted: true,
        },
        Wall {
            source: "Node auto-split series, load 8",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 880,
            threads: 4,
            host: Host::Wasm,
            secs: (199.22, 199.22),
            asserted: true,
        },
        // The fixed-prover series: the same backends on the fixed prover — the split now hands k=22 block n on a 1 GiB total and
        // the auto wall is the disk-only one's (1.00× against 1.31×).
        Wall {
            source: "fixed-prover series, disk-only, load 14–25",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (114.38, 117.20),
            asserted: true,
        },
        Wall {
            source: "fixed-prover series, auto (1 GiB total, tier 372, block n), load 13–21",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 1024,
            threads: 16,
            host: Host::Native,
            secs: (114.09, 114.96),
            asserted: true,
        },
        Wall {
            source: "fixed-prover series, auto (4 GiB total, tier 2676), load 20–26",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 2560,
            threads: 16,
            host: Host::Native,
            secs: (109.78, 114.59),
            asserted: true,
        },
        Wall {
            source: "fixed-prover series, auto (1 GiB total, tier 372), load 12–14",
            key: "proxy",
            shape: proxy(),
            k: 20,
            budget_mib: 880,
            threads: 16,
            host: Host::Native,
            secs: (24.85, 25.10),
            asserted: true,
        },
        Wall {
            source: "fixed-prover series, Node auto, load 2–3",
            key: "proxy",
            shape: proxy(),
            k: 15,
            budget_mib: 917,
            threads: 4,
            host: Host::Wasm,
            secs: (6.53, 6.59),
            asserted: true,
        },
        Wall {
            source: "fixed-prover series, Node auto, load 3–6",
            key: "proxy",
            shape: proxy(),
            k: 18,
            budget_mib: 220,
            threads: 4,
            host: Host::Wasm,
            secs: (50.31, 50.62),
            asserted: true,
        },
        // The cgroup run: the Docker VM (8 of 16 vCPU, virtiofs, a 1 GiB cgroup): printed,
        // not asserted — the machine's constants are not the VM's.
        Wall {
            source: "cgroup run (VM)",
            key: "proxy",
            shape: proxy(),
            k: 22,
            budget_mib: 512,
            threads: 8,
            host: Host::Native,
            secs: (324.2, 324.2),
            asserted: false,
        },
        Wall {
            source: "cgroup run (VM)",
            key: "proxy",
            shape: proxy(),
            k: 25,
            budget_mib: 512,
            threads: 8,
            host: Host::Native,
            secs: (2666.8, 2666.8),
            asserted: false,
        },
    ];
    eprintln!("| source | key | k | budget MiB | threads | measured s (min–max) | model s (compute + I/O + MSM penalty + SRS decode) | model/min | model/max |");
    eprintln!("|---|---|---|---:|---:|---|---|---:|---:|");
    let mut worst: f64 = 1.0;
    let mut failures = Vec::new();
    for w in &walls {
        let cal = match w.host {
            Host::Native => Calibration::native(),
            Host::Wasm => Calibration::wasm(),
        };
        // The measuring machine's I/O rate, measured:
        // 11 GB/s natively (the NVMe behind 64 GiB of page cache — the wall
        // left over the compute line against the store's bytes at k=23..25),
        // 2.1 GB/s for the wasm module over a Node file store (k=22..24).
        // The phone-flash assumption in `Calibration::native()` stays what
        // it is; `on_this_box()` is the measuring machine.
        let cal = cal.on_this_box();
        let f = PagedForecast::new(&w.shape, w.k, w.budget_mib << 20, w.threads, &cal);
        let model = f.time.total_ms / 1000.0;
        let (lo, hi) = w.secs;
        eprintln!(
            "| {} | {} | {} | {} | {} | {:.1}–{:.1} | {:.1} ({:.1} + {:.1} + {:.1} + {:.1}) | {:.2} | {:.2} |",
            w.source,
            w.key,
            w.k,
            w.budget_mib,
            w.threads,
            lo,
            hi,
            model,
            f.time.compute_ms / 1000.0,
            f.time.io_ms / 1000.0,
            f.time.msm_penalty_ms / 1000.0,
            f.time.srs_decode_ms / 1000.0,
            model / lo,
            model / hi
        );
        // The model lands inside −40..+50 % of the measured range's nearer
        // end on the measuring machine: the fit's stated residual (the k=18 proxy runs
        // 30 % under the line the other four points sit on).
        let nearest = if model < lo {
            model / lo
        } else if model > hi {
            model / hi
        } else {
            1.0
        };
        if w.asserted {
            worst = worst.max((nearest - 1.0).abs() + 1.0);
            if !(0.6..=1.5).contains(&nearest) {
                failures.push(format!(
                    "{} {} k={}: model {model:.1} s against {lo:.1}–{hi:.1}",
                    w.source, w.key, w.k
                ));
            }
        }
    }
    eprintln!("worst residual: {:.0} %", (worst - 1.0) * 100.0);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
