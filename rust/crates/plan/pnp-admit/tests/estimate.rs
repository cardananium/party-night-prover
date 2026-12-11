//! The estimate's band against every wall measured so far: every row of
//! `tests/calibration.rs`'s walls and every paged row of the measurement
//! tables (the disk-only sweep, the Node sweep, the auto-split series and the
//! later k=22, k=25, k=20 control, sealed-against-plain and Node auto
//! series), pasted as data with its source
//! label, and the assertion is `wall_ms_lo ≤ measured ≤ wall_ms_hi` for the
//! row's host and backend.
//!
//! The model is the estimate's (`PagedEstimate::pinned` at the row's prover
//! budget and tier, `on_this_box()`: the rows were taken on one laptop, at
//! its I/O rate), the band `estimate::band(host, backend)`'s. The test also
//! recomputes the band from the rows — the least and the largest
//! `measured / model` per class, rounded outward to the percent — and holds
//! the constants in `estimate.rs` equal to it: a row that lands outside is
//! printed with the class it would widen, and the assertion names it.
//!
//! What is asserted and what is printed, and why:
//!
//! * a row `calibration.rs` does not assert stays unasserted here for the
//!   same reason it gives (a machine at load 24–56, the Docker VM whose
//!   constants are not the machine's) — the band is the calibration's residual,
//!   not a wider one;
//! * the resident-prover rows of the disk-only sweep and the auto-split series
//!   are not rows of the paged model and are left out;
//! * the sealed backends of the sealed-against-plain series are asserted through
//!   the estimate's `sealed` term (the disk half at `SEALED_IO_BYTES_PER_S`);
//!   the plain backends through the plain model;
//! * a measured range is asserted at its nearer end, as `calibration.rs`
//!   does: `lo ≤ max(measured)` and `min(measured) ≤ hi`.

use pnp_admit::estimate::{band, Backend, PagedEstimate, Regime};
use pnp_admit::paged::{Calibration, Host};
use pnp_admit::{Arch, Shape};

const MIB: u64 = 1 << 20;

struct Row {
    /// Where the number came from: the measurement series and the row's place
    /// in it, or `calibration walls #<n>`.
    source: &'static str,
    /// What the table calls the backend.
    backend_name: &'static str,
    key: &'static str,
    shape: Shape,
    k: u32,
    /// The BODY's budget, MiB (the split's on an auto row; the budget on a
    /// disk-only one).
    budget_mib: u64,
    /// The RAM tier the row ran with, MiB; 0 on a disk-only or file-backed
    /// row.
    tier_mib: u64,
    threads: u32,
    host: Host,
    backend: Backend,
    /// Whether the scratch past the tier was sealed (pnp-ffi's default; the
    /// rig's `--sealed`; the OPFS scratch).
    sealed: bool,
    /// Measured wall, seconds: (min, max) over the runs.
    secs: (f64, f64),
    /// `Some(reason)` when the row is printed, not asserted.
    unasserted: Option<&'static str>,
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

fn rows() -> Vec<Row> {
    let mut v: Vec<Row> = Vec::new();
    // A native CPU row, plain scratch (the rig's FileBlob), 16 threads.
    let mut native = |source: &'static str,
                      backend_name: &'static str,
                      key: &'static str,
                      shape: Shape,
                      k: u32,
                      budget_mib: u64,
                      tier_mib: u64,
                      threads: u32,
                      secs: (f64, f64),
                      unasserted: Option<&'static str>| {
        v.push(Row {
            source,
            backend_name,
            key,
            shape,
            k,
            budget_mib,
            tier_mib,
            threads,
            host: Host::Native,
            backend: Backend::Cpu,
            sealed: false,
            secs,
            unasserted,
        });
    };
    // ---- calibration.rs's walls (its `walls` table) ----
    native(
        "calibration walls #1",
        "self-check, first paged prover, load 8",
        "dust/spend",
        dust_spend(),
        13,
        64,
        0,
        16,
        (0.385, 0.406),
        None,
    );
    native(
        "calibration walls #2",
        "self-check, first paged prover, load 9",
        "zswap/output",
        zswap_spend(),
        14,
        64,
        0,
        16,
        (0.998, 1.196),
        None,
    );
    native(
        "calibration walls #3",
        "self-check, first paged prover, load 12–16",
        "zswap/spend",
        zswap_spend(),
        15,
        256,
        0,
        16,
        (1.617, 2.397),
        None,
    );
    native(
        "calibration walls #4",
        "paged_peak, first paged prover, load 10–11",
        "proxy",
        proxy(),
        18,
        256,
        0,
        16,
        (6.5, 7.5),
        None,
    );
    native(
        "calibration walls #5",
        "paged_peak, first paged prover, load 12–19",
        "proxy",
        proxy(),
        20,
        512,
        0,
        16,
        (33.9, 38.7),
        None,
    );
    native(
        "calibration walls #6",
        "paged_peak, first paged prover, load 12–19",
        "proxy",
        proxy(),
        20,
        64,
        0,
        16,
        (34.6, 56.8),
        None,
    );
    native(
        "calibration walls #7",
        "self-check, first paged prover, load 24–56",
        "proxy",
        proxy(),
        18,
        256,
        0,
        16,
        (16.0, 22.1),
        Some("calibration.rs does not assert it: machine load 24–56"),
    );
    native(
        "calibration walls #8",
        "self-check, before the fixes, load 31–37",
        "proxy",
        proxy(),
        18,
        256,
        0,
        16,
        (26.2, 29.9),
        Some("calibration.rs does not assert it: machine load 31–37"),
    );
    native(
        "calibration walls #9",
        "self-check, before the fixes, load 11–12",
        "proxy",
        proxy(),
        20,
        512,
        0,
        16,
        (35.3, 45.0),
        None,
    );
    native(
        "calibration walls #10",
        "cgroup run (Docker VM), 8 threads",
        "proxy",
        proxy(),
        22,
        512,
        0,
        8,
        (324.2, 324.2),
        Some("calibration.rs does not assert it: the VM's constants are not the machine's"),
    );
    native(
        "calibration walls #11",
        "cgroup run (Docker VM), 8 threads",
        "proxy",
        proxy(),
        25,
        512,
        0,
        8,
        (2666.8, 2666.8),
        Some("calibration.rs does not assert it: the VM's constants are not the machine's"),
    );
    // ---- The disk-only sweep: native, 16 threads, the four-step prover, the disk-only
    //      FileBlob scratch, min–max of 3 fresh processes to k=22, single
    //      runs above (load 4–25) ----
    for (line, key, shape, k, b, secs) in [
        (
            "disk-only sweep #1",
            "dust/spend",
            dust_spend(),
            13,
            64,
            (0.35, 0.35),
        ),
        (
            "disk-only sweep #2",
            "dust/spend",
            dust_spend(),
            13,
            256,
            (0.35, 0.36),
        ),
        (
            "disk-only sweep #3",
            "dust/spend",
            dust_spend(),
            13,
            1024,
            (0.35, 0.36),
        ),
        (
            "disk-only sweep #4",
            "zswap/output",
            zswap_spend(),
            14,
            64,
            (0.90, 0.96),
        ),
        (
            "disk-only sweep #5",
            "zswap/output",
            zswap_spend(),
            14,
            256,
            (0.85, 0.86),
        ),
        (
            "disk-only sweep #6",
            "zswap/output",
            zswap_spend(),
            14,
            1024,
            (0.84, 0.86),
        ),
        (
            "disk-only sweep #7",
            "zswap/spend",
            zswap_spend(),
            15,
            64,
            (1.38, 1.40),
        ),
        (
            "disk-only sweep #8",
            "zswap/spend",
            zswap_spend(),
            15,
            256,
            (1.30, 1.31),
        ),
        (
            "disk-only sweep #9",
            "zswap/spend",
            zswap_spend(),
            15,
            1024,
            (1.31, 1.44),
        ),
        (
            "disk-only sweep #10",
            "proxy",
            proxy(),
            13,
            1024,
            (0.46, 0.46),
        ),
        (
            "disk-only sweep #11",
            "proxy",
            proxy(),
            14,
            1024,
            (0.71, 0.71),
        ),
        (
            "disk-only sweep #12",
            "proxy",
            proxy(),
            15,
            1024,
            (1.09, 1.09),
        ),
        (
            "disk-only sweep #13",
            "proxy",
            proxy(),
            16,
            1024,
            (2.08, 2.08),
        ),
        (
            "disk-only sweep #14",
            "proxy",
            proxy(),
            17,
            1024,
            (3.81, 3.81),
        ),
        (
            "disk-only sweep #15",
            "proxy",
            proxy(),
            18,
            64,
            (7.99, 8.43),
        ),
        (
            "disk-only sweep #16",
            "proxy",
            proxy(),
            18,
            256,
            (7.00, 7.20),
        ),
        (
            "disk-only sweep #17",
            "proxy",
            proxy(),
            18,
            1024,
            (6.78, 6.89),
        ),
        (
            "disk-only sweep #18",
            "proxy",
            proxy(),
            18,
            1024,
            (6.75, 6.75),
        ),
        (
            "disk-only sweep #19",
            "proxy",
            proxy(),
            19,
            1024,
            (14.35, 14.35),
        ),
        (
            "disk-only sweep #20",
            "proxy",
            proxy(),
            20,
            64,
            (35.91, 38.74),
        ),
        (
            "disk-only sweep #21",
            "proxy",
            proxy(),
            20,
            256,
            (28.95, 30.19),
        ),
        (
            "disk-only sweep #22",
            "proxy",
            proxy(),
            20,
            1024,
            (25.40, 26.09),
        ),
        (
            "disk-only sweep #23",
            "proxy",
            proxy(),
            20,
            1024,
            (25.83, 25.83),
        ),
        (
            "disk-only sweep #24",
            "proxy",
            proxy(),
            21,
            256,
            (78.23, 81.38),
        ),
        (
            "disk-only sweep #25",
            "proxy",
            proxy(),
            21,
            1024,
            (54.71, 55.55),
        ),
        (
            "disk-only sweep #26",
            "proxy",
            proxy(),
            21,
            1024,
            (57.25, 57.25),
        ),
        (
            "disk-only sweep #27",
            "proxy",
            proxy(),
            22,
            256,
            (133.80, 137.40),
        ),
        (
            "disk-only sweep #28",
            "proxy",
            proxy(),
            22,
            1024,
            (118.51, 122.54),
        ),
        (
            "disk-only sweep #29",
            "proxy",
            proxy(),
            22,
            1024,
            (122.48, 122.48),
        ),
        (
            "disk-only sweep #30",
            "proxy",
            proxy(),
            23,
            256,
            (313.06, 313.06),
        ),
        (
            "disk-only sweep #31",
            "proxy",
            proxy(),
            23,
            1024,
            (331.56, 331.56),
        ),
        (
            "disk-only sweep #32",
            "proxy",
            proxy(),
            24,
            256,
            (664.86, 664.86),
        ),
        (
            "disk-only sweep #33",
            "proxy",
            proxy(),
            24,
            1024,
            (580.09, 580.09),
        ),
        (
            "disk-only sweep #34",
            "proxy",
            proxy(),
            25,
            256,
            (1357.99, 1357.99),
        ),
        (
            "disk-only sweep #35",
            "proxy",
            proxy(),
            25,
            1024,
            (1216.33, 1216.33),
        ),
        (
            "disk-only sweep #36",
            "proxy",
            proxy(),
            23,
            1024,
            (321.6, 321.6),
        ),
        (
            "disk-only sweep #37",
            "proxy",
            proxy(),
            24,
            1024,
            (618.0, 618.0),
        ),
        (
            "disk-only sweep #38",
            "proxy",
            proxy(),
            25,
            1024,
            (1184.1, 1184.1),
        ),
    ] {
        native(line, "disk-only sweep", key, shape, k, b, 0, 16, secs, None);
    }
    // ---- The auto-split series: the auto split natively (`budget_mib` is the split's
    //      resident budget, `tier_mib` the tier held), the same tree's
    //      disk-only backends, 16 threads, min–max of 3 (load 7–17) ----
    for (line, backend, key, shape, k, b, tier, secs) in [
        (
            "auto-split series #1",
            "auto-split series, disk-only",
            "dust/spend",
            dust_spend(),
            13,
            1024,
            0,
            (0.341, 0.345),
        ),
        (
            "auto-split series #2",
            "auto-split series, auto 1 GiB",
            "dust/spend",
            dust_spend(),
            13,
            1004,
            20,
            (0.333, 0.345),
        ),
        (
            "auto-split series #3",
            "auto-split series, auto 4 GiB",
            "dust/spend",
            dust_spend(),
            13,
            4076,
            20,
            (0.336, 0.338),
        ),
        (
            "auto-split series #4",
            "auto-split series, disk-only",
            "zswap/output",
            zswap_spend(),
            14,
            1024,
            0,
            (0.834, 0.845),
        ),
        (
            "auto-split series #5",
            "auto-split series, auto 1 GiB",
            "zswap/output",
            zswap_spend(),
            14,
            969,
            55,
            (0.812, 0.821),
        ),
        (
            "auto-split series #6",
            "auto-split series, auto 4 GiB",
            "zswap/output",
            zswap_spend(),
            14,
            4041,
            55,
            (0.819, 0.830),
        ),
        (
            "auto-split series #7",
            "auto-split series, disk-only",
            "zswap/spend",
            zswap_spend(),
            15,
            1024,
            0,
            (1.277, 1.289),
        ),
        (
            "auto-split series #8",
            "auto-split series, auto 1 GiB",
            "zswap/spend",
            zswap_spend(),
            15,
            914,
            110,
            (1.243, 1.248),
        ),
        (
            "auto-split series #9",
            "auto-split series, auto 4 GiB",
            "zswap/spend",
            zswap_spend(),
            15,
            3986,
            110,
            (1.239, 1.266),
        ),
        (
            "auto-split series #10",
            "auto-split series, disk-only",
            "proxy",
            proxy(),
            18,
            1024,
            0,
            (6.66, 6.87),
        ),
        (
            "auto-split series #11",
            "auto-split series, auto 1 GiB",
            "proxy",
            proxy(),
            18,
            232,
            792,
            (6.54, 6.63),
        ),
        (
            "auto-split series #12",
            "auto-split series, auto 4 GiB",
            "proxy",
            proxy(),
            18,
            3304,
            792,
            (6.47, 6.52),
        ),
        (
            "auto-split series #13",
            "auto-split series, disk-only",
            "proxy",
            proxy(),
            20,
            1024,
            0,
            (24.82, 25.01),
        ),
        (
            "auto-split series #14",
            "auto-split series, auto 1 GiB",
            "proxy",
            proxy(),
            20,
            880,
            372,
            (24.30, 24.66),
        ),
        (
            "auto-split series #15",
            "auto-split series, auto 4 GiB",
            "proxy",
            proxy(),
            20,
            928,
            3168,
            (23.27, 23.66),
        ),
        (
            "auto-split series #16",
            "auto-split series, disk-only 96 MiB",
            "proxy",
            proxy(),
            20,
            96,
            0,
            (36.79, 37.37),
        ),
        (
            "auto-split series #17",
            "auto-split series, disk-only",
            "proxy",
            proxy(),
            22,
            1024,
            0,
            (111.04, 114.45),
        ),
        (
            "auto-split series #18",
            "auto-split series, auto 1 GiB (block 2^21)",
            "proxy",
            proxy(),
            22,
            640,
            276,
            (146.50, 147.14),
        ),
        (
            "auto-split series #19",
            "auto-split series, auto 4 GiB",
            "proxy",
            proxy(),
            22,
            2560,
            2676,
            (108.24, 109.80),
        ),
    ] {
        native(line, backend, key, shape, k, b, tier, 16, secs, None);
    }
    // ---- The k=22 series: k=22 on the fixed prover (load 13–25); the k=25
    //      series: k=25 CPU rows (load 12–18); the k=20 control series: the
    //      k=20 CPU control (load 12–14) ----
    native(
        "k=22 series #1",
        "k=22 series, disk-only",
        "proxy",
        proxy(),
        22,
        1024,
        0,
        16,
        (114.38, 117.20),
        None,
    );
    native(
        "k=22 series #2",
        "k=22 series, auto 1 GiB",
        "proxy",
        proxy(),
        22,
        1024,
        372,
        16,
        (114.09, 114.96),
        None,
    );
    native(
        "k=22 series #3",
        "k=22 series, auto 4 GiB",
        "proxy",
        proxy(),
        22,
        2560,
        2676,
        16,
        (109.78, 114.59),
        None,
    );
    native(
        "k=25 series #1",
        "k=25 series, CPU 1 GiB",
        "proxy",
        proxy(),
        25,
        1024,
        372,
        16,
        (1187.3, 1187.3),
        None,
    );
    native(
        "k=25 series #2",
        "k=25 series, CPU 16 GiB (block n)",
        "proxy",
        proxy(),
        25,
        16384,
        9182,
        16,
        (1074.3, 1074.3),
        None,
    );
    native(
        "k=20 control series #1",
        "k=20 control series, CPU 1 GiB",
        "proxy",
        proxy(),
        20,
        880,
        372,
        16,
        (24.85, 25.10),
        None,
    );
    // ---- The sealed-against-plain series: the deployed keys, plain against sealed, disk-only
    //      at a 1 MiB budget (block 2^12) and at 1 GiB (block n), and the
    //      auto backend (the tier holds the whole scratch); 3 fresh processes,
    //      16 threads (load 11–26) ----
    for (line, key, shape, k, b, tier, plain, sealed) in [
        (
            "sealed-against-plain series #1",
            "dust/spend",
            dust_spend(),
            13,
            1,
            0,
            (0.73, 0.73),
            (1.05, 1.05),
        ),
        (
            "sealed-against-plain series #2",
            "dust/spend",
            dust_spend(),
            13,
            1024,
            0,
            (0.34, 0.35),
            (0.46, 0.47),
        ),
        (
            "sealed-against-plain series #3",
            "dust/spend",
            dust_spend(),
            13,
            1004,
            20,
            (0.34, 0.36),
            (0.34, 0.34),
        ),
        (
            "sealed-against-plain series #4",
            "zswap/output",
            zswap_spend(),
            14,
            1,
            0,
            (2.44, 2.50),
            (3.89, 3.93),
        ),
        (
            "sealed-against-plain series #5",
            "zswap/output",
            zswap_spend(),
            14,
            1024,
            0,
            (0.83, 0.85),
            (1.12, 1.12),
        ),
        (
            "sealed-against-plain series #6",
            "zswap/output",
            zswap_spend(),
            14,
            969,
            55,
            (0.82, 0.83),
            (0.82, 0.83),
        ),
        (
            "sealed-against-plain series #7",
            "zswap/spend",
            zswap_spend(),
            15,
            1,
            0,
            (4.91, 4.96),
            (6.79, 6.83),
        ),
        (
            "sealed-against-plain series #8",
            "zswap/spend",
            zswap_spend(),
            15,
            1024,
            0,
            (1.29, 1.31),
            (1.71, 1.93),
        ),
        (
            "sealed-against-plain series #9",
            "zswap/spend",
            zswap_spend(),
            15,
            914,
            110,
            (1.25, 1.26),
            (1.24, 1.27),
        ),
    ] {
        let backend = if tier > 0 {
            "sealed-against-plain series, auto"
        } else if b == 1 {
            "sealed-against-plain series, disk-only, block 2^12"
        } else {
            "sealed-against-plain series, disk-only, block n"
        };
        v.push(Row {
            source: line,
            backend_name: backend,
            key,
            shape,
            k,
            budget_mib: b,
            tier_mib: tier,
            threads: 16,
            host: Host::Native,
            backend: Backend::Cpu,
            sealed: false,
            secs: plain,
            unasserted: None,
        });
        v.push(Row {
            source: line,
            backend_name: backend,
            key,
            shape,
            k,
            budget_mib: b,
            tier_mib: tier,
            threads: 16,
            host: Host::Native,
            backend: Backend::Cpu,
            sealed: true,
            secs: sealed,
            unasserted: None,
        });
    }
    // ---- the GPU backend natively: the auto-split series' Metal rows (stream
    //      and no-stream), the k=25 series, the k=20 control series with the
    //      working set reserved ----
    let mut gpu = |source: &'static str,
                   backend_name: &'static str,
                   k: u32,
                   budget_mib: u64,
                   tier_mib: u64,
                   secs: (f64, f64)| {
        v.push(Row {
            source,
            backend_name,
            key: "proxy",
            shape: proxy(),
            k,
            budget_mib,
            tier_mib,
            threads: 16,
            host: Host::Native,
            backend: Backend::Gpu,
            sealed: false,
            secs,
            unasserted: None,
        });
    };
    gpu(
        "auto-split series, Metal #1",
        "auto-split series, auto + Metal (stream) 1 GiB",
        18,
        232,
        792,
        (5.12, 5.30),
    );
    gpu(
        "auto-split series, Metal #2",
        "auto-split series, auto + Metal (no stream) 1 GiB",
        18,
        232,
        792,
        (5.13, 5.16),
    );
    gpu(
        "auto-split series, Metal #3",
        "auto-split series, auto + Metal (stream) 4 GiB",
        18,
        3304,
        792,
        (5.08, 5.15),
    );
    gpu(
        "auto-split series, Metal #4",
        "auto-split series, auto + Metal (stream) 1 GiB",
        20,
        880,
        372,
        (20.36, 20.44),
    );
    gpu(
        "auto-split series, Metal #5",
        "auto-split series, auto + Metal (no stream) 1 GiB",
        20,
        880,
        372,
        (20.06, 20.19),
    );
    gpu(
        "auto-split series, Metal #6",
        "auto-split series, auto + Metal (stream) 4 GiB",
        20,
        928,
        3168,
        (19.07, 19.24),
    );
    gpu(
        "auto-split series, Metal #7",
        "auto-split series, disk-only + Metal (stream) 96 MiB",
        20,
        96,
        0,
        (34.08, 34.34),
    );
    gpu(
        "auto-split series, Metal #8",
        "auto-split series, disk-only + Metal (no stream) 96 MiB",
        20,
        96,
        0,
        (34.63, 34.67),
    );
    gpu(
        "auto-split series, Metal #9",
        "auto-split series, auto + Metal (stream) 1 GiB (block 2^21)",
        22,
        640,
        276,
        (135.99, 138.51),
    );
    gpu(
        "auto-split series, Metal #10",
        "auto-split series, auto + Metal (no stream) 1 GiB (block 2^21)",
        22,
        640,
        276,
        (134.22, 138.81),
    );
    gpu(
        "auto-split series, Metal #11",
        "auto-split series, auto + Metal (stream) 4 GiB",
        22,
        2560,
        2676,
        (103.32, 115.09),
    );
    gpu(
        "auto-split series, Metal #12",
        "auto-split series, auto + Metal 4 GiB (block n/2, nine-volume path)",
        25,
        4096,
        916,
        (1262.8, 1262.8),
    );
    gpu(
        "auto-split series, Metal #13",
        "auto-split series, disk-only + Metal 1 GiB (block 2^22)",
        25,
        1024,
        0,
        (1029.9, 1029.9),
    );
    gpu(
        "k=25 series #3",
        "k=25 series, Metal 1 GiB",
        25,
        1024,
        372,
        (1032.9, 1032.9),
    );
    gpu(
        "k=25 series #4",
        "k=25 series, Metal 16 GiB (block n)",
        25,
        16384,
        9182,
        (1032.2, 1032.2),
    );
    gpu(
        "k=20 control series #2",
        "k=20 control series, auto + Metal 1 GiB, 0 reserved",
        18,
        232,
        792,
        (5.30, 5.48),
    );
    gpu(
        "k=20 control series #3",
        "k=20 control series, auto + Metal 1 GiB, 625 MiB reserved",
        18,
        220,
        191,
        (5.39, 5.45),
    );
    gpu(
        "k=20 control series #4",
        "k=20 control series, auto + Metal 1 GiB, 929 MiB reserved (40 MiB resident budget, block 2^17)",
        20,
        40,
        24,
        (41.25, 41.66),
    );
    gpu(
        "k=20 control series #5",
        "k=20 control series, auto + Metal 4 GiB, 0 reserved",
        20,
        928,
        3168,
        (19.25, 19.48),
    );
    gpu(
        "k=20 control series #6",
        "k=20 control series, auto + Metal 4 GiB, 2 012 MiB reserved",
        20,
        880,
        1432,
        (20.23, 20.96),
    );
    gpu(
        "k=25 series #5",
        "k=25 series, auto + Metal 4 GiB (block n/2, four-step)",
        25,
        4096,
        1710,
        (1080.8, 1080.8),
    );
    // ---- the browser: calibration.rs's k-sweep --paged rows (Node 24, load
    //      15–25), the Node sweep (4 wasm threads, the file store, load 3–7),
    //      the Node auto sweep (the auto
    //      sweep on the rebuilt module, the sealed OPFS scratch — 0 bytes
    //      on it; load 2–6) ----
    let mut wasm = |source: &'static str,
                    backend_name: &'static str,
                    k: u32,
                    budget_mib: u64,
                    tier_mib: u64,
                    threads: u32,
                    sealed: bool,
                    secs: (f64, f64)| {
        v.push(Row {
            source,
            backend_name,
            key: "proxy",
            shape: proxy(),
            k,
            budget_mib,
            tier_mib,
            threads,
            host: Host::Wasm,
            backend: Backend::Cpu,
            sealed,
            secs,
            unasserted: None,
        });
    };
    wasm(
        "calibration walls #12",
        "k-sweep --paged, Node 24, load 15–25",
        15,
        256,
        0,
        1,
        false,
        (25.0, 35.7),
    );
    wasm(
        "calibration walls #13",
        "k-sweep --paged, Node 24, load 15–25",
        15,
        96,
        0,
        1,
        false,
        (24.1, 25.2),
    );
    wasm(
        "calibration walls #14",
        "k-sweep --paged, Node 24, load 15–25",
        15,
        256,
        0,
        4,
        false,
        (7.0, 8.6),
    );
    wasm(
        "calibration walls #15",
        "k-sweep --paged, Node 24, load 15–25",
        15,
        96,
        0,
        4,
        false,
        (7.2, 7.7),
    );
    for (line, k, b, t, secs) in [
        ("Node sweep #1", 13, 1024, 4, (2.13, 2.15)),
        ("Node sweep #2", 14, 1024, 4, (3.56, 3.59)),
        ("Node sweep #3", 15, 1024, 4, (6.54, 6.59)),
        ("Node sweep #4", 15, 1024, 1, (22.50, 22.50)),
        ("Node sweep #5", 16, 1024, 4, (13.35, 13.40)),
        ("Node sweep #6", 17, 1024, 4, (26.56, 26.86)),
        ("Node sweep #7", 18, 1024, 4, (50.61, 51.38)),
        ("Node sweep #8", 19, 1024, 4, (98.73, 99.50)),
        ("Node sweep #9", 20, 1024, 4, (198.22, 198.22)),
        ("Node sweep #10", 20, 256, 4, (205.65, 205.65)),
        ("Node sweep #11", 21, 1024, 4, (419.66, 419.66)),
        ("Node sweep #12", 22, 1024, 4, (873.45, 873.45)),
        ("Node sweep #13", 23, 1024, 4, (1989.73, 1989.73)),
        ("Node sweep #14", 24, 1024, 4, (3770.17, 3770.17)),
        ("Node sweep #15", 25, 1024, 4, (7740.81, 7740.81)),
    ] {
        wasm(line, "Node sweep, file store", k, b, 0, t, false, secs);
    }
    wasm(
        "Node auto sweep #1",
        "Node auto sweep (tier 99 + index)",
        15,
        917,
        99,
        4,
        true,
        (6.53, 6.59),
    );
    wasm(
        "Node auto sweep #2",
        "Node auto sweep (tier 792)",
        18,
        220,
        792,
        4,
        true,
        (50.31, 50.62),
    );
    v
}

fn class_name(host: Host, backend: Backend, regime: Regime) -> String {
    let class = match (host, backend) {
        (Host::Native, Backend::Cpu) => "native, CPU",
        (Host::Native, Backend::Gpu) => "native, GPU",
        (Host::Wasm, Backend::Cpu) => "wasm, CPU",
        (Host::Wasm, Backend::Gpu) => "wasm, GPU",
    };
    format!("{class}, {}", regime.as_str())
}

#[test]
fn every_measured_wall_lies_inside_the_band_of_its_host_and_backend() {
    struct Class {
        lo: f64,
        lo_row: String,
        hi: f64,
        hi_row: String,
        rows: usize,
    }
    let mut classes: Vec<((Host, Backend, Regime), Class)> = Vec::new();
    let mut failures = Vec::new();
    eprintln!("| source | backend | key | k | resident budget MiB | tier MiB | threads | host / backend | sealed | measured s (min–max) | model s (lo – point – hi) | measured/model (min, max) | |");
    eprintln!("|---|---|---|---:|---:|---:|---:|---|---|---|---|---|---|");
    for r in rows() {
        let cal = match r.host {
            Host::Native => Calibration::native(),
            Host::Wasm => Calibration::wasm(),
        }
        .on_this_box();
        let e = PagedEstimate::pinned(
            &r.shape,
            r.k,
            r.budget_mib * MIB,
            r.tier_mib * MIB,
            r.threads,
            r.backend,
            r.sealed,
            &cal,
        );
        let model = e.wall_ms / 1000.0;
        let (lo, hi) = (e.wall_ms_lo / 1000.0, e.wall_ms_hi / 1000.0);
        let (m_lo, m_hi) = r.secs;
        // Asserted at the nearer end, as calibration.rs does.
        let inside = lo <= m_hi && m_lo <= hi;
        let (r_lo, r_hi) = (m_lo / model, m_hi / model);
        let verdict = match (r.unasserted, inside) {
            (Some(why), true) => format!("inside (not asserted: {why})"),
            (Some(why), false) => format!("OUTSIDE, not asserted: {why}"),
            (None, true) => "inside".to_string(),
            (None, false) => "OUTSIDE".to_string(),
        };
        let class = class_name(r.host, r.backend, e.regime);
        eprintln!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {:.2}–{:.2} | {:.2} – {:.2} – {:.2} | {:.2}, {:.2} | {} |",
            r.source,
            r.backend_name,
            r.key,
            r.k,
            r.budget_mib,
            r.tier_mib,
            r.threads,
            class,
            r.sealed,
            m_lo,
            m_hi,
            lo,
            model,
            hi,
            r_lo,
            r_hi,
            verdict
        );
        if r.unasserted.is_some() {
            continue;
        }
        if !inside {
            failures.push(format!(
                "{} ({}, {} k={} at {} MiB + tier {} / {} threads, {}): measured {:.2}–{:.2} s against [{:.2}, {:.2}] (model {:.2}) — widen the {} band to cover measured/model {:.2}..{:.2}",
                r.source,
                r.backend_name,
                r.key,
                r.k,
                r.budget_mib,
                r.tier_mib,
                r.threads,
                class,
                m_lo,
                m_hi,
                lo,
                hi,
                model,
                class,
                r_lo,
                r_hi
            ));
        }
        let row = format!(
            "{} {} {} k={} at {} MiB + tier {}",
            r.source, r.backend_name, r.key, r.k, r.budget_mib, r.tier_mib
        );
        // The class's residual: the nearer end of the measured range, the
        // same quantity the band is defined over.
        let nearest = if model < m_lo {
            r_lo
        } else if model > m_hi {
            r_hi
        } else {
            1.0
        };
        match classes
            .iter_mut()
            .find(|(c, _)| *c == (r.host, r.backend, e.regime))
        {
            Some((_, c)) => {
                c.rows += 1;
                if nearest < c.lo {
                    c.lo = nearest;
                    c.lo_row = row.clone();
                }
                if nearest > c.hi {
                    c.hi = nearest;
                    c.hi_row = row;
                }
            }
            None => classes.push((
                (r.host, r.backend, e.regime),
                Class {
                    lo: nearest,
                    lo_row: row.clone(),
                    hi: nearest,
                    hi_row: row,
                    rows: 1,
                },
            )),
        }
    }
    eprintln!();
    eprintln!("| class | rows | least measured/model (the row) | largest (the row) | band in estimate.rs |");
    eprintln!("|---|---:|---|---|---|");
    let mut drift = Vec::new();
    for ((host, backend, regime), c) in &classes {
        let b = band(*host, *backend, *regime);
        assert!(
            !b.assumed,
            "{}: rows exist, the band must be measured",
            class_name(*host, *backend, *regime)
        );
        eprintln!(
            "| {} | {} | {:.3} ({}) | {:.3} ({}) | [{:.2}, {:.2}] |",
            class_name(*host, *backend, *regime),
            c.rows,
            c.lo,
            c.lo_row,
            c.hi,
            c.hi_row,
            b.lo,
            b.hi
        );
        // The constants are the rows' extremes rounded outward to the
        // percent — no wider (a band nobody measured is not a band), no
        // narrower (then a row is outside, above).
        let want_lo = (c.lo * 100.0).floor() / 100.0;
        let want_hi = (c.hi * 100.0).ceil() / 100.0;
        if (b.lo - want_lo).abs() > 1e-9 || (b.hi - want_hi).abs() > 1e-9 {
            drift.push(format!(
                "{}: estimate.rs has [{:.2}, {:.2}], the rows say [{:.2}, {:.2}] (lo by {}; hi by {})",
                class_name(*host, *backend, *regime),
                b.lo,
                b.hi,
                want_lo,
                want_hi,
                c.lo_row,
                c.hi_row
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "rows outside their band:\n{}",
        failures.join("\n")
    );
    assert!(
        drift.is_empty(),
        "the band constants are not the rows' extremes:\n{}",
        drift.join("\n")
    );
    assert_eq!(
        classes.len(),
        4,
        "native CPU fitted, native CPU small-block, native GPU fitted, wasm CPU fitted"
    );
}

/// The GPU ratio is the midpoint of what was measured, and the GPU
/// band covers both ends of it against the CPU's own band.
#[test]
fn the_gpu_ratio_is_the_measured_midpoint() {
    assert!((pnp_admit::GPU_RATIO - (0.77 + 0.87) / 2.0).abs() < 1e-9);
    let g = band(Host::Native, Backend::Gpu, Regime::Fitted);
    assert!(
        g.lo * pnp_admit::GPU_RATIO <= 0.77 + 1e-9,
        "the band reaches 0.77× of the CPU model"
    );
    assert!(
        g.hi * pnp_admit::GPU_RATIO >= 0.87 - 1e-9,
        "and 0.87× of it"
    );
}

/// The classes without a row are assumed from a measured one, and say so.
#[test]
fn the_unmeasured_classes_are_marked_assumed() {
    let wasm_gpu = band(Host::Wasm, Backend::Gpu, Regime::Fitted);
    let wasm_cpu = band(Host::Wasm, Backend::Cpu, Regime::Fitted);
    assert!(wasm_gpu.assumed && !wasm_cpu.assumed);
    assert_eq!((wasm_gpu.lo, wasm_gpu.hi), (wasm_cpu.lo, wasm_cpu.hi));
    let small_gpu = band(Host::Native, Backend::Gpu, Regime::SmallBlock);
    let small_cpu = band(Host::Native, Backend::Cpu, Regime::SmallBlock);
    assert!(small_gpu.assumed && !small_cpu.assumed);
    assert!(small_gpu.hi > band(Host::Native, Backend::Gpu, Regime::Fitted).hi);
    assert_eq!(Regime::of(1 << 17, 1 << 20), Regime::Fitted);
    assert_eq!(Regime::of(1 << 16, 1 << 20), Regime::SmallBlock);
    assert_eq!(
        Regime::of(1 << 13, 1 << 13),
        Regime::Fitted,
        "block n is where the deployed keys were measured"
    );
}
