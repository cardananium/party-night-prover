//! The paged model: what a proof costs when nothing of size `n` is resident.
//!
//! The budget-to-block-size derivation, the disk, the FFTs without caches and
//! the commitments without resident bases, as arithmetic over a [`Shape`], a
//! `k`, a budget and a thread count — with the block sizes taken from the
//! prover's own derivations and the constants from measurements of the paged
//! prover (the table is in `tests/calibration.rs`). Four quantities:
//!
//! * [`memory_floor`] — the resident set the paged prover needs at the block and
//!   window sizes a budget buys: the **largest phase working set** plus a
//!   fixed term. **It does not contain `n`.**
//! * [`scratch_bytes`] — what the store will reserve on disk, with the key
//!   index (both forms, or Lagrange only) as a separate line.
//! * [`io_bytes`] — bytes read and written per proof, from the transforms'
//!   amplification — **six volumes** per four-step transform (`N_b ≥ 4`
//!   and a block of at least `√n`, scalings fused, `8·c` for the quotient's
//!   `classes_to_limbs`; measured at k=18..25 within 3 % of the
//!   store's counters), the blocked-FFT `N_b + 2·log2 N_b + 3` (`+2` scaled,
//!   `c·(N_b + 2·log2 N_b + 5)` for the quotient) where the domain keeps that
//!   path (`N_b = 2`, or a block below `√n`), two volumes at `N_b = 1` — and
//!   a count of every other pass.
//! * [`paged_ms`] — compute, plus the I/O at a bandwidth, plus the two costs
//!   paging adds to the arithmetic: per-block Pippenger (+25–45 % on
//!   CPU at two to four doublings below `n`) and SRS decode (246 ns/point
//!   serial, per commitment).
//!
//! # The block sizes are the prover's, not a transcription
//!
//! [`budget`] is the `pnp-budget` crate, which `pnp-store` re-exports as
//! `pnp_store::Budget`, so `Budget::block_rows`, `window_rows`,
//! `msm_block_rows_for`, `row_block_rows`, `permute_block_rows` and
//! `sort_run_rows` here *are* the functions `prove_paged` calls — one source,
//! two crates. This crate depends on `pnp-budget`, which has no dependencies,
//! and not on `pnp-store`, because `pnp-store` links both curve lines (its
//! `Element` impls) and this crate is the part of the admission a mobile
//! staticlib (`pnp-policy-abi`, checked for `x86_64-pc-windows-msvc` in CI,
//! where blst's C does not build) and a wasm module carry before any key is
//! fetched. `tests/paged_model.rs` holds the two crates' `Budget` the same
//! type and the model's constants equal to the store's.
//!
//! # Phases, not a sum
//!
//! The prover holds one phase's buffers at a time and drains its pools at every
//! phase boundary (`paged.rs` §Memory), so the floor is the largest phase,
//! not the sum of every block the budget was cut for. Each phase term below is
//! what coexists in it, in bytes per row of the block it runs at:
//!
//! | phase | resident |
//! |---|---|
//! | synthesis | the advice page cache, `C_a · 2 · 2^15 · 32` — a **constant** (two pages of 2^15 rows per column; below k=16 the prover holds one page of `n` rows per column, which this bounds) |
//! | advice commit | `msm(C_a, M_{C_a})`, where `msm(K, M) = (32·K + 96 + 160)·M + T·144·2^(w−1) + 2 MiB`: `K` scalar blocks, the decoded bases, the seam's compaction copy and the backend's scalar bytes, blst's bucket scratch per thread (`w = log2 M − 3 ≤ 16`), the SRS stage — the per-row and per-thread parts both measured |
//! | lookup permute | the compressions' bands, or `64·R' + 32·min(P, R')` of keyed run, or Pass B's `256·P` beside the pair's commitment `msm(p, M_1)` — `p = 2` where the prover commits two a stream (`Budget::commits_in_pairs`: a column of `2n` rows would be one block, so a pair is one of `n`), else 1 |
//! | products | `max(32·(2(d−2)+2)·Q_p, msm(p, M_1)) + 64·B`: the set's columns, inverses and output (the stream's own, dropped before the commitment), the commitment (two products a stream where `p = 2`, charged whatever their count), the transform scratch allocated at the first IFFT and kept (its twiddles exist only inside a transform, when neither is held); where each commitment streams from its scan (`Budget::product_streams`, step `S_p`, on only where this sum stays strictly under the floor the budget has without it) `max(32·2(d−2)·S_p + msm(1, M_1), 32·(2(d−2)+2)·Q_p) + 64·B`: the set's columns and permutations at the step beside the commitment, whose scalar block is the scan's output — or, on a backend that leaves no block in flight, where the prover commits after the scan, the scan's own blocks |
//! | lookup products | `max(160·Q_l, msm(p_l, M_1)) + 64·B`: the four inputs and the output, or the commitment (two a stream: `p_l = p` with two lookups or more, else 1), beside the kept scratch; streamed from the scan, `max(128·S_l + msm(1, M_1), 160·Q_l) + 64·B` (the four inputs at the step, or the scan's own blocks) |
//! | vanishing | `msm(1, M_1) + 64·B`: the random polynomial's chunks committed beside the scratch |
//! | numerator | `S·(W + 2R)·32 + 128·W + 80·B`: the bands, the window's output and three selectors, the transform scratch with its twiddles |
//! | quotient | `max(80·B, msm(qd, M_{qd}))`: the class transforms with their twiddles — the proof's last, after which the prover frees the scratch — then, the pools drained, the limbs' shared-base commitment |
//! | evaluations | `128·Q_lin`: the `h` fold's three pooled linear-combination blocks (a forward evaluation takes one of them) and the random polynomial's regenerated block beside them |
//! | multi-open | `max(128·Q_lin, msm(1, M_1))`: the sums and Kate's divisions on the same three pooled blocks (plus the random term's), or one of the two commitments — the pools are drained on either side of each, so the two never stack, and no transform scratch remains |
//!
//! plus the fixed term: what is neither a block nor a window (the head, the
//! stores' 1 MiB stages, the SRS reader's stage, the circuit's own synthesis
//! state, allocator slack), and the threads' stacks.
//!
//! # Calibration
//!
//! Every constant is a [`Constant`] with a `measured` flag, and
//! [`Calibration::unmeasured`] lists the ones that are still a stated
//! assumption: the scratch bandwidth of a phone's flash, and the fixed term of
//! a browser above k=15. `tests/calibration.rs` holds the floor against every
//! peak measured so far, with the margin each bound has.

use serde::{Deserialize, Serialize};

use crate::shape::Shape;

/// The prover's budget derivations: the `pnp-budget` crate, which the store
/// re-exports.
pub use pnp_budget as budget;

pub use pnp_budget::{Budget, FIELD_BYTES, MSM_BLOCK_CAP, PAGES_PER_COLUMN, PAGE_ROWS};

/// Bytes per row a blocked transform holds in flight (`80·B`: two blocks of
/// 32 and the geometric twiddle block of 16).
pub const TRANSFORM_BYTES_PER_ROW: u64 = 80;
/// The transform scratch alone, kept from the first IFFT to the end: `2·B`
/// elements.
pub const FFT_SCRATCH_BYTES_PER_ROW: u64 = 64;
/// Bytes per element of an external-sort run (`(SortKey, F)` pairs).
pub const SORT_BYTES_PER_ROW: u64 = 64;
/// Bytes per row of the lookup permutation's widest pass.
pub const PERMUTE_BYTES_PER_ROW: u64 = 224;
/// Bytes per decoded affine base of a streamed MSM block.
pub const BASE_BYTES: u64 = 96;
/// Bytes per uncompressed SRS point in the published file.
pub const SRS_POINT_BYTES: u64 = 96;
/// The paged SRS reader's staging buffer.
pub const SRS_STAGE_BYTES: u64 = 2 << 20;
/// The effective rate the paged scratch moved at on the laptop the tables
/// were taken on, natively (the disk-only sweep): the wall
/// left over the compute line against the bytes the store counted —
/// 7.6–19 GB/s per point at k=23..25 (1 GiB and 256 MiB budgets), 11 GB/s
/// pooled. An NVMe with 64 GiB of page cache in front of it, not flash.
pub const MEASURED_NATIVE_IO_BYTES_PER_S: f64 = 11.0e9;
/// The same for the browser on that machine (the Node sweep: Node 24, a file
/// store, 4 wasm threads): 1.9–2.1 GB/s at k=22..24 — the wasm copy in and out
/// of linear memory per block, not the disk.
pub const MEASURED_WASM_IO_BYTES_PER_S: f64 = 2.1e9;
/// Store columns are aligned to this (`pnp_store::COLUMN_ALIGN`).
pub const COLUMN_ALIGN: u64 = 65_536;

/// One number the model runs on, with its provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Constant {
    /// The number.
    pub value: f64,
    /// `true` when the value was measured on the paged path or on something
    /// it inherits unchanged; `false` when it is a stated assumption awaiting
    /// the paged k-sweep.
    pub measured: bool,
    /// Where it came from, or what would replace it.
    pub basis: String,
}

impl Constant {
    /// A value measured on the paged path, or inherited unchanged.
    pub fn measured(value: f64, basis: &str) -> Self {
        Constant {
            value,
            measured: true,
            basis: basis.to_string(),
        }
    }
    /// A stated assumption, awaiting measurement.
    pub fn assumed(value: f64, basis: &str) -> Self {
        Constant {
            value,
            measured: false,
            basis: basis.to_string(),
        }
    }
}

/// Which host the constants describe: the fixed term, the thread term and the
/// compute rate differ between a native process and a wasm module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Host {
    /// A native process (`pnp-ffi`, the self-check): rayon threads, blst on
    /// the CPU or a GPU backend, the allocator's live bytes as the metric.
    Native,
    /// A wasm module in a browser or Node: dlmalloc's live bytes, one thread
    /// unless the threads build, linear memory that never shrinks.
    Wasm,
}

/// The constants of the paged model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Calibration {
    /// Which host these constants are for.
    pub host: Host,
    /// Resident bytes that are neither a block nor a window: the key head,
    /// the stores' staging buffers, the SRS reader's stage, the circuit's own
    /// synthesis state, allocator slack — the residual of the allocator's
    /// peak over the largest phase term.
    pub fixed_resident_bytes: Constant,
    /// Resident bytes each thread beyond the first adds (a stack and a TLS
    /// block).
    pub bytes_per_extra_thread: Constant,
    /// What a process-level meter reads above the allocator's live bytes: the
    /// binary's data, the runtime, the IR and VK a host keeps — natively
    /// `phys_footprint` / `VmRSS` over the counting allocator; in wasm the
    /// linear memory over dlmalloc's live bytes. Added to the floor when the
    /// caller's budget is a process limit rather than an allocator one.
    pub process_baseline_bytes: Constant,
    /// Bytes per row a streamed MSM copies beside its scalar blocks and its
    /// decoded bases: the seam's zero-filter compaction (a copy of the
    /// surviving scalars and bases, up to 128 — taken as given, the bound)
    /// and the CPU backend's little-endian scalar bytes (32).
    pub msm_copy_bytes_per_row: Constant,
    /// Bytes per Pippenger bucket of blst's tile scratch: one projective
    /// point. Each task holds `2^(w−1)` of them, `w = log2 M − 3` capped at
    /// 16, one task per thread — a term that grows with the block up to
    /// `2^19` rows and is flat past it, which is what the k=18..20
    /// snapshots show (90 / 148 / 130 MiB of extra at M = 2^18 / 2^19 /
    /// 2^20 on 16 threads).
    pub msm_tile_bucket_bytes: Constant,
    /// Milliseconds of compute per (numerator set × row) at one thread.
    pub ms_per_set_row: Constant,
    /// Milliseconds per proof that do not scale with `n`: the transcript, the
    /// small phases, per-pass setup — the intercept of the wall against
    /// `S·n`.
    pub ms_per_proof: Constant,
    /// The share of compute time spent in MSMs, which the per-block penalty
    /// multiplies.
    pub msm_share_of_compute: Constant,
    /// Per-block Pippenger overhead as a function of doublings below `n`:
    /// `(doublings, fractional overhead)`, interpolated linearly.
    pub msm_block_penalty: Vec<(u32, f64)>,
    /// Nanoseconds to decode one SRS point from the published file, serial.
    pub srs_decode_ns_per_point: Constant,
    /// Bytes per second the scratch device sustains on block-sized I/O.
    pub io_bandwidth_bytes_per_s: Constant,
    /// Measured thread scaling, `(threads, speedup)`, interpolated.
    pub thread_scaling: Vec<(u32, f64)>,
}

const MIB: f64 = 1_048_576.0;

impl Default for Calibration {
    fn default() -> Self {
        Calibration::native()
    }
}

impl Calibration {
    /// The constants for a native host, from the paged prover's measurements
    /// (the points are in `tests/calibration.rs`).
    pub fn native() -> Self {
        Calibration {
            host: Host::Native,
            // The counting allocator's peak over the largest phase term:
            // ≤ 3.2 MiB at k=17 on the proxy (`paged_peak` at an 8 MiB budget, where
            // the term is the page cache and the residual is the SHA gadget's
            // 20 B/row of synthesis state), 2.4–4.1 MiB on the deployed keys
            // at 2 MiB..1 GiB (this package's `paged_peak`). 6 MiB bounds
            // every point with ≥ 1.4 MiB to spare.
            fixed_resident_bytes: Constant::measured(
                4.0 * MIB,
                "counting allocator over the largest phase term, 16 threads: 3.7–8.7 MiB on dust/output/spend at 2 MiB..1 GiB (this package's paged_peak), ≤ 3.2 MiB on the proxy at k=16/17 at 8 MiB — 4 MiB plus the per-thread term below",
            ),
            // The residual over the largest phase term grows with the thread
            // count — rayon's per-task temporaries in the numerator, the MSM
            // tiles' bookkeeping, the store's stages in flight: 8.7 MiB over
            // the numerator's term on zswap/spend at 256 MiB, 30 MiB over
            // the multi-open's on the proxy at k=20 / 96 MiB, both at 16
            // threads (this package's paged_peak). 2 MiB a thread bounds the
            // widest with 2 % to spare; a phone's 8 threads pay half.
            bytes_per_extra_thread: Constant::measured(
                2.0 * MIB,
                "(220 − 190) MiB / 15 threads on the proxy at k=20 / 96 MiB (multi-open), 16 threads; 8.7 MiB / 15 on zswap/spend at 256 MiB (numerator) — this package's paged_peak",
            ),
            // The self-check's phys_footprint against the counting allocator's
            // peak on the same key and budget: 10.3 / 11.1 / 11.6 / 12.6 MiB
            // (dust@64, output@256, spend@64, spend@256; this package), and
            // the process at rest is 3 MiB at proof start, 7.5 after.
            process_baseline_bytes: Constant::measured(
                14.0 * MIB,
                "the self-check's phys_footprint minus the allocator peak at the same point: 10.3–12.6 MiB over four (key, budget) pairs, 16 threads (this package)",
            ),
            // The proxy at k=18/k=20 through `tests/paged_peak.rs` (counting
            // allocator, 16 threads): a commitment's working set beyond its
            // operands is 90 MiB at M=2^18 (K=8 and K=4 alike), 148 MiB at
            // M=2^19 (K=8) and 130 MiB at M=2^20 (K=1, dense) — a per-row
            // part that stops growing past 2^19 rows. `160·M` of copies plus
            // sixteen tasks' bucket scratch reproduces 115 / 155 / 235 MiB.
            msm_copy_bytes_per_row: Constant::measured(
                160.0,
                "zero-filter compaction (128) + scalar bytes (32); with the tile scratch below bounds the 90 / 148 / 130 MiB measured beyond the operands at M = 2^18 / 2^19 / 2^20 (proxy k=18/20, counting allocator, 16 threads)",
            ),
            msm_tile_bucket_bytes: Constant::measured(
                144.0,
                "blst_p1 (3 × 48 B) per bucket, 2^(w−1) buckets per task, w = log2 M − 3 ≤ 16, one task per thread (pippenger_tiled_on_pool)",
            ),
            // The paged prover on the measuring machine at 16 threads (load 8–19,
            // not a quiet machine): 0.39 s on
            // dust/spend (44 sets × 2^13), 1.0 s on zswap/output (72 × 2^14),
            // 1.62 s on zswap/spend (72 × 2^15), 6.5 s on the proxy at k=18
            // (63 × 2^18), 33.9 s at k=20 (63 × 2^20) — 0.48 µs per set-row
            // with a 0.25 s intercept lands within −15..+26 % of all five
            // (`tests/calibration.rs`). At one thread by the measured 6.70×
            // of 16.
            ms_per_set_row: Constant::measured(
                0.00241,
                "the four-step paged prover on the measuring laptop, 16 threads at 1 GiB: 0.32–0.42 µs per set-row over k=18..25 once the I/O (11 GB/s) and the MSM penalty are taken off the wall, 0.36 µs the median (the disk-only sweep) × 6.70; an earlier prover measured 0.48",
            ),
            ms_per_proof: Constant::measured(
                1_675.0,
                "intercept of the 16-thread walls against S·n: 0.25 s × 6.70",
            ),
            msm_share_of_compute: Constant::assumed(
                0.30,
                "29 commitments of 2^k points against the rest of the proof; a stage table of the paged prover would pin it",
            ),
            // CPU `cpu-blst-tiled`, paged (FileBlob) source, k=16/18/20,
            // overhead of block = n / 2^d against the whole-slice MSM.
            msm_block_penalty: vec![(0, 0.0), (2, 0.30), (4, 0.45), (6, 0.80), (8, 1.50), (10, 2.50)],
            srs_decode_ns_per_point: Constant::measured(
                246.0,
                "from_raw_bytes_unchecked, serial, on the measuring laptop; 29–45 ns on 16 threads",
            ),
            io_bandwidth_bytes_per_s: Constant::assumed(
                1.0e9,
                "phone flash, unmeasured; the measuring laptop's page-cache-backed NVMe 6–7 GB/s effective (k=20 at 64 vs 512 MiB), OPFS 6–7 GB/s on 128 MiB blocks",
            ),
            thread_scaling: vec![(1, 1.00), (4, 3.71), (8, 5.89), (16, 6.70)],
        }
    }

    /// The constants for a wasm host, from the k=15 browser measurements
    /// (the Node paged k-sweep) and the resident k-sweep.
    pub fn wasm() -> Self {
        Calibration {
            host: Host::Wasm,
            // dlmalloc's peak live over the largest phase term at k=15:
            // 0.6 / 2.1 / 1.6 MiB at 256 / 96 / 2 MiB budgets (the Node paged k-sweep).
            fixed_resident_bytes: Constant::measured(
                4.0 * MIB,
                "peak live minus the largest phase term at k=15, 1 thread: 0.6 / 2.1 / 1.6 MiB at 256 / 96 / 2 MiB (Node paged k-sweep); above k=15 unmeasured in the browser",
            ),
            bytes_per_extra_thread: Constant::measured(
                2.02 * MIB,
                "(213.5 − 183.2) MiB / 15 threads, pnp_wasm_threads, k=15 resident; 2.27 MiB/thread on the paged prover at 4 threads",
            ),
            // Linear memory over peak live: 2.6 / 1.6 / 1.5 MiB at 2 / 96 /
            // 256 MiB (the Node paged k-sweep); the loader's maximum-memory formula adds its own
            // static and slack terms on top.
            process_baseline_bytes: Constant::measured(
                4.0 * MIB,
                "linear memory minus peak live: 1.5–2.6 MiB at k=15 (Node paged k-sweep); 1.6 / 3.4 / 3.6 / 5.7 MiB at k=16 / 17 / 18 / 19 on 4 threads (the Node sweep) — 4 MiB bounds the k ≤ 18 points, above which the largest phase term carries the slack",
            ),
            // One thread: one task's scratch; the compaction and the scalar
            // bytes are the same code on wasm32. Not measured per phase in
            // the browser; the k=15 peaks are the numerator's.
            msm_copy_bytes_per_row: Constant::assumed(
                160.0,
                "compaction (128) + scalar bytes (32), the same seam on wasm32; not measured per phase in the browser",
            ),
            msm_tile_bucket_bytes: Constant::assumed(
                144.0,
                "one task's bucket scratch at one thread; not measured in the browser",
            ),
            // 0.01094 ms per set-row on the resident prover, k=13..18, 1 thread
            // the blocked path; the paged prover at k=15, B = n: 24.1–35.7 s against
            // the resident 21.8 s — the same rate, with the per-proof term
            // below carrying the difference.
            ms_per_set_row: Constant::measured(
                0.01094,
                "resident prover, Node 24 on the measuring laptop, 1 thread, k=13..18, 63 sets; paged at k=15 within its spread (Node paged k-sweep)",
            ),
            ms_per_proof: Constant::measured(
                3_000.0,
                "paged k=15 walls 24.1–35.7 s at 1 thread against 22.6 s of set-row compute (Node paged k-sweep, machine load 15–25)",
            ),
            msm_share_of_compute: Constant::assumed(
                0.30,
                "29 commitments of 2^k points against the rest of the proof; not measured on this prover",
            ),
            msm_block_penalty: vec![(0, 0.0), (2, 0.30), (4, 0.45), (6, 0.80), (8, 1.50), (10, 2.50)],
            srs_decode_ns_per_point: Constant::measured(
                246.0,
                "from_raw_bytes_unchecked, serial, on the measuring laptop; the browser's single thread pays this per commitment",
            ),
            io_bandwidth_bytes_per_s: Constant::assumed(
                1.0e9,
                "OPFS measured 6–7 GB/s on 128 MiB blocks on the measuring laptop; a phone's browser unmeasured",
            ),
            thread_scaling: vec![(1, 1.00), (4, 3.71), (8, 5.89), (16, 6.70)],
        }
    }

    /// The same constants with the I/O rate **measured on this machine** (the
    /// laptop the paged tables were taken on) in place of the phone-flash assumption: [`MEASURED_NATIVE_IO_BYTES_PER_S`]
    /// for a native host, [`MEASURED_WASM_IO_BYTES_PER_S`] for a wasm one.
    /// For the calibration test and for a verdict about this machine; a
    /// phone keeps [`Calibration::native`] / [`Calibration::wasm`], whose
    /// `io_bandwidth_bytes_per_s` stays an assumption until a device is
    /// measured.
    pub fn on_this_box(mut self) -> Self {
        self.io_bandwidth_bytes_per_s = match self.host {
            Host::Native => Constant::measured(
                MEASURED_NATIVE_IO_BYTES_PER_S,
                "the measuring laptop's NVMe behind the page cache, 16 threads: the wall left over the compute line against the store's bytes at k=23..25, 7.6–19 GB/s per point, 11 GB/s pooled (the disk-only sweep)",
            ),
            Host::Wasm => Constant::measured(
                MEASURED_WASM_IO_BYTES_PER_S,
                "Node 24 over a file, pnp_wasm_threads on 4 threads: the wall left over the set-row line against the store's bytes at k=22..24, 1.9–2.1 GB/s (the Node sweep)",
            ),
        };
        self
    }

    /// The constants for the host `caps` describes: wasm when the probe
    /// carries browser facts, native otherwise.
    pub fn for_host(caps: &pnp_caps::Capabilities) -> Self {
        if caps.browser.is_some() {
            Calibration::wasm()
        } else {
            Calibration::native()
        }
    }

    /// Names of the constants that are still assumptions.
    pub fn unmeasured(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (name, c) in [
            ("fixed_resident_bytes", &self.fixed_resident_bytes),
            ("bytes_per_extra_thread", &self.bytes_per_extra_thread),
            ("process_baseline_bytes", &self.process_baseline_bytes),
            ("msm_copy_bytes_per_row", &self.msm_copy_bytes_per_row),
            ("msm_tile_bucket_bytes", &self.msm_tile_bucket_bytes),
            ("ms_per_set_row", &self.ms_per_set_row),
            ("ms_per_proof", &self.ms_per_proof),
            ("msm_share_of_compute", &self.msm_share_of_compute),
            ("srs_decode_ns_per_point", &self.srs_decode_ns_per_point),
            ("io_bandwidth_bytes_per_s", &self.io_bandwidth_bytes_per_s),
        ] {
            if !c.measured {
                out.push(name.to_string());
            }
        }
        out
    }

    /// Speedup at `threads`, interpolated between the measured points and held
    /// flat past the last one.
    pub fn thread_speedup(&self, threads: u32) -> f64 {
        interpolate(&self.thread_scaling, threads)
    }

    /// Fractional MSM overhead at `doublings` below `n`.
    pub fn msm_penalty(&self, doublings: u32) -> f64 {
        interpolate(&self.msm_block_penalty, doublings)
    }
}

fn interpolate(points: &[(u32, f64)], at: u32) -> f64 {
    let Some(&last) = points.last() else {
        return 1.0;
    };
    if at >= last.0 {
        return last.1;
    }
    let mut prev = points[0];
    if at <= prev.0 {
        return prev.1;
    }
    for &(x, y) in &points[1..] {
        if at <= x {
            let t = (at - prev.0) as f64 / (x - prev.0) as f64;
            return prev.1 + t * (y - prev.1);
        }
        prev = (x, y);
    }
    last.1
}

/// A column of `rows` elements as the store reserves it: `32·rows` rounded up
/// to the 64 KiB alignment.
pub fn column_bytes(rows: u64) -> u64 {
    (rows.saturating_mul(FIELD_BYTES))
        .div_ceil(COLUMN_ALIGN)
        .saturating_mul(COLUMN_ALIGN)
}

// ---------------------------------------------------------------------------
// The four quantities
// ---------------------------------------------------------------------------

/// The block and window sizes a budget buys, at `k` — every one from
/// [`Budget`], as `prove_paged` derives them (`paged.rs` "sizes, all from
/// the budget").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocks {
    /// `B`, rows: the transforms, the evaluations, Kate.
    pub block_rows: u64,
    /// `W`, rows: the numerator window (and the compressions), clamped to
    /// `n` as the prover clamps it.
    pub window_rows: u64,
    /// The MSM block for one column, rows: `Budget::msm_block_rows_for(n, 1)`.
    pub msm_block_rows: u64,
    /// The MSM block for a phase's advice columns committed together:
    /// `msm_block_rows_for(n, C_a)`.
    pub advice_msm_block_rows: u64,
    /// The MSM block for the quotient limbs: `msm_block_rows_for(n, qd)`.
    pub limb_msm_block_rows: u64,
    /// Whether the permuted pairs and the products are committed two a
    /// stream: `commits_in_pairs(n)`.
    pub pairs: bool,
    /// `P`, rows: the lookup permutation's passes and the sort's merge —
    /// `permute_block_rows(n)`.
    pub permute_block_rows: u64,
    /// The permutation products' block: `row_block_rows(n, 2(d−2)+1)`.
    pub products_block_rows: u64,
    /// The lookup products' block: `row_block_rows(n, 5)`.
    pub lookup_products_block_rows: u64,
    /// The permutation products' scan step where each one's commitment
    /// streams from its scan (`Budget::product_streams`), rows; 0 where
    /// the scan runs to its end and the column is committed after.
    pub products_stream_rows: u64,
    /// The same for the lookup products.
    pub lookup_products_stream_rows: u64,
    /// The linear combinations' block: `row_block_rows(n, 3)`.
    pub lincomb_block_rows: u64,
    /// One external-sort run, rows — `sort_run_rows()`, and never more than
    /// the column (the sort keys `min(run, usable)` rows).
    pub sort_run_rows: u64,
    /// One advice page, rows: the constant `2^15`.
    pub page_rows: u64,
    /// `N_b = n / B`.
    pub blocks_per_column: u64,
}

impl Blocks {
    /// Derive every size from the budget, as the prover does.
    pub fn derive(budget_bytes: u64, threads: u32, shape: &Shape, k: u32) -> Self {
        let n = 1usize << k.min(usize::BITS - 2);
        let b = Budget {
            resident_bytes: budget_bytes,
            threads: threads.max(1) as usize,
        };
        let block_rows = b.block_rows(n);
        let products_columns = 2 * shape.degree.saturating_sub(2).max(1) as usize + 1;
        let (products_stream, lookup_products_stream) =
            b.product_streams(n, &crate::estimate::phase_shape(shape));
        Blocks {
            block_rows: block_rows as u64,
            window_rows: b
                .window_rows(shape.numerator_sets() as usize, shape.reach() as usize)
                .min(n) as u64,
            msm_block_rows: b.msm_block_rows_for(n, 1) as u64,
            advice_msm_block_rows: b.msm_block_rows_for(n, shape.advice.max(1) as usize) as u64,
            limb_msm_block_rows: b.msm_block_rows_for(n, shape.limbs() as usize) as u64,
            pairs: b.commits_in_pairs(n),
            permute_block_rows: b.permute_block_rows(n) as u64,
            products_block_rows: b.row_block_rows(n, products_columns) as u64,
            lookup_products_block_rows: b.row_block_rows(n, 5) as u64,
            products_stream_rows: products_stream.unwrap_or(0) as u64,
            lookup_products_stream_rows: lookup_products_stream.unwrap_or(0) as u64,
            lincomb_block_rows: b.row_block_rows(n, 3) as u64,
            sort_run_rows: b.sort_run_rows().min(n) as u64,
            page_rows: PAGE_ROWS as u64,
            blocks_per_column: (n as u64).div_ceil(block_rows.max(1) as u64),
        }
    }
}

/// The resident floor, phase by phase.
///
/// A phase here is a stretch between two of the prover's pool drains
/// (`phase_done`): inside it every block a pass lent from the store's pool
/// stays allocated until the drain, so a phase's working set is the *sum* of
/// its passes' distinct buffers (a later pass reuses a pooled buffer only when
/// one of at least its size is free), and the floor is the *largest* phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Floor {
    /// Synthesis: the advice page cache, `C_a · 2 · 2^15 · 32`. A constant.
    pub advice_pages: u64,
    /// The advice commitment: `(32·C_a + 96 + extra)·M_{C_a}` + the SRS stage.
    pub advice_commit: u64,
    /// The lookup permutation: the compressions' bands, then the keyed sort
    /// run with its I/O block, then Pass B at 224 bytes a row beside the two
    /// commitments — the largest, with the pooled pass blocks retained.
    pub lookup_permute: u64,
    /// The permutation products: the set's columns and the inverses beside
    /// the output, the product's commitment, the transform scratch.
    pub products: u64,
    /// The lookup products: four columns beside the output, the commitment,
    /// the transform scratch.
    pub lookup_products: u64,
    /// The random polynomial's commitment beside the transform scratch.
    pub vanishing: u64,
    /// The numerator: `S·(W + 2R)·32` of bands, `128·W` of output and
    /// selectors, `80·B` of transform.
    pub numerator: u64,
    /// The quotient: the class transforms with their twiddles (`80·B`, the
    /// proof's last transforms — the scratch is freed after them), or the
    /// limbs' shared-base commitment, whichever is larger.
    pub quotient: u64,
    /// The evaluations: the `h` fold's three pooled linear-combination
    /// blocks and the random polynomial's block beside them, `128·Q_lin`.
    pub evaluations: u64,
    /// The multi-open: the sums and Kate's divisions on the same
    /// `128·Q_lin`, or one of its two commitments — never both (the pools
    /// are drained on either side of each), and no transform scratch.
    pub multi_open: u64,
    /// The largest of the phase terms, by name.
    pub largest_phase: String,
    /// The largest phase term.
    pub working_set: u64,
    /// Everything that is neither a block nor a window, plus the threads.
    pub fixed: u64,
    /// `working_set + fixed`: what the allocator will hold at its peak.
    pub total: u64,
    /// `total + process_baseline`: what a process-level meter will read.
    pub process_total: u64,
}

impl Floor {
    /// The phase terms, in the prover's order.
    pub fn phases(&self) -> [(&'static str, u64); 10] {
        [
            ("synthesis (advice pages)", self.advice_pages),
            ("advice commit", self.advice_commit),
            ("lookup permute", self.lookup_permute),
            ("products", self.products),
            ("lookup products", self.lookup_products),
            ("vanishing", self.vanishing),
            ("numerator", self.numerator),
            ("quotient", self.quotient),
            ("evaluations", self.evaluations),
            ("multi-open", self.multi_open),
        ]
    }
}

/// `memory_floor(B, W, T)`: what the paged prover holds resident — the largest
/// phase's working set plus the fixed term. The terms are reported so a
/// reader can see which phase a budget is spent on.
pub fn memory_floor(shape: &Shape, blocks: &Blocks, threads: u32, cal: &Calibration) -> Floor {
    let s = shape.numerator_sets() as u64;
    let reach = shape.reach() as u64;
    let copies = cal.msm_copy_bytes_per_row.value.max(0.0) as u64;
    let bucket = cal.msm_tile_bucket_bytes.value.max(0.0) as u64;
    // blst's tile scratch: one task per thread, `2^(w−1)` buckets each,
    // `w = log2 M − 3` capped at 16.
    let tile_scratch = |rows: u64| {
        let w = (rows.max(1).ilog2() as u64).saturating_sub(3).min(16);
        threads.max(1) as u64 * bucket * (1u64 << w.saturating_sub(1))
    };
    // One streamed MSM of `columns` polynomials at `rows` a block: the
    // scalar blocks (`columns` of them; 0 when a pooled block serves), the
    // decoded bases, the seam's and the backend's copies, the tile scratch,
    // the SRS reader's stage.
    let msm = |columns: u64, rows: u64| {
        (FIELD_BYTES * columns + BASE_BYTES + copies) * rows + tile_scratch(rows) + SRS_STAGE_BYTES
    };
    let commit = msm;
    let fft = FFT_SCRATCH_BYTES_PER_ROW * blocks.block_rows;
    let transform = TRANSFORM_BYTES_PER_ROW * blocks.block_rows;
    let b = blocks;
    let lookups = shape.lookups as u64;
    // A pair's commitment holds two scalar blocks; the products are charged
    // it whatever their count (as `Budget::phases`, which has none), the
    // lookup products where there are two of them.
    let pair = if b.pairs { 2 } else { 1 };
    let lookup_pair = if b.pairs && lookups >= 2 { 2 } else { 1 };

    let advice_pages =
        shape.advice as u64 * PAGES_PER_COLUMN as u64 * PAGE_ROWS as u64 * FIELD_BYTES;
    let advice_commit = msm(shape.advice.max(1) as u64, b.advice_msm_block_rows);
    let bands = s * (b.window_rows + 2 * reach) * FIELD_BYTES;
    let lookup_permute = if lookups == 0 {
        0
    } else {
        let run = b.sort_run_rows;
        let sort = SORT_BYTES_PER_ROW * run + FIELD_BYTES * b.permute_block_rows.min(run);
        // Pass B's blocks stay pooled while the pair is committed.
        let passes = (PERMUTE_BYTES_PER_ROW + FIELD_BYTES) * b.permute_block_rows
            + commit(pair, b.msm_block_rows);
        bands.max(sort).max(passes)
    };
    let products_columns = 2 * shape.degree.saturating_sub(2).max(1) as u64 + 1;
    // The set's columns beside the output and the block of inverses, the
    // commitment, and from the first product's IFFT on the transform scratch.
    // The product streams hold their own blocks (not the pool's) and drop
    // them before the commitment: the larger of the two, beside the kept
    // scratch (`64·B`) — the twiddles exist only inside a transform, when
    // neither the stream nor the commitment is held. A lookup's stream is
    // its four inputs and the output: five blocks. A commitment streamed
    // from its scan (`Budget::product_streams`) holds the scan's inputs at
    // its step beside it — a set's columns and permutations, a lookup's
    // four — the output block being the commitment's scalar block; the
    // prover streams only on a backend that leaves a block in flight, which
    // this model does not know, so it charges the larger of that and the
    // scan's own blocks.
    let products = if b.products_stream_rows > 0 {
        (FIELD_BYTES * (products_columns - 1) * b.products_stream_rows
            + commit(1, b.msm_block_rows))
        .max(FIELD_BYTES * (products_columns + 1) * b.products_block_rows)
            + fft
    } else {
        (FIELD_BYTES * (products_columns + 1) * b.products_block_rows)
            .max(commit(pair, b.msm_block_rows))
            + fft
    };
    let lookup_products = if lookups == 0 {
        0
    } else if b.lookup_products_stream_rows > 0 {
        (FIELD_BYTES * 4 * b.lookup_products_stream_rows + commit(1, b.msm_block_rows))
            .max(FIELD_BYTES * 5 * b.lookup_products_block_rows)
            + fft
    } else {
        (FIELD_BYTES * 5 * b.lookup_products_block_rows).max(commit(lookup_pair, b.msm_block_rows))
            + fft
    };
    let vanishing = commit(1, b.msm_block_rows.max(4096)) + fft;
    let numerator = bands + 4 * FIELD_BYTES * b.window_rows + transform;
    // The class transforms with their twiddles — the proof's last, after
    // which the prover frees the scratch — then, the pools drained, the limbs'
    // shared-base commitment: the larger of the two.
    let quotient = transform.max(msm(shape.limbs() as u64, b.limb_msm_block_rows));
    // From the `h` fold to the end every pass runs at the linear
    // combinations' block: three pooled blocks (a sum's input, its running
    // block and its output — the fold of the `q`s, and the one-pass
    // divisions that give `f` and `π`; a forward evaluation takes one of
    // them) and the random polynomial's regenerated block beside them.
    let lincomb = 4 * FIELD_BYTES * b.lincomb_block_rows;
    let evaluations = lincomb;
    // The sums, or a commitment (a fresh scalar block, the bases, the
    // copies): the prover drains its pools on either side of each of the
    // multi-open's two commitments, so the two never stack.
    let multi_open = lincomb.max(commit(1, b.msm_block_rows));

    let fixed = (cal.fixed_resident_bytes.value
        + cal.bytes_per_extra_thread.value * threads.saturating_sub(1) as f64)
        as u64;
    let mut floor = Floor {
        advice_pages,
        advice_commit,
        lookup_permute,
        products,
        lookup_products,
        vanishing,
        numerator,
        quotient,
        evaluations,
        multi_open,
        largest_phase: String::new(),
        working_set: 0,
        fixed,
        total: 0,
        process_total: 0,
    };
    let (name, working_set) = floor
        .phases()
        .into_iter()
        .max_by_key(|&(_, v)| v)
        .expect("ten phases");
    floor.largest_phase = name.to_string();
    floor.working_set = working_set;
    floor.total = working_set + fixed;
    floor.process_total = floor.total + cal.process_baseline_bytes.value.max(0.0) as u64;
    floor
}

/// The scratch and key-index bytes on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disk {
    /// The key index with both forms: `2 · C_key − N_G` columns — the
    /// install leaves out the Lagrange form of a fixed column only gates
    /// read ([`Shape::fixed_gates_only`]: 19 of zswap/spend's 37, 5 of
    /// dust/spend's 19). Persistent, reused across proofs, keyed by the
    /// artefact's digest.
    pub key_index_bytes: u64,
    /// The key index with the Lagrange form only: `C_key` columns, one extra
    /// IFFT per column per proof.
    pub key_index_lagrange_only_bytes: u64,
    /// Scratch at its peak: `(S + 2c + 2·C_a + 2Q + 4)` columns, transient.
    pub scratch_bytes: u64,
    /// The published SRS file, read in place.
    pub srs_bytes: u64,
    /// Columns at the scratch peak.
    pub scratch_columns: u64,
}

/// `scratch_bytes(shape, n)`, with the key index as its own line.
pub fn scratch_bytes(shape: &Shape, k: u32) -> Disk {
    scratch_bytes_with(shape, k, IndexForms::Both)
}

/// [`scratch_bytes`] with the key index sized for `forms`: `C_key` columns
/// Lagrange-only, `2 · C_key − N_G` both, `(2 + c) · C_key − N_G` with the
/// class forms (`N_G`, [`Shape::fixed_gates_only`]: the Lagrange forms
/// nothing reads, which an install with the coefficient forms leaves out).
pub fn scratch_bytes_with(shape: &Shape, k: u32, forms: IndexForms) -> Disk {
    let n = 1u64 << k.min(63);
    let col = column_bytes(n);
    let key_columns = shape.key_columns() as u64;
    let index_forms_per_column = match forms {
        IndexForms::LagrangeOnly => 1,
        IndexForms::Both => 2,
        IndexForms::WithClasses => 2 + shape.classes() as u64,
    };
    let unread_lagrange = if forms == IndexForms::LagrangeOnly {
        0
    } else {
        shape.fixed_gates_only as u64
    };
    let scratch_columns = shape.numerator_sets() as u64
        + 2 * shape.classes() as u64
        + 2 * shape.advice as u64
        + 2 * shape.point_sets as u64
        + 4;
    Disk {
        key_index_bytes: (index_forms_per_column * key_columns - unread_lagrange) * col,
        key_index_lagrange_only_bytes: key_columns * col,
        scratch_bytes: scratch_columns * col,
        srs_bytes: crate::srs_bytes(k),
        scratch_columns,
    }
}

/// The forms a key index holds (`pnp_keygen::Forms`, either line — this
/// crate does not link the key crate, so a host maps its `KeyHead::forms`
/// arm by arm), as the model reads them: with the class forms (`WithClasses`, the install
/// default up to `CLASS_FORMS_MAX_K`) the key columns' class transforms —
/// `c · (C_f + C_p)` of the `c · S` — are index reads the band reads already
/// count, not transforms; Lagrange-only adds one scaled IFFT per key column.
/// [`PagedForecast::new`] keeps `Both`, the index the constants were
/// calibrated against; a host that knows its index (`KeyHead::forms`) says
/// so through [`PagedForecast::with_forms`], and its plan matches what the
/// stores will move (a class index at a 1 MiB budget moved 0.455 of a `Both`
/// plan in pnp-wasm's progress test).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IndexForms {
    /// Lagrange and coefficient columns.
    #[default]
    Both,
    /// Lagrange columns only.
    LagrangeOnly,
    /// Both and the `c` class forms of every key column.
    WithClasses,
}

/// I/O per proof, in column volumes (`32·n` bytes each) by pass, and in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Io {
    /// Volumes one unscaled transform moves: 6 on the four-step path
    /// (`N_b ≥ 4`, block ≥ `√n`), 2 at `N_b = 1`, `N_b + 2·log2 N_b + 3` on
    /// the blocked-FFT path the domain keeps at `N_b = 2` or below `√n`.
    pub transform_volumes: f64,
    /// The witness IFFTs (scaled: the same 6 fused, or `+2` on the blocked-FFT path).
    pub witness_transforms: f64,
    /// The class transforms, `c · S` of them (scaled) — less the key
    /// columns' on a class index ([`IndexForms::WithClasses`]). Four volumes
    /// each where the numerator reads them in the four-step's strips
    /// ([`class_strips`]: the transform leaves out its transpose and the
    /// window loop interleaves the runs it reads anyway).
    pub class_transforms: f64,
    /// The class transforms the index holds instead (`c · (C_f + C_p)`,
    /// scaled) — 0 unless the index has the class forms.
    pub class_transforms_from_index: f64,
    /// The numerator row loop: `c · S` band reads and `c` class writes.
    pub numerator_rows: f64,
    /// The quotient's `classes_to_limbs`: `8·c` four-step, `4·c` at `N_b = 1`,
    /// `c · (N_b + 2·log2 N_b + 5)` on the blocked-FFT path.
    pub quotient: f64,
    /// Streamed MSMs: one scalar read and three volumes of bases each.
    pub commitments: f64,
    /// The external sorts, ten volumes per lookup.
    pub sorts: f64,
    /// Row maps: `compress`, the products, the trashcans, the advice pages.
    pub row_maps: f64,
    /// Evaluations: every polynomial read once.
    pub evaluations: f64,
    /// Multi-open, as the prover moves it: `S + 1` reads for the `q` folds
    /// (every opened polynomial once), `4Q + 5` for the rest — the `q`s
    /// written, read by `f`'s pass, by their evaluations and by `π`'s pass,
    /// the random term's read and write of its `q`, `f` and `π` written, `f`
    /// read by `π`'s pass — and `f`'s commitment, which [`Shape::commitments`]
    /// does not count.
    pub multi_open: f64,
    /// Everything above.
    pub total_volumes: f64,
    /// `total_volumes · 32 · n`.
    pub total_bytes: u64,
    /// Once per key, not per proof: install of both forms, `C_key · (2 +
    /// scaled transform) − N_G` volumes (no Lagrange write for a fixed
    /// column only gates read).
    pub key_install_volumes: f64,
    /// Per proof on a Lagrange-only index: one scaled IFFT per key column.
    pub lagrange_only_extra_volumes: f64,
}

/// The volumes one transform moves at this block, `(unscaled, scaled,
/// quotient per class)`: the four-step's 6 / 6 / 8 wherever `pnp-domain`
/// dispatches to it (`FOUR_STEP_MIN_LOG_BLOCKS = 2`, i.e. `N_b ≥ 4`, and a
/// block of at least `√n`), 2 / 2 / 4 at `N_b = 1`, and the blocked-FFT
/// amplification on the path the domain keeps (`N_b = 2`, a block below
/// `√n`). Measured (the disk-only sweep): 2 121 volumes of scratch I/O at k=25 with
/// `N_b = 8`; 736 at k=23 with `N_b = 2` against 530 at `N_b = 8` — the
/// blocked-FFT path is the one that costs.
pub fn transform_volumes(k: u32, blocks: &Blocks) -> (f64, f64, f64) {
    let nb = blocks.blocks_per_column.max(1) as f64;
    let log_block = blocks.block_rows.max(1).ilog2();
    let four_step = nb >= 4.0 && 2 * log_block >= k;
    if nb <= 1.0 {
        (2.0, 2.0, 4.0)
    } else if four_step {
        (6.0, 6.0, 8.0)
    } else {
        let t = nb + 2.0 * nb.log2() + 3.0;
        (t, t + 2.0, t + 2.0)
    }
}

/// `io_bytes(shape, n, B)`, from the transforms' amplification
/// ([`transform_volumes`]) and a count of every other pass. A bound:
/// zero-scalar filtering, all-zero blocks and the `commit_cols` shared base
/// read all cut below it (measured 0.97–0.99x on the deployed keys,
/// `tests/paged_peak.rs`; within 3 % of the store's counters at k=18..25 on
/// the four-step prover, the disk-only sweep).
pub fn io_bytes(shape: &Shape, k: u32, blocks: &Blocks) -> Io {
    io_bytes_with(shape, k, blocks, IndexForms::Both)
}

/// [`io_bytes`] on an index of `forms` ([`IndexForms`]): the key columns'
/// class transforms are index reads on a class index; Lagrange-only pays
/// [`Io::lagrange_only_extra_volumes`] in the total.
pub fn io_bytes_with(shape: &Shape, k: u32, blocks: &Blocks, forms: IndexForms) -> Io {
    let n = 1u64 << k.min(63);
    let (transform, scaled, quotient_per_class) = transform_volumes(k, blocks);
    let s = shape.numerator_sets() as f64;
    let c = shape.classes() as f64;
    let q = shape.point_sets as f64;
    let l = shape.lookups as f64;
    let z = shape.permutation_sets() as f64;
    let witness_transforms = shape.witness_transforms() as f64 * scaled;
    let from_index = match forms {
        IndexForms::WithClasses => shape.key_columns(),
        IndexForms::Both | IndexForms::LagrangeOnly => 0,
    };
    let class_transforms_from_index = c * from_index as f64 * scaled;
    let class_scaled = if class_strips(shape, k, blocks, forms).is_some() {
        4.0
    } else {
        scaled
    };
    let class_transforms = (shape.class_transforms() as f64 - c * from_index as f64) * class_scaled;
    let lagrange_only_extra_volumes = shape.key_columns() as f64 * scaled;
    let numerator_rows = c * s + c;
    let quotient = c * quotient_per_class;
    let commitment = 1.0 + SRS_POINT_BYTES as f64 / FIELD_BYTES as f64;
    let commitments = shape.commitments() as f64 * commitment;
    let sorts = 10.0 * l;
    let row_maps = 4.0 * l + 8.0 * z + 2.0 * shape.trashcans as f64 + 2.0 * shape.advice as f64;
    let evaluations = s + 1.0;
    let multi_open = (s + 1.0) + (4.0 * q + 5.0) + commitment;
    let total_volumes = witness_transforms
        + class_transforms
        + numerator_rows
        + quotient
        + commitments
        + sorts
        + row_maps
        + evaluations
        + multi_open
        + if forms == IndexForms::LagrangeOnly {
            lagrange_only_extra_volumes
        } else {
            0.0
        };
    Io {
        transform_volumes: transform,
        witness_transforms,
        class_transforms,
        class_transforms_from_index,
        numerator_rows,
        quotient,
        commitments,
        sorts,
        row_maps,
        evaluations,
        multi_open,
        total_volumes,
        total_bytes: (total_volumes * (FIELD_BYTES * n) as f64) as u64,
        // Every key column's Lagrange write but the `N_G` an install with
        // the coefficient forms leaves out, its copy, and its transform.
        key_install_volumes: shape.key_columns() as f64 * (2.0 + scaled)
            - shape.fixed_gates_only as f64,
        lagrange_only_extra_volumes,
    }
}

/// Whether the prover reads the class columns in the four-step's strips at
/// this shape and these blocks: `budget.rs`'s [`budget::class_strips`] —
/// the rule `pnp-prover` applies once per proof — over the bands a class
/// transforms per proof (`S`, less the key columns on a class index) with
/// the transform scratch (`2·B`) as the window pass's work area.
pub fn class_strips(
    shape: &Shape,
    k: u32,
    blocks: &Blocks,
    forms: IndexForms,
) -> Option<budget::ClassStrips> {
    let transformed = match forms {
        IndexForms::WithClasses => shape.numerator_sets().saturating_sub(shape.key_columns()),
        IndexForms::Both | IndexForms::LagrangeOnly => shape.numerator_sets(),
    };
    let block = blocks.block_rows as usize;
    budget::class_strips(
        1usize << k.min(40),
        block,
        blocks.window_rows as usize,
        shape.reach() as usize,
        transformed as usize,
        2 * block,
        budget::STRIP_UNIT_ROWS,
    )
}

/// Time per proof, term by term.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Time {
    /// The arithmetic at `threads`: `(ms_per_proof + ms_per_set_row · S · n)
    /// / speedup(T)`.
    pub compute_ms: f64,
    /// [`Io::total_bytes`] at the calibration's bandwidth.
    pub io_ms: f64,
    /// Per-block Pippenger over the MSM share of compute.
    pub msm_penalty_ms: f64,
    /// SRS decode: `commitments · n · ns/point / threads`.
    pub srs_decode_ms: f64,
    /// The sum.
    pub total_ms: f64,
    /// Doublings between `n` and the one-column MSM block, which set the
    /// penalty.
    pub msm_doublings: u32,
}

/// `paged_ms(shape, n, T, bandwidth)`.
pub fn paged_ms(
    shape: &Shape,
    k: u32,
    blocks: &Blocks,
    threads: u32,
    io: &Io,
    cal: &Calibration,
) -> Time {
    let n = (1u64 << k.min(63)) as f64;
    let threads = threads.max(1);
    let compute_ms = (cal.ms_per_proof.value
        + cal.ms_per_set_row.value * shape.numerator_sets() as f64 * n)
        / cal.thread_speedup(threads);
    let io_ms = io.total_bytes as f64 / cal.io_bandwidth_bytes_per_s.value.max(1.0) * 1000.0;
    let msm_doublings = (n as u64 / blocks.msm_block_rows.max(1)).max(1).ilog2();
    let msm_penalty_ms =
        compute_ms * cal.msm_share_of_compute.value * cal.msm_penalty(msm_doublings);
    let srs_decode_ms =
        shape.commitments() as f64 * n * cal.srs_decode_ns_per_point.value / threads as f64 / 1.0e6;
    // Rounded to the microsecond: a JSON round trip of a long mantissa is
    // not exact without serde_json's `float_roundtrip`, and a host reads the
    // answer back from JSON.
    let us = |x: f64| (x * 1000.0).round() / 1000.0;
    Time {
        compute_ms: us(compute_ms),
        io_ms: us(io_ms),
        msm_penalty_ms: us(msm_penalty_ms),
        srs_decode_ms: us(srs_decode_ms),
        total_ms: us(compute_ms + io_ms + msm_penalty_ms + srs_decode_ms),
        msm_doublings,
    }
}

/// The paged model's whole answer for one circuit on one budget.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PagedForecast {
    /// The budget the sizes were derived from.
    pub budget_bytes: u64,
    /// Threads inside a block.
    pub threads: u32,
    /// Which host's constants were used.
    pub host: Host,
    /// The sizes the budget buys.
    pub blocks: Blocks,
    /// The resident floor at those sizes.
    pub floor: Floor,
    /// `floor.total ≤ budget_bytes`.
    pub fits: bool,
    /// Scratch, the key index and the SRS.
    pub disk: Disk,
    /// Bytes moved per proof.
    pub io: Io,
    /// Wall time per proof.
    pub time: Time,
    /// Constants still awaiting the paged k-sweep.
    pub unmeasured: Vec<String>,
    /// Where the numbers came from, for a reader of the JSON.
    pub basis: String,
}

impl PagedForecast {
    /// The model for `shape` at `k` under `budget_bytes` and `threads`.
    pub fn new(shape: &Shape, k: u32, budget_bytes: u64, threads: u32, cal: &Calibration) -> Self {
        Self::with_forms(shape, k, budget_bytes, threads, cal, IndexForms::Both)
    }

    /// [`new`](Self::new) for a key index of `forms` ([`IndexForms`]): the
    /// I/O and the index on disk as that index moves and holds them. The
    /// floor and the compute terms do not change with the forms.
    pub fn with_forms(
        shape: &Shape,
        k: u32,
        budget_bytes: u64,
        threads: u32,
        cal: &Calibration,
        forms: IndexForms,
    ) -> Self {
        let threads = threads.max(1);
        let blocks = Blocks::derive(budget_bytes, threads, shape, k);
        let floor = memory_floor(shape, &blocks, threads, cal);
        let disk = scratch_bytes_with(shape, k, forms);
        let io = io_bytes_with(shape, k, &blocks, forms);
        let time = paged_ms(shape, k, &blocks, threads, &io, cal);
        PagedForecast {
            budget_bytes,
            threads,
            host: cal.host,
            fits: floor.total <= budget_bytes,
            basis: format!(
                "paged model: {} numerator sets, reach {}, c={}, qd={}, Q={} at k={k}; blocks from \
                 pnp_store::Budget (the pnp-budget crate); floor = largest phase ({}) + fixed, constants \
                 measured on the current prover ({:?}); FFT I/O on a {forms:?} index, with the MSM penalty and the SRS decode terms",
                shape.numerator_sets(),
                shape.reach(),
                shape.classes(),
                shape.limbs(),
                shape.point_sets,
                floor.largest_phase,
                cal.host
            ),
            blocks,
            floor,
            disk,
            io,
            time,
            unmeasured: cal.unmeasured(),
        }
    }

    /// The verdict sentence for the paged case.
    ///
    /// *"needs paging: ~M MiB resident at B-row blocks / T threads, S GiB
    /// scratch on `<dir>` (F GiB free), ~H hours"*. `scratch_dir` and
    /// `free_bytes` are the host's; a missing figure is said to be missing.
    pub fn verdict(&self, scratch_dir: Option<&str>, free_bytes: Option<u64>) -> String {
        let mib = self.floor.total as f64 / MIB;
        let gib = |b: u64| b as f64 / 1_073_741_824.0;
        let scratch = gib(self.disk.scratch_bytes + self.disk.key_index_bytes);
        let free = match free_bytes {
            Some(f) => format!("{:.1} GiB free", gib(f)),
            None => "free space unknown".to_string(),
        };
        let hours = self.time.total_ms / 3_600_000.0;
        let when = if hours >= 1.0 {
            format!("~{hours:.1} hours")
        } else if self.time.total_ms >= 60_000.0 {
            format!("~{:.0} min", self.time.total_ms / 60_000.0)
        } else {
            format!("~{:.0} s", self.time.total_ms / 1_000.0)
        };
        format!(
            "needs paging: ~{mib:.0} MiB resident at {}-row blocks / {} threads, {scratch:.1} GiB scratch on {} ({free}), {when}",
            self.blocks.block_rows,
            self.threads,
            scratch_dir.unwrap_or("<no scratch dir>")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shape::Arch;

    fn zswap() -> Shape {
        Arch::from_ir(true, true, true).shape().unwrap()
    }

    #[test]
    fn the_docs_worked_example_at_one_gib_on_zswap_spend_k25() {
        let b = Blocks::derive(1 << 30, 16, &zswap(), 25);
        assert_eq!(b.window_rows, 1 << 17);
        assert_eq!(b.block_rows, 1 << 22);
        assert_eq!(b.msm_block_rows, 1 << 20);
        assert_eq!(b.advice_msm_block_rows, 1 << 20);
        assert_eq!(b.limb_msm_block_rows, 1 << 20);
        assert_eq!(b.permute_block_rows, 1 << 20);
        assert_eq!(b.products_block_rows, 1 << 20);
        assert_eq!(b.lincomb_block_rows, 1 << 21);
        assert_eq!(b.sort_run_rows, (1u64 << 30) / 4 / 64);
        assert_eq!(b.page_rows, 1 << 15);
        assert_eq!(b.blocks_per_column, 8);
        let f = memory_floor(&zswap(), &b, 16, &Calibration::native());
        eprintln!(
            "1 GiB, k=25: {} = {} MiB + fixed {} MiB; phases {:?}",
            f.largest_phase,
            f.working_set >> 20,
            f.fixed >> 20,
            f.phases().map(|(n, v)| (n, v >> 20))
        );
        // The numerator at 624 MiB (bands 292 + fft 256 +
        // twiddles 64), plus the window's output and selectors.
        assert_eq!(
            f.numerator,
            72 * ((1 << 17) + 14) * 32 + 128 * (1 << 17) + 80 * (1 << 22)
        );
        assert_eq!(f.advice_pages, 2 * 9 * (1 << 15) * 32);
        // The worked example holds: the floor fits the gigabyte, at 0.64 of
        // it. It did not on the first paged prover: the multi-open held Kate's
        // two transform-sized blocks beside its three linear-combination
        // blocks, the final commitment and the transform scratch — 1 034 MiB,
        // the reason a 1 GiB total was split to a 2^21 block at k ≥ 22
        // (1.31×). The multi-open fix moved Kate and the forward
        // evaluations to the linear-combination block, drains the pools on
        // either side of each commitment and frees the scratch after the
        // quotient's transforms: the multi-open is now `max(128·Q_lin,
        // msm(1, M_1))` — 362 MiB here — and the quotient's commitment
        // (458 MiB) sits under the numerator (624,
        // `S·(W + 2R)·32 + 80·B` plus the window's output and selectors)
        // as well. What was above the numerator after that — a product
        // stream beside the kept scratch, the lookup products' term at 704
        // MiB — counted six blocks where the stream holds five and the
        // transform's twiddles beside a stream that has none; re-derived to
        // what the prover holds (618 MiB, `pnp-prover`'s `paged_peak` resolving
        // the stretch), it sits under the numerator,
        // which is the floor's phase from here to k=25.
        assert!(
            f.multi_open < f.numerator && f.quotient < f.numerator && f.evaluations < f.numerator,
            "{:?}",
            f.phases()
        );
        assert_eq!(f.largest_phase, "numerator");
        assert_eq!(f.working_set, f.numerator);
        assert!(f.total < 960 << 20, "{} MiB", f.total >> 20);
        assert!(
            (0.62..0.68).contains(&(f.total as f64 / (1u64 << 30) as f64)),
            "{}",
            f.total as f64 / (1u64 << 30) as f64
        );
        // `msm(1, 2^20)` on 16 threads: scalars, bases and copies at 288 B a
        // row, sixteen tasks' 2^15 buckets of 144 B, the 2 MiB SRS stage.
        assert_eq!(
            f.multi_open,
            (32 + 96 + 160) * (1 << 20) + 16 * 144 * (1 << 15) + (2 << 20)
        );
        assert_eq!(
            f.quotient,
            (4 * 32 + 96 + 160) * (1 << 20) + 16 * 144 * (1 << 15) + (2 << 20)
        );
        assert_eq!(f.evaluations, 4 * 32 * (1 << 21));
        // At every budget from 1 to 8 GiB at k=25 the floor fits and the
        // three re-derived phases sit under the numerator: the bands, the
        // streams and the transform scratch scale with the budget, the
        // capped commitments do not.
        for gib in [1u64, 2, 4, 8] {
            let budget = gib << 30;
            let b = Blocks::derive(budget, 16, &zswap(), 25);
            let f = memory_floor(&zswap(), &b, 16, &Calibration::native());
            let ratio = f.total as f64 / budget as f64;
            eprintln!(
                "{gib} GiB, k=25: {} at {:.2}x the budget (B = 2^{})",
                f.largest_phase,
                ratio,
                b.block_rows.ilog2()
            );
            assert!(
                f.multi_open < f.numerator
                    && f.quotient < f.numerator
                    && f.evaluations < f.numerator,
                "{:?}",
                f.phases()
            );
            assert!(f.total <= budget, "{ratio}");
            assert!((0.55..0.75).contains(&ratio), "{ratio}");
        }
    }

    /// The fastest-path measurement's k=22 row: on a 1 GiB
    /// total the split handed the prover 640 MiB (block 2^21, `N_b = 2`) and
    /// the proof was 1.31× the disk-only prover's at block n, because the
    /// floor at block 2^22 was 1 068 MiB — the multi-open's Kate blocks at
    /// the transform block beside the commitment and the transform scratch
    /// — while the disk-only sweep measured 940 MiB there. The multi-open fix's
    /// terms, pinned: at a 1 GiB budget the block is n, the floor at it is
    /// under 960 MiB (the deliverable's bound) and under the 940 MiB the
    /// old prover measured, and the multi-open and the evaluations sit under
    /// the numerator. On both the zswap/spend shape (the tables') and the
    /// proxy's (`real-k22.key`, what the self-check runs), at 16 and 4
    /// threads. The largest phase is the numerator's (624 MiB at 16
    /// threads; the product streams — five blocks beside the kept 64·B
    /// scratch, re-derived — and the commitments sit at 618),
    /// not the multi-open's, which is the point.
    #[test]
    fn at_k22_the_floor_at_block_n_fits_a_gib() {
        let n = 1u64 << 22;
        let proxy = Arch::from_ir(false, false, true).shape().unwrap();
        for (name, shape) in [("zswap/spend", zswap()), ("proxy", proxy)] {
            for threads in [16u32, 4] {
                let b = Blocks::derive(1 << 30, threads, &shape, 22);
                assert_eq!(
                    b.block_rows, n,
                    "{name}, {threads} threads: 1 GiB buys block n"
                );
                assert_eq!(b.blocks_per_column, 1);
                assert_eq!(b.msm_block_rows, 1 << 20);
                assert_eq!(b.lincomb_block_rows, 1 << 21);
                let f = memory_floor(&shape, &b, threads, &Calibration::native());
                eprintln!(
                    "1 GiB, k=22, {name}, {threads} threads: {} = {} MiB + fixed {} MiB = {} MiB; phases {:?}",
                    f.largest_phase,
                    f.working_set >> 20,
                    f.fixed >> 20,
                    f.total >> 20,
                    f.phases().map(|(n, v)| (n, v >> 20))
                );
                assert!(
                    f.total <= 960 << 20,
                    "{name}, {threads} threads: {} MiB",
                    f.total >> 20
                );
                assert!(
                    f.total < 940 << 20,
                    "{name}, {threads} threads: {} MiB is not under the sweep's 940 at block n",
                    f.total >> 20
                );
                assert!(
                    f.multi_open < f.numerator
                        && f.evaluations < f.numerator
                        && f.quotient < f.numerator,
                    "{:?}",
                    f.phases()
                );
                assert_ne!(f.largest_phase, "multi-open");
                assert_ne!(f.largest_phase, "evaluations");
                // On the tables' shape the numerator (72 bands) leads; the
                // proxy has fewer bands (588 MiB) and at 16 threads its
                // floor is a commitment beside the kept scratch (`msm(1,
                // M_1) + 64·B`, 618 MiB, the same for the four phases that
                // hold one; at 4 threads the tile scratch is smaller and
                // the numerator leads again) — under the 940 the old prover
                // measured either way.
                if name == "zswap/spend" {
                    assert_eq!(
                        f.largest_phase,
                        "numerator",
                        "{name}, {threads} threads: {:?}",
                        f.phases()
                    );
                } else {
                    assert!(
                        [
                            "numerator",
                            "lookup permute",
                            "products",
                            "lookup products",
                            "vanishing"
                        ]
                        .contains(&f.largest_phase.as_str()),
                        "{name}: {:?}",
                        f.phases()
                    );
                }
                // The two re-derived terms are the block sizes' alone: one
                // capped commitment, four linear-combination blocks.
                let tile = threads as u64 * 144 * (1 << 15);
                assert_eq!(f.multi_open, (32 + 96 + 160) * (1 << 20) + tile + (2 << 20));
                assert_eq!(f.evaluations, 4 * 32 * (1 << 21));
            }
        }
        // At 16 threads the zswap/spend floor is the split's 658 MiB
        // (`pnp-store/tests/budget.rs`, the block guard's k=22 / 1 GiB line):
        // the numerator's 624 plus the fixed 34; the product streams and
        // every commitment beside the kept scratch at 618.
        let b = Blocks::derive(1 << 30, 16, &zswap(), 22);
        let f = memory_floor(&zswap(), &b, 16, &Calibration::native());
        assert_eq!(f.total >> 20, 658);
        assert_eq!(f.largest_phase, "numerator");
        assert_eq!(
            f.numerator,
            72 * ((1 << 17) + 14) * 32 + 128 * (1 << 17) + 80 * (1 << 22)
        );
        let tile = 16 * 144 * (1 << 15);
        let msm_1 = (32 + 96 + 160) * (1 << 20) + tile + (2 << 20);
        assert_eq!(
            f.lookup_products,
            (5 * 32 * (1u64 << 21)).max(msm_1) + 64 * (1 << 22)
        );
        assert_eq!(f.products, msm_1 + 64 * (1 << 22));
        assert!(f.lookup_products < f.numerator && f.products < f.numerator);
    }

    #[test]
    fn the_floor_does_not_contain_n() {
        let cal = Calibration::native();
        let at = |k: u32| {
            let b = Blocks::derive(1 << 30, 4, &zswap(), k);
            memory_floor(&zswap(), &b, 4, &cal).total
        };
        // Above the point where every block is capped by the budget rather
        // than by n, the floor is one number.
        assert_eq!(at(22), at(25));
        assert_eq!(at(23), at(25));
        assert!(at(13) <= at(25));
        // And the page-cache term is the same number at every k.
        for k in 10..=25 {
            let b = Blocks::derive(64 << 20, 4, &zswap(), k);
            assert_eq!(
                memory_floor(&zswap(), &b, 4, &cal).advice_pages,
                9 * 2 * (1 << 15) * 32
            );
        }
    }

    #[test]
    fn the_floor_is_the_largest_phase_not_the_sum() {
        let cal = Calibration::native();
        let b = Blocks::derive(96 << 20, 16, &zswap(), 20);
        let f = memory_floor(&zswap(), &b, 16, &cal);
        let phases = f.phases();
        let sum: u64 = phases.iter().map(|p| p.1).sum();
        eprintln!(
            "96 MiB, k=20: {} = {} MiB; phases {:?}",
            f.largest_phase,
            f.working_set >> 20,
            phases.map(|(n, v)| (n, v >> 20))
        );
        assert_eq!(f.working_set, phases.iter().map(|p| p.1).max().unwrap());
        assert!(f.total < sum);
        assert_eq!(f.total, f.working_set + f.fixed);
        // A 96 MiB budget does not hold k=20: the first paged prover measured
        // 220 MiB in the multi-open at this budget (paged_peak: Kate's
        // blocks, the commitment and the transform scratch stacked), and the
        // model said so — counting the phase's blocks alone gave 0.67. The
        // multi-open fix took the stack apart (the multi-open is now one
        // commitment, 110 MiB here) and a product
        // stream, or a commitment, beside the kept transform scratch is
        // what a 96 MiB budget cannot hold at k=20: 142 MiB (the four
        // phases that hold one are equal here, `msm(1, M_1) + 64·B`).
        assert!(f.total > 96 << 20, "{} MiB at 96 MiB", f.total >> 20);
        assert!(
            ["lookup permute", "products", "lookup products", "vanishing"]
                .contains(&f.largest_phase.as_str()),
            "{}",
            f.largest_phase
        );
        assert!(f.multi_open < f.working_set && f.multi_open > 96 << 20);
    }

    #[test]
    fn scratch_at_k25_is_in_the_hundred_gib_range_the_plan_states() {
        let d = scratch_bytes(&zswap(), 25);
        let gib = |b: u64| b as f64 / 1_073_741_824.0;
        assert_eq!(d.scratch_columns, 72 + 8 + 18 + 10 + 4);
        assert!(
            (gib(d.scratch_bytes) - 112.0).abs() < 0.5,
            "{}",
            gib(d.scratch_bytes)
        );
        // 47 key columns × 2 forms, less the 19 Lagrange forms only gates read.
        assert!(
            (gib(d.key_index_bytes) - 75.0).abs() < 0.5,
            "{}",
            gib(d.key_index_bytes)
        );
        assert!((gib(d.key_index_lagrange_only_bytes) - 47.0).abs() < 0.5);
        assert_eq!(d.srs_bytes, crate::srs_bytes(25));
    }

    #[test]
    fn io_amplification_is_six_volumes_on_the_four_step_and_the_blocked_fft_elsewhere() {
        let s = zswap();
        // k=24 at blocks 2^20..2^22: N_b = 16 / 8 / 4, all ≥ √n — four-step,
        // six volumes, 8·c for the quotient (measured).
        for log_b in [20, 21, 22] {
            let b = Blocks::derive(TRANSFORM_BYTES_PER_ROW * (1 << log_b) * 2, 1, &s, 24);
            assert_eq!(b.block_rows, 1 << log_b);
            let io = io_bytes(&s, 24, &b);
            assert_eq!(io.transform_volumes, 6.0);
            assert_eq!(io.quotient, 4.0 * 8.0);
        }
        // k=23 at 2^22 is N_b = 2: the blocked-FFT path (7 / 9 / 9·c), which is
        // why a 1 GiB budget reads 390 GiB at k=23 where 256 MiB reads 287 (the disk-only sweep).
        let b = Blocks::derive(TRANSFORM_BYTES_PER_ROW * (1 << 22) * 2, 1, &s, 23);
        assert_eq!(b.block_rows, 1 << 22);
        let io = io_bytes(&s, 23, &b);
        assert_eq!(io.transform_volumes, 7.0);
        assert_eq!(io.quotient, 4.0 * 9.0);
        // N_b = 1: one read, one write.
        let b = Blocks::derive(TRANSFORM_BYTES_PER_ROW * (1 << 20) * 2, 1, &s, 20);
        assert_eq!(b.block_rows, 1 << 20);
        assert_eq!(io_bytes(&s, 20, &b).transform_volumes, 2.0);
        // At k=25 with B = 2^22: ~288 class transforms of 1 GiB each, at 4
        // volumes since the numerator reads them in strips (6 with the
        // transpose: ~2.5 TB per proof, the sweep measured 2.55 TB on the proxy).
        let b = Blocks::derive(1 << 30, 1, &s, 25);
        let io = io_bytes(&s, 25, &b);
        assert!(class_strips(&s, 25, &b, IndexForms::Both).is_some());
        assert_eq!(io.class_transforms, 288.0 * 4.0);
        let tb = io.total_bytes as f64 / 1e12;
        assert!((1.5..4.0).contains(&tb), "{tb} TB");
    }

    #[test]
    fn time_terms_are_all_present_and_scale_as_stated() {
        let cal = Calibration::native();
        let s = zswap();
        let b = Blocks::derive(1 << 30, 1, &s, 25);
        let io = io_bytes(&s, 25, &b);
        let t1 = paged_ms(&s, 25, &b, 1, &io, &cal);
        let t16 = paged_ms(&s, 25, &b, 16, &io, &cal);
        assert_eq!(t1.msm_doublings, 5);
        assert!(t1.compute_ms > t16.compute_ms * 6.0);
        assert!((t1.srs_decode_ms / t16.srs_decode_ms - 16.0).abs() < 1e-3);
        assert_eq!(t1.io_ms, t16.io_ms);
        // ~4 min of decode single-threaded at k=25.
        assert!(
            (t1.srs_decode_ms / 60_000.0 - 4.0).abs() < 0.5,
            "{} min",
            t1.srs_decode_ms / 60_000.0
        );
        assert!(t1.total_ms > t1.compute_ms + t1.io_ms);
    }

    #[test]
    fn interpolation_holds_flat_past_the_ends() {
        let cal = Calibration::native();
        assert_eq!(cal.thread_speedup(1), 1.0);
        assert_eq!(cal.thread_speedup(16), 6.70);
        assert_eq!(cal.thread_speedup(64), 6.70);
        assert!((cal.thread_speedup(2) - 1.9033).abs() < 1e-3);
        assert_eq!(cal.msm_penalty(0), 0.0);
        assert_eq!(cal.msm_penalty(4), 0.45);
        assert_eq!(cal.msm_penalty(12), 2.5);
        assert!((cal.msm_penalty(5) - 0.625).abs() < 1e-9);
    }

    #[test]
    fn the_unmeasured_list_names_what_the_sweep_replaces() {
        assert_eq!(
            Calibration::native().unmeasured(),
            vec!["msm_share_of_compute", "io_bandwidth_bytes_per_s"]
        );
        assert_eq!(
            Calibration::wasm().unmeasured(),
            vec![
                "msm_copy_bytes_per_row",
                "msm_tile_bucket_bytes",
                "msm_share_of_compute",
                "io_bandwidth_bytes_per_s"
            ]
        );
    }

    #[test]
    fn the_host_picks_the_calibration() {
        let native = pnp_caps::Capabilities::default();
        assert_eq!(Calibration::for_host(&native).host, Host::Native);
        let browser = pnp_caps::Capabilities {
            browser: Some(Default::default()),
            ..Default::default()
        };
        assert_eq!(Calibration::for_host(&browser).host, Host::Wasm);
    }
}
