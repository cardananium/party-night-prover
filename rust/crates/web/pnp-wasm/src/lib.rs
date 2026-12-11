//! The browser host: the `wasm32-unknown-unknown` module that the packages'
//! loader instantiates, proving transactions of both ledger epochs over OPFS.
//!
//! One `wasm32-unknown-unknown` module, no `wasm-bindgen`, that does the four
//! things this platform needs doing together:
//!
//! 1. **proves** — a transaction, through `pnp_tx::Prover` on the module's
//!    OPFS host ([`tx`], [`tx_v9`]); a `stand` build also proves the
//!    conformance circuits through `pnp_conformance::proof_bytes`, the entry
//!    point the committed goldens were recorded through, so "the browser
//!    reproduces `goldens/proofs.txt`" is a byte-identity claim;
//! 2. **measures** — `pnp_metrics::wasm`, which reports the module's own
//!    linear-memory high-water mark and returns `None` for everything a
//!    browser genuinely cannot answer;
//! 3. **journals** — `pnp_web::Journal`, the intent written and *flushed
//!    before* the attempt, because the browser's killers give no signal;
//! 4. **plans** — `pnp_policy`, whose most valuable output on this host is a
//!    refusal.
//!
//! # The product and the stand
//!
//! The module a wallet loads carries the transaction prover and what it needs
//! around it: the journal, the GPU bridge, the key indexes of the deployed
//! circuits, admission, planning, progress, cancel and the thread pool. The
//! `stand` feature adds what only the conformance gates, the measurement
//! harnesses and the tests use: the golden, synthetic and production-shaped
//! circuits and the entry points that prove them, the paged prover over a key
//! handle, the prepared keys, the seeded transaction entry points and the A/B
//! and diagnostic switches. `scripts/build-wasm.sh` builds the two under distinct
//! file names, and a product build contains none of those exports and links
//! neither `pnp-conformance` nor `pnp-workload`.
//!
//! # Why they are one module and not four
//!
//! Because on this platform they are one *resource*. `WebAssembly.Memory` is
//! per-instance and `memory.grow` is one-way, so a second instance is a second
//! permanent allocation, and a journal in a different instance from the prover
//! cannot see the high-water mark it is supposed to record. The measured
//! consequence is in `pnp_web::limits`.
//!
//! # The host boundary
//!
//! Everything crosses as `i32`/`u32`/`f64` and linear-memory offsets. `f64`
//! carries byte counts because it reaches JavaScript as a `Number` with no
//! BigInt on either side and is exact to 2^53 — eight petabytes.
//!
//! The one import namespace is `pnpw_host`: the five OPFS synchronous
//! access-handle calls in [`pnp_web::host`], the GPU protocol in [`gpu`] and
//! the host's CSPRNG for the sealed scratch (`pnpw_entropy`, [`paged`]). A
//! module built for a host that has no durable store simply never calls
//! [`journal_attach`], and every journalling entry point then reports that it
//! is running unjournalled rather than pretending; a host with no GPU agent
//! answers GPU requests with `UNAVAILABLE` and every MSM goes to blst.
//!
//! Imports are required at instantiation whether or not they are ever called,
//! so a host must supply the complete ABI. `packages/core/src/pnp-loader.mjs` does, with stubs
//! where it has nothing to offer, and that is the reference for anyone
//! instantiating the module themselves.

use std::sync::{Mutex, MutexGuard};

#[cfg(feature = "stand")]
use midnight_proofs::utils::SerdeFormat;
use pnp_caps::{Capabilities, Overrides};
use pnp_policy::{plan_for, plan_transaction, CircuitShape, Intent, PolicyTable, Transaction};
use pnp_web::journal::{Journal, Kind, Record};
use pnp_web::Blob;

// The measurement layer's own exports (`pnp_metrics_*`), so a wallet linking
// this one crate gets the whole host boundary.
pnp_metrics::export_wasm_metrics!();

pub mod cancel;
#[cfg(feature = "stand")]
pub mod estimate;
pub mod gpu;
pub mod paged;
#[cfg(feature = "stand")]
mod prepared;
pub mod progress;
pub mod threads;
/// The transaction —
/// `pnpw_prove_tx`, `pnpw_check_tx`, `pnpw_estimate_tx` over
/// `pnp_tx::Prover` on this module's `OpfsHost`; in every build
/// (the `tx` feature is on by default and only a name).
#[cfg(feature = "tx")]
pub mod tx;
/// Ledger 9 transaction walk over the same OPFS host and both proof lines.
#[cfg(feature = "tx")]
pub mod tx_v9;

/// Count every allocation, so `live_bytes` and `peak_live_bytes` have an
/// answer.
///
/// This is the only way to know what the prover is HOLDING on this platform.
/// `memory.size` is a high-water mark by construction — `memory.grow` has no
/// inverse — so without a counter under the allocator the module can report
/// what it has ever cost and nothing about what it costs now. That difference
/// is the whole basis for the measured finding that a four-proof transaction
/// costs the MAX of its legs rather than the sum: dlmalloc reuses freed space
/// inside the module even though the module can never hand it back, and only a
/// live-bytes counter can see that happening.
#[cfg(feature = "track-alloc")]
#[global_allocator]
static ALLOC: pnp_metrics::wasm::Tracking<std::alloc::System> =
    pnp_metrics::wasm::Tracking::new(std::alloc::System);

// ---------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------

/// The durable store, whichever one this host has.
///
/// Two variants, one code path. The OPFS handle is the only thing that exists
/// inside a proof in a browser; the file is the same mechanism the native spill
/// layer already uses, and it is what lets the journal-before-attempt sequence
/// below be tested on a machine with a test runner. They are deliberately not
/// two implementations of the sequence — only two implementations of `Blob`.
pub enum HostBlob {
    #[cfg(target_arch = "wasm32")]
    Opfs(pnp_web::host::OpfsBlob),
    #[cfg(not(target_arch = "wasm32"))]
    File(pnp_web::host::FileBlob),
    Mem(pnp_web::host::MemBlob),
}

impl Blob for HostBlob {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> pnp_web::host::Result<()> {
        match self {
            #[cfg(target_arch = "wasm32")]
            HostBlob::Opfs(b) => b.read_at(off, buf),
            #[cfg(not(target_arch = "wasm32"))]
            HostBlob::File(b) => b.read_at(off, buf),
            HostBlob::Mem(b) => b.read_at(off, buf),
        }
    }
    fn write_at(&mut self, off: u64, buf: &[u8]) -> pnp_web::host::Result<()> {
        match self {
            #[cfg(target_arch = "wasm32")]
            HostBlob::Opfs(b) => b.write_at(off, buf),
            #[cfg(not(target_arch = "wasm32"))]
            HostBlob::File(b) => b.write_at(off, buf),
            HostBlob::Mem(b) => b.write_at(off, buf),
        }
    }
    fn flush(&mut self) -> pnp_web::host::Result<()> {
        match self {
            #[cfg(target_arch = "wasm32")]
            HostBlob::Opfs(b) => b.flush(),
            #[cfg(not(target_arch = "wasm32"))]
            HostBlob::File(b) => b.flush(),
            HostBlob::Mem(b) => b.flush(),
        }
    }
    fn size(&mut self) -> pnp_web::host::Result<u64> {
        match self {
            #[cfg(target_arch = "wasm32")]
            HostBlob::Opfs(b) => b.size(),
            #[cfg(not(target_arch = "wasm32"))]
            HostBlob::File(b) => b.size(),
            HostBlob::Mem(b) => b.size(),
        }
    }
    fn truncate(&mut self, len: u64) -> pnp_web::host::Result<()> {
        match self {
            #[cfg(target_arch = "wasm32")]
            HostBlob::Opfs(b) => b.truncate(len),
            #[cfg(not(target_arch = "wasm32"))]
            HostBlob::File(b) => b.truncate(len),
            HostBlob::Mem(b) => b.truncate(len),
        }
    }
}

// ---------------------------------------------------------------------------
// Module state
// ---------------------------------------------------------------------------

/// Take a lock, ignoring poisoning.
///
/// A poisoned mutex is a native-only artefact: on `wasm32-unknown-unknown`
/// there is no unwinding, so a panic aborts the instance and nothing ever
/// observes a poisoned lock. Bricking every subsequent call on the host where
/// poisoning cannot happen, in order to model a failure mode of the host where
/// it can, is the wrong trade — the state behind these locks is a scratch
/// buffer, not an invariant.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

static JOURNAL: Mutex<Option<Journal<HostBlob>>> = Mutex::new(None);
static PROOF: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static DIGEST: Mutex<[u8; 32]> = Mutex::new([0u8; 32]);
static DIGEST_HEX: Mutex<String> = Mutex::new(String::new());
static RESULT: Mutex<String> = Mutex::new(String::new());
static INPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Error codes returned across the boundary. Negative so a caller can test
/// `< 0` without knowing the set.
pub mod err {
    pub const NO_JOURNAL: i32 = -1;
    pub const HOST: i32 = -2;
    pub const BAD_WITNESS: i32 = -3;
    pub const BAD_JSON: i32 = -4;
    /// Unknown or released prepared key.
    pub const BAD_HANDLE: i32 = -9;
    /// Release the live key before preparing another; IDs never wrap.
    pub const KEY_LIMIT: i32 = -10;
    /// The accel registry's single backend slot is already claimed.
    pub const BACKEND_TAKEN: i32 = -5;
    /// `pnpw_threads_start` on a build without the `atomics` target feature.
    pub const NO_THREADS: i32 = crate::threads::codes::NO_THREADS;
    /// `pnpw_threads_start` after something parallel already built a pool.
    pub const POOL_EXISTS: i32 = crate::threads::codes::POOL_EXISTS;
    /// The host's `pnpw_spawn` did not start a worker.
    pub const SPAWN_FAILED: i32 = crate::threads::codes::SPAWN_FAILED;
}

// ---------------------------------------------------------------------------
// The prover, journalled
// ---------------------------------------------------------------------------

/// One proof, with the intent written and flushed *before* the attempt.
///
/// This is the whole reason the journal exists on this host, and it is the
/// native journal's rule carried over unchanged: a renderer OOM kill, an MV3
/// service-worker termination and a closed tab all arrive with no signal and no
/// unwind, so the only record that can exist afterwards is one that was durable
/// before the call. `Kind::Attempt` goes down first and `Journal::append`
/// does not return until `flush` has; only then does `create_proof` run.
///
/// A module with no store attached still proves — it returns
/// [`err::NO_JOURNAL`] from [`journal_records`] rather than refusing to work —
/// because an unjournalled proof is a real configuration (a page that never
/// spawned its worker) and silently pretending to have journalled it would be
/// the failure this design exists to prevent.
///
/// `k` is supplied by the caller rather than derived. Deriving it means
/// building the circuit, and building a circuit to fill in a log field is the
/// phantom-work mistake this project already made once with `Zkir::k()` inside
/// a timed span. The host asked for a specific circuit and already knows.
///
/// `t_ms` is the host's wall clock. It is a parameter because
/// `std::time::Instant::now()` **panics** on `wasm32-unknown-unknown` with
/// "time not implemented on this platform" — the module cannot read a clock at
/// all, so the one caller that can supply it does.
///
/// Returns the proof length in bytes, or a negative code.
/// Choose the low-memory quotient path, once, before anything generates a key.
///
/// On by default here and not merely offered. This is the grow-only host: a
/// peak reached is a peak held for the life of the module, `memory.grow` has no
/// inverse, and the class-major path is measured at 28-42 % off the peak for
/// 2 % of prove time — inside the run-to-run spread. Where memory can never be
/// given back, that trade is not close.
///
/// The quotient path in force: class-major unless `pnpw_quotient_dense` was
/// called. A parameter of every proof rather than a process-wide switch, so
/// there is nothing to be "in time" for any more.
#[cfg(feature = "stand")]
fn quotient() -> pnp_prover::Quotient {
    if DENSE.load(std::sync::atomic::Ordering::Relaxed) {
        pnp_prover::Quotient::IndexMajor
    } else {
        pnp_prover::Quotient::ClassMajor
    }
}

#[cfg(feature = "stand")]
static DENSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Ask for the dense quotient instead. Must precede the first proof; returns
/// whether it was in time.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_quotient_dense() -> i32 {
    DENSE.store(true, std::sync::atomic::Ordering::Relaxed);
    1
}

#[cfg(feature = "stand")]
pub fn prove_journalled(
    witness_bytes: u32,
    seed: u64,
    tx: u32,
    step: u8,
    k: u16,
    t_ms: f64,
) -> i32 {
    run_journalled(witness_bytes, seed, tx, step, k, t_ms, || {
        pnp_conformance::proof_bytes_mode(witness_bytes, seed, quotient())
    })
}

pub(crate) fn run_journalled(
    witness_bytes: u32,
    seed: u64,
    tx: u32,
    step: u8,
    k: u16,
    t_ms: f64,
    prove: impl FnOnce() -> Option<Vec<u8>>,
) -> i32 {
    // 1. Intent, flushed, BEFORE the attempt.
    journal_attempt(witness_bytes, seed, tx, step, k, t_ms);
    // 2. The attempt. This is the call the killer lands in.
    // 3. The outcome.
    journal_outcome(tx, step, k, t_ms, prove())
}

/// The first half of [`run_journalled`], for a call that learns its `k`
/// on the way (the transaction's, from its own walk): the intent, flushed,
/// before the work the killer would land in.
pub(crate) fn journal_attempt(witness_bytes: u32, seed: u64, tx: u32, step: u8, k: u16, t_ms: f64) {
    journal_record(Record {
        kind: Kind::Attempt,
        step,
        k,
        tx,
        t_ms: t_ms as u64,
        a: witness_bytes as u64,
        b: seed,
    });
}

/// The second half: the outcome of an attempt [`journal_attempt`] recorded
/// — the proof published and its length returned, or the step's error.
pub(crate) fn journal_outcome(
    tx: u32,
    step: u8,
    k: u16,
    t_ms: f64,
    proved: Option<Vec<u8>>,
) -> i32 {
    let Some(bytes) = proved else {
        journal_record(Record {
            kind: Kind::StepErr,
            step,
            k,
            tx,
            t_ms: t_ms as u64,
            a: err::BAD_WITNESS as i64 as u64,
            b: 0,
        });
        return err::BAD_WITNESS;
    };
    let len = publish_proof(bytes);

    // The outcome, with the high-water mark as it stands now. `b` is in
    // 64 KiB pages because that is the unit the host grows in, and because
    // a page count is exact in an f64 forever.
    journal_record(Record {
        kind: Kind::StepOk,
        step,
        k,
        tx,
        t_ms: t_ms as u64,
        a: len as u64,
        b: pnp_metrics::wasm::linear_memory_pages() as u64,
    });

    len
}

fn journal_record(r: Record) {
    if let Some(j) = lock(&JOURNAL).as_mut() {
        let _ = j.append(&r.encode());
    }
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

fn caps_from_json(text: &str) -> Result<Capabilities, String> {
    let overrides: Overrides = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut caps = Capabilities::probe();
    overrides.apply(&mut caps);
    Ok(caps)
}

/// The four-proof shielded transfer, planned for the host described by JSON.
///
/// The verdict is the product. The rule is that a refusal beats a kill,
/// and on this host that is not a slogan: an MV3 service worker has no
/// synchronous durable store reachable from inside a proof, so there is nothing
/// to stream to and the honest answer is `Impossible` plus the context move
/// that would fix it.
pub fn plan_transaction_json(text: &str) -> String {
    match caps_from_json(text) {
        Ok(caps) => plan_transaction(
            &caps,
            &Transaction::midnight_shielded_transfer(),
            Intent::Interactive,
            &PolicyTable::default(),
        )
        .to_json(),
        Err(e) => format!(
            "{{\"error\":\"bad capabilities json\",\"detail\":{}}}",
            serde_json::to_string(&e).unwrap_or_else(|_| "\"\"".into())
        ),
    }
}

/// One proof at `k`, planned for the host described by JSON.
pub fn plan_one_json(text: &str, k: u32) -> String {
    let Some(circuit) = CircuitShape::try_production_shaped(k) else {
        return "{\"error\":\"unsupported circuit k (expected 0..=32)\"}".into();
    };
    match caps_from_json(text) {
        Ok(caps) => plan_for(
            &caps,
            &circuit,
            Intent::Interactive,
            &PolicyTable::default(),
        )
        .to_json(),
        Err(e) => format!(
            "{{\"error\":\"bad capabilities json\",\"detail\":{}}}",
            serde_json::to_string(&e).unwrap_or_else(|_| "\"\"".into())
        ),
    }
}

// ---------------------------------------------------------------------------
// The C ABI
// ---------------------------------------------------------------------------

/// Bumped whenever an export changes shape, so a stale loader fails loudly
/// instead of reading a pointer that now means something else.
///
/// 2 added `pnpw_gpu_install`/`pnpw_gpu_stats` and, with them, a sixth
/// `pnpw_host` import. The import is the reason this is a breaking bump rather
/// than an additive one: an import is required at instantiation whether or not
/// it is ever called, so a loader that does not supply `pnpw_gpu_msm` cannot
/// instantiate this module at all.
/// 3 added `pnpw_prove_with_srs`. Additive, but a loader that calls it against
/// an ABI-2 module gets `undefined` rather than an error, so the version is the
/// cheaper way to find out.
///
/// Still 3 after [`threads`]: it adds exports (`pnpw_threads_start`,
/// `pnpw_worker_entry`, `pnpw_threads`, `pnpw_alloc`) and, in the threads build
/// only, a seventh `pnpw_host` import (`pnpw_spawn`) plus an imported shared
/// memory. The loader stubs every import it does not recognise and supplies a
/// memory whenever the module asks for one, so an ABI-3 loader instantiates
/// both builds; a host that instantiates the module itself must supply
/// `env.memory` and `pnpw_host.pnpw_spawn` for the threads build.
/// 4 adds batch and registered-bases GPU imports (ring protocol v2).
///
/// Still 4 after admission: `pnpw_admit_head_bytes`, `pnpw_describe_key` and
/// `pnpw_admit` are exports with no new import and no memory requirement, so
/// an ABI-4 loader instantiates a module with them exactly as it did without.
/// A caller detects them the way it detects any optional export — by looking
/// for the name — which is what the loader already does for the GPU entries.
///
/// 5 adds the paged prover ([`paged`]): `pnpw_store_open`,
/// `pnpw_store_release`, `pnpw_store_stats`, `pnpw_key_install`,
/// `pnpw_key_open`, `pnpw_key_release`, `pnpw_key_store`, `pnpw_key_info`,
/// `pnpw_srs_open`, `pnpw_srs_release`, `pnpw_srs_info`,
/// `pnpw_golden_key_write`, `pnpw_prove_paged`, `pnpw_prove_paged_input`,
/// `pnpw_budget_plan` and `pnpw_paged_error`. The import set is unchanged —
/// the five `pnpw_blob_*` calls carry the key index, the SRS and the scratch
/// as they carry the journal — but the *contract* on them changed: a store
/// is now expected to read into and write from the module's linear memory
/// (`readInto`/`writeFrom` in the loader) rather than through a JavaScript
/// buffer per block, and a host that supplies its own imports should do the
/// same. A block of 128 MiB copied through a fresh `Uint8Array` is 128 MiB
/// of JavaScript heap outside the module's maximum memory (`maxPages`) every time it is read.
/// Handles (`i32`, monotonically increasing, released explicitly) are a new
/// shape of argument, which is the bump.
///
/// Still 5 after two superseded mechanisms were retired: `pnpw_real_prove_releasing`
/// and `pnpw_real_prove_spilled` (the Lagrange release and the windowed class
/// spill, both superseded by `pnpw_prove_paged`) are gone. A loader that
/// still names them finds `undefined`, as for any optional export; nothing
/// else moved.
///
/// Still 5 after the auto budget split: three
/// additive exports — `pnpw_store_open_tiered(blob_id, ram_tier)` (a scratch
/// store with a RAM tier in linear memory in front of the host blob),
/// `pnpw_budget_split(key, total_bytes, threads)` (the host's memory divided
/// between the prover's budget and the tier, `pnp_store::Budget::split` on
/// this host's calibration) and `pnpw_key_to_ram(key)` (the index copied
/// into linear memory) — and two JSON answers that grew: `pnpw_store_stats`
/// carries the RAM/disk split of a store's I/O (`ram_tier`, `ram_bytes`,
/// `ram_read`, `ram_written`, `disk_read`, `disk_written`), `pnpw_key_info`
/// says `in_ram` and `index_bytes`. A loader that does not name them proves
/// exactly as before; one that does (the repository's, whose `provePaged`
/// without a budget takes them) detects them by name.
///
/// Still 5 after the sealed scratch: the
/// scratch a store handle opens — `pnpw_store_open`, `pnpw_store_open_tiered`
/// — is a `SealedBlob` over the host blob, and the session key comes
/// through one new `pnpw_host` import, `pnpw_entropy(ptr, len) -> i32`
/// (`crypto.getRandomValues` into linear memory; `0` when filled). No
/// export changed shape. The import follows `pnpw_spawn`'s precedent
/// rather than `pnpw_gpu_msm`'s: since ABI 3 the loader stubs every import
/// it does not recognise, so a loader from before this instantiates the
/// module as before and its first scratch open throws the stub's named
/// error (`unstubbed host import pnpw_host.pnpw_entropy was called`) —
/// loud, at the call, which is what the version exists to guarantee. A host
/// that instantiates the module itself supplies `pnpw_host.pnpw_entropy`;
/// a thread worker's instance answers `-1` (a scratch is opened on the
/// entering instance). The module does not fall back to a plaintext
/// scratch when the import answers an error: the open fails and
/// `pnpw_paged_error` says why.
///
/// 6 is the prover as an application sees it: cancel, progress,
/// estimate, deadline, resume — and is one bump for the three `pnpw_host`
/// imports it calls unconditionally from the first proof on, by the rule
/// the 4→5 paragraph states for `pnpw_gpu_msm` (a loader that stubs them
/// throws at the first block of the first proof, not at a call it never
/// makes). `pnpw_cancelled() -> i32` ([`cancel`]) is read at every
/// checkpoint of the seam — once per block of every store pass and at the
/// phase boundaries; the loader answers it with `Atomics.load` on one
/// `Int32` of a `SharedArrayBuffer` the page owns when it has shared
/// memory (`crossOriginIsolated`, or Node), with `0` when it has not, and
/// gives a spawned thread's instance the same cell (`runThread`); the
/// cell's value 2 is a `provePaged({deadlineMs})` whose clock fired — a
/// deadline is a cancel from a clock, read by the same import, and adds
/// none of its own. `pnpw_progress(phase: u32, bytes_done: f64,
/// bytes_planned: f64, blocks_done: f64) -> f64` and `pnpw_event(kind:
/// u32, a: f64, b: f64)` ([`progress`]) are called from the proving thread
/// — the first no more often than ~100 ms or at a phase boundary (the
/// module throttles itself on the host clock the import returns, since it
/// has no clock of its own), the second as each event happens; byte
/// counts cross as `f64`, exact to 2^53; the loader `postMessage`s
/// `{pnpProgress}` / `{pnpEvent}` out of the worker and calls the
/// `onProgress` / `onEvent` a `provePaged` caller passed. A host that
/// instantiates the module itself supplies all three; `() => 0`,
/// `() => 0` and `() => {}` are complete implementations that never cancel
/// and report nothing. What a cancel *is* on this target: no unwinding, so
/// the checkpoint aborts the instance (`unreachable`) and the proving call
/// throws; the loader reads its own cell to tell that from a crash,
/// reports `reason: "cancelled"` (or `"deadline"`), and treats the
/// instance as condemned — closes the store's handles itself and calls
/// nothing else on it; without shared memory the loader's `AbortSignal`
/// falls back to `worker.terminate()` and reports `reason: "terminated"`.
/// The same 6 carries four additive exports, detected by name as every
/// optional export is: `pnpw_progress_snapshot()` (the snapshot as JSON,
/// for a host that polls); `pnpw_estimate(key, total_bytes: f64, threads,
/// gpu)` (the paged estimate with its band as JSON, [`estimate`]);
/// `pnpw_prove_paged_resumable(key, srs, scratch_id, journal_id, ram_tier:
/// f64, budget_bytes: f64, threads, seed: f64, mode, input_len, t_ms)` and
/// `pnpw_resume_stats()` ([`paged`]: the scratch and the
/// checkpoint journal by host blob id, sealed under the 32-byte session key
/// the input begins with; a record a killed worker left for the same key
/// index and witness is resumed, byte-identical — the key crosses as data,
/// the journal is a host blob like the scratch and the entropy is ABI 5's
/// `pnpw_entropy`, so resume adds no import, and the loader's
/// `provePaged({resumable})` refuses by name on a module without the
/// exports). No export changed shape. The production RNG of
/// `pnpw_prove_paged_input` is `ChaCha20Rng`;
/// the seeded golden paths keep `ChaCha8Rng`, so no golden moves.
///
/// Still 6 after the transaction ([`tx`]): nine additive
/// exports and no import. `pnpw_tx_attach(loc_len, prover, verifier, ir)`
/// (a built-in location's three artefacts by host blob id, the name in the
/// input buffer), `pnpw_tx_attach_srs(k, blob)`, `pnpw_tx_detach()`;
/// `pnpw_prove_tx(input_len, t_ms)` (the input buffer holds `u32 tx_len`,
/// the unproven transaction, then the keys blob `pnp_tx_host::decode_keys`
/// reads; the proven bytes at `pnpw_proof_ptr` / `pnpw_proof_len`, their
/// SHA-256 at `pnpw_digest_hex_ptr`; the root RNG from `pnpw_entropy`),
/// `pnpw_prove_tx_seeded(input_len, seed: f64, t_ms)` (the conformance
/// twin, never a real witness), `pnpw_check_tx(input_len)` (the walk
/// without proving, JSON), `pnpw_estimate_tx(input_len, total_bytes: f64,
/// threads, gpu)` (JSON), `pnpw_tx_error()`. The
/// ledger's own imports (reqwest's fetch, getrandom's `js`) are
/// wasm-bindgen placeholders the walk never calls; the loader stubs them
/// as it stubs every import it does not know, so no `pnpw_host` import is
/// added. `pnpw_progress_snapshot` gained `proofs_done` / `proofs_total`,
/// and `pnpw_event` kind 9 (`tx_proof`, a = done, b = total) marks the
/// plan and each proof's end.
///
/// Still 6 after the host seam: the transaction exports are in
/// **every** build of this module (`pnp_wasm.wasm` and
/// `pnp_wasm_threads.wasm`; the separate `pnp_wasm_tx.wasm` and the
/// interim provider are gone) and run `pnp_tx::Prover` on the module's
/// `OpfsHost` ([`tx`]): the same paged contexts, the same `PnpProvider`
/// and the same bytes as `pnp_prove_tx` natively, the proofs one after
/// another on the calling thread with the pool's rayon inside each, the
/// cell read at every checkpoint. Two
/// additive exports, no import: `pnpw_tx_host(scratch_id, journal_id,
/// total_bytes: f64)` (the pool slots the host proves on and the
/// transaction's memory budget in linear memory — `autoBudget`'s total; the
/// defaults are `POOL.scratch`, `POOL.checkpoint`, 256 MiB, and a zero
/// leaves a setting as it is) and
/// `pnpw_tx_attach_index(loc_len, index)` (the slot a location's key index
/// is installed into and reopened from across loads; without one the
/// index lives in linear memory for the instance). `pnpw_key_install` /
/// `pnpw_key_open` accept a deployed `.prover` (the network's framing) for
/// an attached location — the index is `pnp_tx::install_index`'s, the
/// same bytes as the native install's behind a 64 KiB header holding the
/// native head; the handle is at or above `tx::DEPLOYED_HANDLE_BASE` and
/// answers `pnpw_key_info` (`"deployed":true`, `location`, `slot`) and
/// `pnpw_key_release`. `pnpw_estimate_tx` is the prover's own plan on the
/// wasm calibration (the CPU backend, as natively); `pnpw_tx_error`'s codes
/// gain -27 (budget), -28 (cancelled), -29 (deadline). Everything above
/// holds unchanged.
///
/// Still 6 after scratch sealing as an option: two additive
/// exports, no import. `pnpw_scratch_sealing(mode: u32, key_len: u32) ->
/// i32` sets the instance's policy for every scratch opened from then on
/// — `pnpw_store_open`, `pnpw_store_open_tiered`, a resumable set, the
/// transaction host's slots: mode 0 is the default (a fresh key
/// per scratch from `pnpw_entropy`), 1 the host's 32-byte key at
/// `pnpw_input_ptr(32)` (`key_len` = 32; the bytes are zeroed once
/// taken), 2 plain (no cipher — the rows reach the host blob as they
/// are). `pnpw_store_open_with(blob_id: u32, ram_tier: f64, mode: u32,
/// key_len: u32) -> i32` opens one store under an explicit policy
/// (`ram_tier` 0 as `pnpw_store_open`, else as `pnpw_store_open_tiered`)
/// without touching the instance's. The default is unchanged (mode 0):
/// a loader that does not call them proves exactly as before, and the
/// proof's bytes are the same under every policy ([`paged`]'s tests).
///
/// Still 6 after the key's class forms in a store of their own:
/// one additive export, no import. `pnpw_public_store(handle: i32) -> i32`
/// names a store (a plain one, `pnpw_store_open_with(id, 0, 2, 0)`) that
/// the paged proofs of this instance write the class forms of the key's
/// fixed and permutation columns to, instead of the scratch; 0 clears it,
/// and releasing the store's handle clears it too. A loader that does not
/// call it proves exactly as before; the bytes are the same either way.
///
/// Still 6 after the digest hints: `pnpw_key_open_hinted(src: u32, index: u32,
/// hint_ptr: *const u8,
/// hint_len: u32) -> i32`, `pnpw_index_digest(handle: i32, out_ptr: *mut
/// u8) -> i32`, `pnpw_tx_attach_hinted(loc_len: u32, prover: u32,
/// verifier: u32, ir: u32, hint_ptr: *const u8, hint_len: u32) -> i32`
/// and `pnpw_tx_index_digest(loc_len: u32, out_ptr: *mut u8) -> i32` are
/// additive exports with no new import, detected by name as the admission
/// exports are. A hint is the key's `index_digest` as the host remembered
/// it from `pnpw_index_digest` / `pnpw_tx_index_digest` after a first
/// install or open, 32 bytes in linear memory (`pnpw_input_ptr` serves);
/// it is honoured only when the index's header already names it, so the
/// key is not streamed to recompute what the header states, and ignored
/// otherwise — a wrong or stale hint costs the hash it meant to save and
/// nothing else. The digest an index is keyed by is unchanged.
///
/// Still 6 with `pnpw_tx_proof_stats() -> i32` (additive, no import,
/// detected by name): the last proven transaction's proofs as JSON —
/// per proof its `prover_kind` (`"paged"` or `"resident"`, the slot's choice in
/// `pnp_tx::prover_kind`) and `pnp_tx::ProofStats`'s counters under
/// `pnpw_store_stats`'s names (`disk_read`, `disk_written`, …), so a
/// measurement can tell an in-core transaction from one that reached
/// OPFS without a store handle.
///
/// 7 is the first public cut's surface. The transaction entry points
/// `pnpw_prove_tx`, `pnpw_check_tx` and `pnpw_estimate_tx` (and
/// `pnpw_prove_tx_seeded` in a stand build) take the ledger epoch — 8 or
/// 9 — as their first argument, which replaces the `_v9` twin of every
/// transaction export: one export per call, the same names for both
/// epochs. The exports that only a conformance gate, a measurement or a
/// test uses (the golden, synthetic and production-shaped circuits, the
/// paged prover over a key handle, the prepared keys and the A/B and
/// diagnostic switches) are in the `stand` build alone. The import set is
/// unchanged.
pub const ABI_VERSION: u32 = 7;

#[no_mangle]
pub extern "C" fn pnpw_abi_version() -> u32 {
    cancel::arm();
    progress::arm();
    ABI_VERSION
}

/// The scratch cipher of this build, checked: -1 when the module seals with
/// the `chacha20poly1305` crate (no `seal-simd`), otherwise the store's
/// simd128 cipher held against that crate on `rounds` messages — 0 when
/// every one agrees in ciphertext, tag and round trip, 1 + the failing round
/// when one does not. A host's gate calls it (e2e/node/threads-gate.mjs);
/// nothing in a proof does.
#[no_mangle]
pub extern "C" fn pnpw_seal_selftest(rounds: u32) -> i32 {
    #[cfg(all(target_arch = "wasm32", feature = "seal-simd"))]
    {
        pnp_store::seal_selftest(rounds.min(1 << 20)) as i32
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "seal-simd")))]
    {
        let _ = rounds;
        -1
    }
}

/// Attach the journal to an OPFS file the host has already opened.
///
/// The host owns the open, because `createSyncAccessHandle()` is itself
/// asynchronous — only its *use* is synchronous. A proof cannot open its own
/// journal mid-run, which is why this is a separate call made before proving
/// starts.
#[no_mangle]
pub extern "C" fn pnpw_journal_attach(blob_id: u32) -> i32 {
    let _ = blob_id;
    #[cfg(target_arch = "wasm32")]
    {
        let blob = HostBlob::Opfs(pnp_web::host::OpfsBlob::new(blob_id));
        match Journal::open(blob) {
            Ok(j) => {
                let records = j.records as i32;
                *lock(&JOURNAL) = Some(j);
                records
            }
            Err(_) => err::HOST,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        err::NO_JOURNAL
    }
}

/// Attach an in-memory journal. For a host with no durable store that still
/// wants the record shape — a page that has not spawned its worker yet — and
/// for the ABI smoke test off-target. It is explicitly NOT durable, and
/// [`pnpw_journal_durable`] says so.
#[no_mangle]
pub extern "C" fn pnpw_journal_attach_memory() -> i32 {
    match Journal::open(HostBlob::Mem(Default::default())) {
        Ok(j) => {
            *lock(&JOURNAL) = Some(j);
            0
        }
        Err(_) => err::HOST,
    }
}

/// 1 if the attached journal survives this host's kill, 0 if it does not, and
/// [`err::NO_JOURNAL`] if there is none.
#[no_mangle]
pub extern "C" fn pnpw_journal_durable() -> i32 {
    match lock(&JOURNAL).as_ref() {
        None => err::NO_JOURNAL,
        Some(_) => cfg!(target_arch = "wasm32") as i32,
    }
}

/// Records that survived the last scan, or [`err::NO_JOURNAL`].
#[no_mangle]
pub extern "C" fn pnpw_journal_records() -> i32 {
    match lock(&JOURNAL).as_ref() {
        Some(j) => j.records as i32,
        None => err::NO_JOURNAL,
    }
}

/// 1 if the last scan found and discarded a partially written record — the
/// fingerprint of a kill *during* a journal write, which is a different fact
/// from a kill during a proof.
#[no_mangle]
pub extern "C" fn pnpw_journal_torn() -> i32 {
    match lock(&JOURNAL).as_ref() {
        Some(j) => j.torn_tail as i32,
        None => err::NO_JOURNAL,
    }
}

/// Flushes performed. Counted so a host can price durability by building the
/// variant without it rather than arguing about the cost.
#[no_mangle]
pub extern "C" fn pnpw_journal_flushes() -> f64 {
    match lock(&JOURNAL).as_ref() {
        Some(j) => j.flushes as f64,
        None => -1.0,
    }
}

/// Prove, journalled. See [`prove_journalled`].
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_prove(
    witness_bytes: u32,
    seed: f64,
    tx: u32,
    step: u32,
    k: u32,
    t_ms: f64,
) -> i32 {
    cancel::arm();
    progress::arm();
    let rc = prove_journalled(witness_bytes, seed as u64, tx, step as u8, k as u16, t_ms);
    progress::finish();
    rc
}

/// Prove against a published `bls_filecoin_2p<k>` SRS the host has put in the
/// input buffer.
///
/// Unjournalled and unhashed against the goldens, deliberately. The committed
/// goldens were recorded through `unsafe_setup`; a real SRS gives different
/// commitments and therefore different bytes, and comparing the two would fail
/// for the one reason that is not a defect. What this exists to establish is
/// the other invariant — that a browser produces the same bytes from the same
/// real parameters as every other host.
///
/// Returns the proof length, `err::BAD_WITNESS` for a size this build cannot
/// instantiate or an SRS too small for it, and `err::BAD_JSON` if the input
/// buffer is shorter than `srs_len`.
///
/// Read the digest with `pnpw_digest_hex_ptr` as usual; the proof bytes are at
/// `pnpw_proof_ptr`.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_prove_with_srs(srs_len: u32, witness_bytes: u32, seed: f64) -> i32 {
    let srs = std::mem::take(&mut *lock(&INPUT));
    if srs_len as usize > srs.len() {
        return err::BAD_JSON;
    }
    let Some(key) = pnp_conformance::prepared::PreparedProof::with_srs(
        witness_bytes,
        seed as u64,
        &srs[..srs_len as usize],
        quotient(),
    ) else {
        return err::BAD_WITNESS;
    };
    drop(srs);
    publish_proof(key.prove_golden(seed as u64))
}

fn publish_proof(bytes: Vec<u8>) -> i32 {
    use sha2::Digest;
    let d: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    let len = bytes.len();
    *lock(&PROOF) = bytes;
    *lock(&DIGEST) = d;
    *lock(&DIGEST_HEX) = hex(&d);
    len as i32
}

/// Lower-case hex, as the goldens and the loader write digests.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Build the keys for a circuit and throw them away, so the caller can see what
/// the SETUP half of a proof costs on its own.
///
/// The browser's high-water mark is permanent — `memory.grow` has no inverse —
/// so the only question that matters on this host is which half of the proof
/// sets it. Answering that by subtraction needs the two measured separately,
/// and `pnpw_prove` does both in one call.
///
/// Use it with `pnp_metrics_reset_peak_live` around each call. Returns 0, or
/// `err::BAD_WITNESS` for a size this build cannot instantiate.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_setup_only(witness_bytes: u32, seed: f64) -> i32 {
    if pnp_conformance::setup_only(witness_bytes, seed as u64) {
        0
    } else {
        err::BAD_WITNESS
    }
}

#[no_mangle]
pub extern "C" fn pnpw_proof_ptr() -> *const u8 {
    lock(&PROOF).as_ptr()
}

#[no_mangle]
pub extern "C" fn pnpw_proof_len() -> u32 {
    lock(&PROOF).len() as u32
}

/// 32 raw bytes: SHA-256 of the proof transcript.
#[no_mangle]
pub extern "C" fn pnpw_digest_ptr() -> *const u8 {
    lock(&DIGEST).as_ptr()
}

/// 64 ASCII bytes: the same digest, hex, so a host can compare it to
/// `goldens/proofs.txt` without touching linear memory twice.
#[no_mangle]
pub extern "C" fn pnpw_digest_hex_ptr() -> *const u8 {
    lock(&DIGEST_HEX).as_ptr()
}

/// Reserve `len` bytes for the host to write JSON into.
///
/// One buffer, reused. On a grow-only host that is not a micro-optimisation:
/// every byte allocated here is a byte the module holds for the rest of its
/// life.
#[no_mangle]
pub extern "C" fn pnpw_input_ptr(len: u32) -> *mut u8 {
    let mut buf = lock(&INPUT);
    buf.clear();
    buf.resize(len as usize, 0);
    buf.as_mut_ptr()
}

/// [`publish`] and the length, for an export that answers with JSON.
pub(crate) fn publish_text(s: String) -> i32 {
    let n = s.len() as i32;
    publish(s);
    n
}

fn publish(s: String) {
    *lock(&RESULT) = s;
}

fn input_text(len: u32) -> Option<String> {
    let buf = lock(&INPUT);
    std::str::from_utf8(&buf[..(len as usize).min(buf.len())])
        .ok()
        .map(|s| s.to_string())
}

/// Plan the four-proof transaction from the JSON in the input buffer.
#[no_mangle]
pub extern "C" fn pnpw_plan_transaction(len: u32) -> i32 {
    match input_text(len) {
        Some(t) => {
            publish(plan_transaction_json(&t));
            lock(&RESULT).len() as i32
        }
        None => err::BAD_JSON,
    }
}

/// Plan one proof at `k` from the JSON in the input buffer.
#[no_mangle]
pub extern "C" fn pnpw_plan_one(len: u32, k: u32) -> i32 {
    match input_text(len) {
        Some(t) => {
            publish(plan_one_json(&t, k));
            lock(&RESULT).len() as i32
        }
        None => err::BAD_JSON,
    }
}

// ---------------------------------------------------------------------------
// An arbitrary circuit size
// ---------------------------------------------------------------------------

/// Prove the narrow control circuit at an arbitrary `k`.
///
/// # Why this export exists
///
/// Every other proving entry point here takes a *witness size*, and the circuit
/// decides its own `k` from it: `pnp_conformance::proof_bytes_mode` has three
/// const-generic instantiations — 24 and 128 at k=13, 512 at k=15. That is
/// a fine instrument for byte-identity, which is what it was
/// built for, and a useless one for "how big a circuit fits on this host",
/// because k is not a knob.
///
/// `pnp_workload::synthetic` is the control circuit lifted from
/// `midnight-proofs/benches/plonk.rs`, and there `k` *is* the parameter. Three
/// advice and four fixed columns rather than the production shape's forty-odd,
/// so it costs roughly a third per row — which makes it the wrong
/// circuit for predicting a real proof's footprint and the right one for
/// finding a host's ceiling, since it reaches higher before it stops.
///
/// # What it does NOT do
///
/// It does not produce bytes anyone should compare to anything. The SRS is a
/// seeded trapdoor from `unsafe_setup`, the circuit is not a Midnight relation,
/// and no golden covers it. The digest is published like any other proof's
/// purely so a caller can see that two runs at the same `k` and `seed` agree.
///
/// # Failure
///
/// Returns the proof length, or [`err::BAD_WITNESS`] for a `k` outside
/// `2..=32`. **It cannot report running out of memory.** On this target an
/// allocation failure reaches the OOM handler and aborts, which is a trap, and
/// a trapped instance is dead — there is no error to return through. That is
/// not a defect to work around here: a caller finding a ceiling has to give
/// each `k` a fresh instance and read the trap as the answer, which is exactly
/// what a k sweep does.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_synthetic_prove(k: u32, seed: f64) -> i32 {
    let Some((srs, pk, circuit, rng)) = synthetic_setup(k, seed) else {
        return err::BAD_WITNESS;
    };
    publish_proof(pnp_workload::synthetic::prove(
        &srs,
        &pk,
        &circuit,
        quotient(),
        rng,
    ))
}

/// The prepared key, retained so proving can be measured without keygen in the
/// way.
///
/// A deployed circuit's key is **read**, not generated — `pnp_workload::deployed`
/// calls `read_pk`. So a figure that includes keygen answers a question no
/// wallet asks, and it is the wrong question by a large margin: keygen minus
/// the SRS is ~60 % of the peak this module reaches, and it is the
/// phase that ends the climb at k=21 while the SRS is still under 0.4 GiB.
///
/// One key at a time, released explicitly, for the same reason `prepared.rs`
/// bounds its own: retained key material is the largest thing in the module
/// and hidden eviction would make the number unattributable.
#[cfg(feature = "stand")]
static SYNTHETIC: Mutex<Option<(u32, pnp_keygen::v2::Srs, pnp_workload::synthetic::Pk)>> =
    Mutex::new(None);

/// Build the key for `k` and keep it, as a host that downloaded one would have it.
///
/// Returns 0, or [`err::BAD_WITNESS`]. Call [`pnpw_synthetic_release`] before
/// preparing a different `k`.
///
/// The caller's move after this is `pnp_metrics_reset_peak_live()`, so that
/// what [`pnpw_synthetic_prove_prepared`] then reports is the proving phase's
/// own high-water **with the key resident** — which is the memory a real
/// prover needs, and the only figure worth sizing a device against.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_synthetic_prepare(k: u32, seed: f64) -> i32 {
    let Some((srs, pk, _, _)) = synthetic_setup(k, seed) else {
        return err::BAD_WITNESS;
    };
    *lock(&SYNTHETIC) = Some((k, srs, pk));
    0
}

/// Prove from the key [`pnpw_synthetic_prepare`] retained.
///
/// Returns the proof length, or [`err::BAD_WITNESS`] when nothing is prepared.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_synthetic_prove_prepared(seed: f64) -> i32 {
    use rand_chacha::rand_core::SeedableRng;
    let guard = lock(&SYNTHETIC);
    let Some((k, srs, pk)) = guard.as_ref() else {
        return err::BAD_WITNESS;
    };
    let seed = seed as u64;
    let circuit = pnp_workload::synthetic::MyCircuit {
        a: midnight_proofs::circuit::Value::known(midnight_curves::Fq::from(seed | 1)),
        k: *k,
    };
    let bytes = pnp_workload::synthetic::prove(
        srs,
        pk,
        &circuit,
        quotient(),
        rand_chacha::ChaCha8Rng::seed_from_u64(seed ^ 0x5_DEEC_E66D),
    );
    drop(guard);
    publish_proof(bytes)
}

/// Drop the retained key.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_synthetic_release() {
    *lock(&SYNTHETIC) = None;
}

/// The store this module reaches through its `pnpw_blob_*` imports.
///
/// `None` off wasm32, where those imports do not exist: `HostBlob::File` wants
/// a path and `MemBlob` does not survive a process, and neither is what the
/// browser measurement is about. Off-target callers get [`err::HOST`] rather
/// than a blob that would quietly measure something else.
#[cfg(feature = "stand")]
pub(crate) fn host_blob(blob_id: u32) -> Option<HostBlob> {
    let _ = blob_id;
    #[cfg(target_arch = "wasm32")]
    {
        Some(HostBlob::Opfs(pnp_web::host::OpfsBlob::new(blob_id)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        None
    }
}

/// `std::io` over the host store, which is positional and has no cursor.
///
/// `Blob` is `read_at`/`write_at` on purpose — that is the shape of OPFS's
/// synchronous access handle, and the layer under it should not invent a
/// position it does not have. `write_pk`/`read_pk` want a stream, so the
/// position lives here, in the one place that needs one.
#[cfg(feature = "stand")]
pub(crate) struct BlobCursor<B: Blob> {
    pub(crate) blob: B,
    pub(crate) at: u64,
    pub(crate) len: u64,
}

#[cfg(feature = "stand")]
impl<B: Blob> std::io::Read for BlobCursor<B> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // `read_at` fills the whole slice or fails, so the clamp is here: a
        // short read at the end of the blob is normal and must not be an error.
        // Clamped in u64 before narrowing: `usize` is 32 bits here and a
        // blob above 4 GiB would otherwise read as EOF when the remainder
        // passes through 2^32 (the k ≥ 22 key files).
        let n = (self.len - self.at.min(self.len)).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.blob
            .read_at(self.at, &mut buf[..n])
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.at += n as u64;
        Ok(n)
    }
}

#[cfg(feature = "stand")]
impl<B: Blob> std::io::Write for BlobCursor<B> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.blob
            .write_at(self.at, buf)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.at += buf.len() as u64;
        self.len = self.len.max(self.at);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.blob
            .flush()
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
}

/// Build the key for `k` and write it to host blob `blob_id`, keeping nothing.
///
/// The other half of the only honest prover measurement there is. A deployed
/// circuit's key is produced once, elsewhere, and shipped; a device reads it.
/// So the question "how much memory does the PROVER need" cannot be answered in
/// a process that also generates the key — and at k=21 that is not a nicety,
/// because generation is the phase that fails while the SRS is still under
/// 0.4 GiB.
///
/// Layout: `k` as a little-endian `u32`, then the SRS, then the key, both in
/// `RawBytes`. Returns 0, or [`err::BAD_WITNESS`] / [`err::BAD_JSON`] for an
/// unusable `k` or an unwritable blob.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_synthetic_key_write(k: u32, seed: f64, blob_id: u32) -> i32 {
    use std::io::Write;
    let Some((srs, pk, _, _)) = synthetic_setup(k, seed) else {
        return err::BAD_WITNESS;
    };
    let Some(blob) = host_blob(blob_id) else {
        return err::HOST;
    };
    let mut c = BlobCursor {
        blob,
        at: 0,
        len: 0,
    };
    let ok = c.write_all(&k.to_le_bytes()).is_ok()
        && srs.write(&mut c, SerdeFormat::RawBytes).is_ok()
        && pnp_keygen::v2::write_pk(&pk, &mut c, SerdeFormat::RawBytes).is_ok()
        && c.flush().is_ok();
    if ok {
        0
    } else {
        err::BAD_JSON
    }
}

/// Read a key written by [`pnpw_synthetic_key_write`] and retain it.
///
/// This is what a device actually does, and what a capped process should be
/// asked to survive. Returns 0, or [`err::BAD_JSON`] if the blob is not a key
/// this build can read.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_synthetic_key_read(blob_id: u32) -> i32 {
    let Some(mut blob) = host_blob(blob_id) else {
        return err::HOST;
    };
    let Ok(len) = Blob::size(&mut blob) else {
        return err::BAD_JSON;
    };
    let mut c = BlobCursor { blob, at: 0, len };
    let mut kb = [0u8; 4];
    if std::io::Read::read_exact(&mut c, &mut kb).is_err() {
        return err::BAD_JSON;
    }
    let k = u32::from_le_bytes(kb);
    let Ok(srs) = pnp_keygen::v2::Srs::read(&mut c, SerdeFormat::RawBytes) else {
        return err::BAD_JSON;
    };
    let Ok(pk) = pnp_keygen::v2::read_pk::<
        _,
        pnp_workload::synthetic::MyCircuit<midnight_curves::Fq>,
    >(&mut c, SerdeFormat::RawBytes, ()) else {
        return err::BAD_JSON;
    };
    *lock(&SYNTHETIC) = Some((k, srs, pk));
    0
}

// ---------------------------------------------------------------------------
// The production-shaped circuit, prover only
// ---------------------------------------------------------------------------

/// The production-shaped key, read from the host store and retained.
///
/// `(witness bytes, k, srs, key)`. The witness length is carried because the
/// relation is what `read_pk` needs to rebuild the constraint system, and
/// because `k` follows from it rather than the other way round.
///
/// This is the shape that matters: `pnp_workload::real`'s SHA-256 preimage on
/// `ZkStdLib` is the circuit this project's memory anchors were measured on,
/// at roughly forty-odd columns against the control circuit's seven. The
/// control circuit answers "where does the address space end"; this one
/// answers "where does a real proof end", and the two are a factor of four
/// apart (measured: 203.3 MiB against 51.0 at k=15).
#[cfg(feature = "stand")]
static REAL: Mutex<Option<(usize, u32, pnp_keygen::v2::Srs, pnp_keygen::v2::Key)>> =
    Mutex::new(None);

/// Read a production-shaped key from host blob `blob_id` and retain it.
///
/// Written by `pnp-workload`'s `real_key` example, natively, because at these
/// sizes the key cannot be generated on this target at all — and because a
/// device never generates one either. Returns `k`, or [`err::BAD_JSON`].
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_real_key_read(blob_id: u32) -> i32 {
    let Some(mut blob) = host_blob(blob_id) else {
        return err::HOST;
    };
    let Ok(len) = Blob::size(&mut blob) else {
        return err::BAD_JSON;
    };
    let mut c = BlobCursor { blob, at: 0, len };
    let mut b8 = [0u8; 8];
    let mut b4 = [0u8; 4];
    if std::io::Read::read_exact(&mut c, &mut b8).is_err()
        || std::io::Read::read_exact(&mut c, &mut b4).is_err()
    {
        return err::BAD_JSON;
    }
    let bytes = u64::from_le_bytes(b8) as usize;
    let k = u32::from_le_bytes(b4);
    let Ok(srs) = pnp_keygen::v2::Srs::read(&mut c, SerdeFormat::RawBytes) else {
        return err::BAD_JSON;
    };
    let Ok(key) = pnp_keygen::v2::read_pk::<
        _,
        midnight_zk_stdlib::MidnightCircuit<'static, pnp_workload::dynamic::ShaPreImageDyn>,
    >(
        &mut c,
        SerdeFormat::RawBytes,
        pnp_workload::dynamic::params(bytes, k),
    ) else {
        return err::BAD_JSON;
    };
    *lock(&REAL) = Some((bytes, k, srs, key));
    k as i32
}

/// Prove the production-shaped circuit from the key just read.
///
/// Returns the proof length, or [`err::BAD_WITNESS`] when nothing is loaded.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_real_prove_prepared(seed: f64) -> i32 {
    use rand_chacha::rand_core::SeedableRng;
    let guard = lock(&REAL);
    let Some((bytes, k, srs, key)) = guard.as_ref() else {
        return err::BAD_WITNESS;
    };
    let seed = seed as u64;
    let proof = pnp_workload::dynamic::prove(
        *bytes,
        *k,
        srs,
        key,
        seed,
        quotient(),
        rand_chacha::ChaCha8Rng::seed_from_u64(seed ^ 0x5_DEEC_E66D),
    );
    drop(guard);
    publish_proof(proof)
}

/// Drop the retained production-shaped key.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_real_release() {
    *lock(&REAL) = None;
}

/// The setup half alone — SRS and key built, then dropped.
///
/// Same reason [`pnpw_setup_only`] exists: on a grow-only host the half that
/// sets the high-water mark is the half worth attacking, and a combined figure
/// cannot say which. Returns 0, or [`err::BAD_WITNESS`].
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_synthetic_setup(k: u32, seed: f64) -> i32 {
    match synthetic_setup(k, seed) {
        Some(_) => 0,
        None => err::BAD_WITNESS,
    }
}

/// Bytes the SRS for `2^k` occupies, so a caller can see the first ceiling
/// before it walks into it. `0` for an unsupported `k`.
///
/// `pnp_admit::srs_bytes`, not a second constant: that one is `192 * 2^k + 388`
/// and is checked against every published `bls_midnight_2p*` in
/// `pnp-admit/tests/deployed_keys.rs`. It is the *file* size, and after
/// `Srs::compact` the resident tables are the same 192 bytes per point — two
/// affine sets, `g_affine` and `g_lagrange_affine`, at 96 each — so the two
/// quantities differ by the 388-byte header and nothing else.
///
/// Worth having as a forecast rather than a trap: at k=25 this is **6.4 GiB**,
/// against a wasm32 address space of 4. The SRS alone ends the climb well
/// before the prover gets a chance to.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_synthetic_srs_bytes(k: u32) -> f64 {
    if !(2..=32).contains(&k) {
        return 0.0;
    }
    pnp_admit::srs_bytes(k) as f64
}

#[cfg(feature = "stand")]
fn synthetic_setup(
    k: u32,
    seed: f64,
) -> Option<(
    pnp_keygen::v2::Srs,
    pnp_workload::synthetic::Pk,
    pnp_workload::synthetic::MyCircuit<midnight_curves::Fq>,
    rand_chacha::ChaCha8Rng,
)> {
    use rand_chacha::rand_core::SeedableRng;
    if !(2..=32).contains(&k) {
        return None;
    }
    let seed = seed as u64;
    let (mut srs, pk) = pnp_workload::synthetic::keygen_seeded(k, seed);
    // What the shipping path does, and worth 190 MiB at k=15 on this host:
    // the projective bases are dead weight once the key is built.
    srs.compact();
    let circuit = pnp_workload::synthetic::MyCircuit {
        a: midnight_proofs::circuit::Value::known(midnight_curves::Fq::from(seed | 1)),
        k,
    };
    Some((
        srs,
        pk,
        circuit,
        rand_chacha::ChaCha8Rng::seed_from_u64(seed ^ 0x5_DEEC_E66D),
    ))
}

/// How many bytes of a `.prover` file's head to fetch before
/// [`pnpw_describe_key`]. See `pnp_admit::descriptor`.
#[no_mangle]
pub extern "C" fn pnpw_admit_head_bytes() -> u32 {
    pnp_admit::descriptor::HEAD_BYTES as u32
}

/// Describe the circuit behind a proving key from the head bytes in the input
/// buffer, the file's total size, and its gzip trailer.
///
/// `file_len` crosses as `f64` for the same reason `pnpw_prove`'s seed does:
/// this ABI is plain wasm32 with no bindgen, so a `u64` would have to be split
/// in two, and every key that exists is far inside the 2^53 a double carries
/// exactly. `gzip_isize` is the little-endian `u32` in the file's LAST FOUR
/// bytes — a second range request, eight bytes long.
///
/// Publishes a `KeyDescriptor` as JSON to the result buffer, or an
/// `{"error":...}` object; returns its length.
#[no_mangle]
pub extern "C" fn pnpw_describe_key(head_len: u32, file_len: f64, gzip_isize: u32) -> i32 {
    if !(file_len.is_finite() && (0.0..=9_007_199_254_740_992.0).contains(&file_len)) {
        return err::BAD_JSON;
    }
    let head = {
        let buf = lock(&INPUT);
        let n = (head_len as usize).min(buf.len());
        buf[..n].to_vec()
    };
    publish(pnp_admit::describe_key_json(
        &head,
        file_len as u64,
        gzip_isize,
    ));
    lock(&RESULT).len() as i32
}

/// Everything `pnpw_admit` takes, in the shape the browser already uses.
///
/// `facts` is the same [`Overrides`] object `pnpw_plan_one` and
/// `pnpw_plan_transaction` accept, and for the same reason: the module probes
/// what it can from inside wasm, and JavaScript hands in only what JavaScript
/// alone can see (`crossOriginIsolated`, `navigator.gpu`,
/// `hardwareConcurrency`). Requiring a whole `Capabilities` here would make
/// the browser the one host that has to assemble by hand what every other
/// entry point merges for it. `{}` is a valid request.
#[derive(serde::Deserialize)]
struct AdmitInput {
    #[serde(default)]
    facts: Overrides,
    descriptor: pnp_admit::KeyDescriptor,
    #[serde(default)]
    resources: pnp_admit::Resources,
    #[serde(default)]
    intent: pnp_policy::Intent,
}

/// Decide whether this host can prove that circuit, from the JSON in the input
/// buffer: `{"descriptor":…,"facts":…,"resources":…,"intent":…}`. Only
/// `descriptor` is required.
///
/// Publishes an `Admission` — the verdict, the plan and its trace, and every
/// missing item with its size — and returns its length. Never refuses: a
/// prediction that does not fit comes back as a shortfall in bytes.
#[no_mangle]
pub extern "C" fn pnpw_admit(len: u32) -> i32 {
    let Some(text) = input_text(len) else {
        return err::BAD_JSON;
    };
    let out = match serde_json::from_str::<AdmitInput>(&text) {
        Ok(input) => {
            let mut caps = Capabilities::probe();
            input.facts.apply(&mut caps);
            // The module knows its own allocator and the caller should not have
            // to say it: whatever is installed here lives inside linear memory,
            // which is `AllocatorKind::Wasm` with or without `track-alloc`.
            // Filling it in is not cosmetic — it is what lets `admit` notice
            // that this build contains no spill layer while the host (OPFS)
            // does have somewhere to spill. That is the true state of the
            // browser today and it should be said, not inferred.
            let mut resources = input.resources;
            resources.allocator_kind.get_or_insert(4);
            pnp_admit::admit(
                &input.descriptor,
                &caps,
                &resources,
                input.intent,
                &pnp_policy::PolicyTable::default(),
            )
            .to_json()
        }
        Err(e) => format!(
            "{{\"error\":\"bad admit request\",\"detail\":{}}}",
            serde_json::to_string(&e.to_string()).unwrap_or_else(|_| "\"\"".into())
        ),
    };
    publish(out);
    lock(&RESULT).len() as i32
}

#[no_mangle]
pub extern "C" fn pnpw_result_ptr() -> *const u8 {
    lock(&RESULT).as_ptr()
}

#[no_mangle]
pub extern "C" fn pnpw_result_len() -> u32 {
    lock(&RESULT).len() as u32
}

/// The installed GPU bridge, kept so [`pnpw_gpu_stats`] can read its counters
/// after ownership has gone into the accel registry.
///
/// A `&'static` and not an `Arc`: `pnp_accel` has an `impl MsmBackend for
/// &'static B` for exactly this, and the backend is meant to live as long as
/// the instance anyway — on this target the instance's death is the page's.
static BRIDGE: Mutex<Option<&'static gpu::Bridge>> = Mutex::new(None);

/// The installed bridge's `(gpu_calls, cpu_calls, gave_up)`, or `None`
/// when no bridge is installed — what the progress channel's GPU census
/// reads ([`progress`]).
pub(crate) fn bridge_stats() -> Option<(u32, u32, bool)> {
    lock(&BRIDGE).map(|b| b.stats())
}

/// Install the GPU bridge as the MSM backend.
///
/// `min_points` is the size below which the round trip is pure loss and the
/// request is never made. It is the host's number because the crossover is a
/// property of the device: measured on this project's reference hosts it sits
/// near 2^13 for a discrete GPU through Dawn and higher on a phone, and a
/// module that guessed it would be wrong on one of them. `0` means "always
/// ask".
///
/// `thread_cap` caps the CPU FALLBACK, not the GPU path. `0` leaves it default.
///
/// Returns 0 on success, [`err::BACKEND_TAKEN`] if a backend is already
/// installed — the registry's slot is claimed once, so this and
/// [`pnpw_thread_cap`] are mutually exclusive and whichever runs first wins.
/// Nothing is lost by that: a bridge installed with a `thread_cap` is the same
/// CPU backend with a GPU in front of it.
#[no_mangle]
pub extern "C" fn pnpw_gpu_install(min_points: u32, thread_cap: u32) -> i32 {
    let cap = if thread_cap == 0 {
        None
    } else {
        Some(thread_cap as usize)
    };
    let b: &'static gpu::Bridge = Box::leak(Box::new(gpu::Bridge::new(min_points as usize, cap)));
    match pnp_accel::set_backend(Box::new(b)) {
        Ok(()) => {
            *lock(&BRIDGE) = Some(b);
            // The bridge leaves a stream's block with its agent while the
            // source prepares the next, so the paged prover may stream a
            // product's commitment from its scan — until the agent is given
            // up on, when every block is blst's and nothing overlaps.
            pnp_prover::stream::set_blocks_in_flight(|| {
                bridge_stats().is_some_and(|(_, _, gave_up)| !gave_up)
            });
            0
        }
        Err(_) => err::BACKEND_TAKEN,
    }
}

/// The GPU agent and the CPU on every MSM at once from now on
/// (`pnp_accel::split`): the agent the first points of each MSM and batch,
/// the pool the rest, the two sums added — the same element, so a proof's
/// bytes do not change. `first_permille` is the agent's share before both
/// sides have been timed (0: half; held inside 50-950); after that the share
/// follows each side's points a millisecond by size class. The halves are
/// timed by the prover's clock (`pnp_prover::window::set_clock`, which the
/// host sets); in a module without threads nothing is split. Off unless
/// asked; a stream of one column (`msm_g1_blocks`) still goes to the agent
/// whole, a K-column flight's batches are split as batches are. Returns 0, or
/// [`err::BACKEND_TAKEN`] without an installed bridge or when the split is
/// on already. Additive, no import.
#[no_mangle]
pub extern "C" fn pnpw_gpu_split(first_permille: u32) -> i32 {
    let Some(b) = *lock(&BRIDGE) else {
        return err::BACKEND_TAKEN;
    };
    let first = if first_permille == 0 {
        0.5
    } else {
        f64::from(first_permille.min(1000)) / 1000.0
    };
    pnp_accel::split::set_clock(pnp_prover::window::now_ms);
    if b.set_split(first) {
        0
    } else {
        err::BACKEND_TAKEN
    }
}

/// Configure bounded transport caches and batch size before proving.
#[no_mangle]
pub extern "C" fn pnpw_gpu_configure(max_batch: u32, cache_bytes: u32) {
    if let Some(b) = *lock(&BRIDGE) {
        b.configure(max_batch, cache_bytes);
    }
}

#[no_mangle]
pub extern "C" fn pnpw_gpu_trim() {
    if let Some(b) = *lock(&BRIDGE) {
        b.trim();
    }
}

/// Ask the device whether it is worth its round trip (`gpu::Bridge::probe`):
/// one MSM of `2^log_n` points on the agent and the same on the pool. JSON
/// in the result buffer — `{"n", "gpu_ms", "cpu_ms", "answered", "agrees"}`
/// — and its length; `{"answered":false}` fields when no bridge is
/// installed or the agent did not answer. Needs `pnpw_gpu_install` first.
/// Additive, no import.
#[no_mangle]
pub extern "C" fn pnpw_gpu_probe(log_n: u32) -> i32 {
    let p = match *lock(&BRIDGE) {
        Some(b) => b.probe(log_n),
        None => gpu::Probe {
            n: 0,
            gpu_ms: 0.0,
            cpu_ms: 0.0,
            answered: false,
            agrees: false,
        },
    };
    publish_text(format!(
        "{{\"n\":{},\"gpu_ms\":{:.3},\"cpu_ms\":{:.3},\"answered\":{},\"agrees\":{}}}",
        p.n, p.gpu_ms, p.cpu_ms, p.answered, p.agrees
    ))
}

/// Ask the device from which size its transforms are worth the round trip
/// (`gpu::Bridge::probe_ntt`): the paged prover's transform of `2^log_n`
/// elements on the agent through the hook's own path and on the pool, each
/// in blocks of `kept + 1` back to back (device, pool, pool, device), every
/// block's first run apart, the means of the others, the answers compared;
/// `kept` 0 is the module's default. JSON in the result buffer
/// (`gpu::NttProbe::json`: [`pnpw_gpu_probe`]'s five fields — `n` the
/// elements, the times the means — then `kept` and every run) and its
/// length; `"answered":false` when no bridge is installed, the agent did
/// not take the transform, or the transform hook is installed already.
/// Needs `pnpw_gpu_install` first and comes before
/// [`pnpw_gpu_install_ntt`]. Additive, no import; a host that passes only
/// `log_n` passes `kept` 0.
#[no_mangle]
pub extern "C" fn pnpw_gpu_probe_ntt(log_n: u32, kept: u32) -> i32 {
    // Out of the lock before the probe: its CPU side reports its passes to
    // the progress channel, whose census reads the bridge (`bridge_stats`).
    let bridge = *lock(&BRIDGE);
    let p = match bridge {
        Some(b) => b.probe_ntt(log_n, kept as usize),
        None => gpu::NttProbe::unanswered(0, 0),
    };
    publish_text(p.json())
}

/// [`pnpw_gpu_probe_ntt`] for a class's LIST of transforms of `2^log_n`
/// elements on a host whose request carries several
/// (`gpu::Bridge::probe_ntt_many`): the device's side is the batch such a
/// list goes in on this ring — a run the request, its time divided by its
/// transforms —, the pool's the same transform one at a time. The same
/// JSON; its `"batch"` is the transforms a request of the probe carried.
/// `"answered":false` where there are no batches to ask about: no bridge,
/// the batch switch off ([`pnpw_gpu_ntt_many`] first), an agent without
/// them, a size its request does not carry two of, a batch it declined, or
/// the transform hook installed already. What a host asks at the sizes its
/// single probe gave to the pool, before [`pnpw_gpu_install_ntt`]; its
/// answer is [`pnpw_gpu_ntt_list_floor`]'s. Additive, no import.
#[no_mangle]
pub extern "C" fn pnpw_gpu_probe_ntt_many(log_n: u32, kept: u32) -> i32 {
    // Out of the lock before the probe, as `pnpw_gpu_probe_ntt`.
    let bridge = *lock(&BRIDGE);
    let p = match bridge {
        Some(b) => b.probe_ntt_many(log_n, kept as usize),
        None => gpu::NttProbe::unanswered(0, 0),
    };
    publish_text(p.json())
}

/// Give the agent up for this instance: every MSM from here on is blst's
/// (`gpu::Bridge::disable`) — what a host does after a probe the device
/// lost. 0, or [`err::BACKEND_TAKEN`] when no bridge is installed.
#[no_mangle]
pub extern "C" fn pnpw_gpu_disable() -> i32 {
    match *lock(&BRIDGE) {
        Some(b) => {
            b.disable();
            0
        }
        None => err::BACKEND_TAKEN,
    }
}

/// Route the in-memory transforms of `2^min_log_n` elements and up to the
/// GPU agent (`pnp_domain::device`): the bridge's `pnpw_gpu_ntt` over the
/// ring, the CPU for whatever the agent declines. Needs `pnpw_gpu_install`
/// first. Returns 0, [`err::BACKEND_TAKEN`] when no bridge is installed or
/// a transform hook already is.
#[no_mangle]
pub extern "C" fn pnpw_gpu_install_ntt(min_log_n: u32) -> i32 {
    let Some(b) = *lock(&BRIDGE) else {
        return err::BACKEND_TAKEN;
    };
    let hook: pnp_domain::device::Hook =
        Box::new(move |elements, count, _log_n, omega, twist| b.ntt(elements, count, omega, twist));
    if pnp_domain::device::install(hook, min_log_n) {
        0
    } else {
        err::BACKEND_TAKEN
    }
}

/// The transforms in two halves (`pnp_domain::device::install_flight`): a
/// column of a class's list, or a block of a four-step's block pass, goes
/// to the agent while the one before it is written and the one after it
/// read — `pnpw_gpu_ntt_submit` / `pnpw_gpu_ntt_wait`, at the sizes
/// `pnpw_gpu_install_ntt` took. Needs it first. 0, or
/// [`err::BACKEND_TAKEN`] with no bridge, no transform hook, or a flight
/// already installed.
#[no_mangle]
pub extern "C" fn pnpw_gpu_install_ntt_flight() -> i32 {
    let Some(b) = *lock(&BRIDGE) else {
        return err::BACKEND_TAKEN;
    };
    if pnp_domain::device::install_flight(Box::new(b)) {
        0
    } else {
        err::BACKEND_TAKEN
    }
}

/// The window loop's phases as JSON fields, whole ms, cumulative over the
/// module's proofs (`pnp_prover::window::phase_ms`): `win_bands_ms`,
/// `win_locals_ms`, `win_hook_ms`, `win_write_ms`, `win_collect_ms`; and
/// its windows left with the device (`pnp_prover::window::tail_stats`):
/// `win_left`, `win_lost` (of those, lost at the collect), `win_redone`;
/// and the last numerator's read-ahead primer (`pnp_prover::prime::last_json`):
/// `prime`, an object — not a counter — or `null`; and the products whose
/// commitments the paged prover streamed from their scans
/// (`pnp_prover::stream::products_streamed`): `products_streamed`.
fn window_phases_json() -> String {
    let (left, lost, redone) = pnp_prover::window::tail_stats();
    pnp_prover::window::PHASE_NAMES
        .iter()
        .zip(pnp_prover::window::phase_ms().iter())
        .map(|(name, ms)| format!("\"win_{name}_ms\":{}", ms.round() as u64))
        .chain([format!(
            "\"win_left\":{left},\"win_lost\":{lost},\"win_redone\":{redone}"
        )])
        .chain([format!("\"prime\":{}", pnp_prover::prime::last_json())])
        .chain([format!(
            "\"products_streamed\":{}",
            pnp_prover::stream::products_streamed()
        )])
        .collect::<Vec<_>>()
        .join(",")
}

/// What the MSM requests cost on the CPU before the agent has them
/// (`gpu::Bridge::prep_ms`), as JSON fields, whole ms, cumulative:
/// `msm_words_ms` (scalars to canonical words) and `msm_blocks_ms` (the
/// streams' blocks from their source: reads, zero scan, bases decoded).
fn msm_prep_json(b: Option<&gpu::Bridge>) -> String {
    let (words, blocks) = b.map_or((0.0, 0.0), |b| b.prep_ms());
    format!(
        "\"msm_words_ms\":{},\"msm_blocks_ms\":{}",
        words.round() as u64,
        blocks.round() as u64
    )
}

/// Route the paged prover's numerator windows to the GPU agent's program
/// interpreter (`pnp_prover::window`): the row loop compiled once per proof,
/// the bridge's `pnpw_gpu_window` over the ring piece by piece, the CPU for
/// whatever the agent declines. Needs `pnpw_gpu_install` first. Returns 0,
/// [`err::BACKEND_TAKEN`] when no bridge is installed or a window hook
/// already is.
#[no_mangle]
pub extern "C" fn pnpw_gpu_install_windows() -> i32 {
    let Some(b) = *lock(&BRIDGE) else {
        return err::BACKEND_TAKEN;
    };
    if pnp_prover::window::install_device(Box::new(b)) {
        0
    } else {
        err::BACKEND_TAKEN
    }
}

/// Let the paged prover stream each product's commitment from its scan where
/// its rule says so (`on` not 0, the default: `Budget::product_streams`, on
/// a bridge whose agent is alive), or commit every product after its scan
/// (0): `pnp_prover::stream::set_product_streams`. The same bytes either
/// way; `pnpw_gpu_stats`' `products_streamed` counts the products a proof
/// streamed. For a host's A/B on one module; additive, no import, detected
/// by name.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_product_streams(on: i32) {
    pnp_prover::stream::set_product_streams(on != 0);
}

/// Let the numerator's window loop leave a window's last pieces with the
/// agent while it reads the next window's bands (`on` not 0), or wait for
/// every window's output before the next window's bands (0, the default):
/// `pnp_prover::window::set_leave`. For a host's A/B on one module;
/// additive, no import, detected by name.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_gpu_window_leave(on: i32) {
    pnp_prover::window::set_leave(on != 0);
}

/// Let a class's list of transforms go to the agent several a request
/// (`on` not 0: `pnp_domain`'s batches, cut by what the host's ring carries
/// — `pnpw_gpu_ntt_many_capacity`), or one a request as before (0, the
/// default). 1 when the bridge is installed and the switch is set, 0 when
/// there is no bridge. For a host's A/B on one module; additive, detected
/// by name; `pnpw_gpu_stats`' `ntt_batches` / `ntt_batch_cols` /
/// `ntt_batches_refused` say what the batches did.
#[no_mangle]
pub extern "C" fn pnpw_gpu_ntt_many(on: i32) -> i32 {
    match *lock(&BRIDGE) {
        Some(b) => {
            b.set_ntt_many(on != 0);
            1
        }
        None => 0,
    }
}

/// Let a class's list of transforms of `2^min_log_n` elements and up go to
/// the agent in batches below [`pnpw_gpu_install_ntt`]'s floor too
/// (`pnp_domain::device::set_list_floor`): the sizes where one transform
/// is not worth a request and a request of several is — this device's
/// answer to [`pnpw_gpu_probe_ntt_many`]. Only lists, only in batches
/// ([`pnpw_gpu_ntt_many`] on, the flight installed): a transform no batch
/// carries stays the pool's. `u32::MAX` takes the floor back. 1 when a
/// bridge is installed and the floor is set, 0 when there is none. The same
/// bytes at any floor. Additive, no import, detected by name.
#[no_mangle]
pub extern "C" fn pnpw_gpu_ntt_list_floor(min_log_n: u32) -> i32 {
    match *lock(&BRIDGE) {
        Some(_) => {
            pnp_domain::device::set_list_floor(min_log_n);
            1
        }
        None => 0,
    }
}

#[cfg(feature = "stand")]
pub(crate) fn release_gpu_bases() {
    if let Some(b) = *lock(&BRIDGE) {
        b.clear_bases();
    }
}

/// What the bridge actually did, as JSON in the result buffer.
///
/// Reports counts rather than a boolean because "the GPU is installed" and "the
/// GPU answered anything" are different claims, and only the second one is
/// worth a performance number. A host that finds `gpu: 0` after a proof has a
/// CPU measurement wearing a GPU label.
#[no_mangle]
pub extern "C" fn pnpw_gpu_stats(len: u32) -> i32 {
    let _ = len;
    let s = match *lock(&BRIDGE) {
        Some(b) => {
            let (gpu_calls, cpu_calls, dead) = b.stats();
            let busy = b.busy_calls();
            // The streamed commitments: streams routed to the
            // agent, the blocks it answered (each also counted in `gpu`), and
            // streams that went to blst whole.
            let (streams_gpu, stream_blocks, streams_cpu) = b.stream_stats();
            // The in-memory transforms (`pnpw_gpu_install_ntt`): taken by the
            // agent, declined to the CPU; of those taken, the ones that flew
            // (`pnpw_gpu_install_ntt_flight`).
            let (ntt_gpu, ntt_cpu) = b.ntt_stats();
            let ntt_flown = b.ntt_flown();
            // Of those flown, the ones that went several a request
            // (`pnpw_gpu_ntt_many`): the requests, their transforms, and the
            // requests refused (their transforms then went one a request).
            let (ntt_batches, ntt_batch_cols, ntt_batches_refused) = b.ntt_batch_stats();
            // The numerator windows (`pnpw_gpu_install_windows`): pieces the
            // agent took, windows it declined.
            let (win_gpu, win_cpu) = b.window_stats();
            // A window left with the agent that another request took
            // first — a class's last, one inside the window loop — and
            // requests refused because another thread had left one
            // (`gpu::Bridge::land_left_window`).
            let (win_drained, win_drained_mid, win_cross) = b.window_tail_stats();
            format!(
                "{{\"installed\":true,\"gpu\":{gpu_calls},\"cpu\":{cpu_calls},\"gave_up\":{dead},\"busy\":{busy},\"streams_gpu\":{streams_gpu},\"stream_blocks\":{stream_blocks},\"streams_cpu\":{streams_cpu},\"ntt_gpu\":{ntt_gpu},\"ntt_cpu\":{ntt_cpu},\"ntt_flown\":{ntt_flown},\"ntt_batches\":{ntt_batches},\"ntt_batch_cols\":{ntt_batch_cols},\"ntt_batches_refused\":{ntt_batches_refused},\"win_gpu\":{win_gpu},\"win_cpu\":{win_cpu},\"win_drained\":{win_drained},\"win_drained_mid\":{win_drained_mid},\"win_cross\":{win_cross},{},{}}}",
                window_phases_json(),
                msm_prep_json(Some(b))
            )
        }
        None => format!("{{\"installed\":false,\"gpu\":0,\"cpu\":0,\"gave_up\":false,\"busy\":0,\"streams_gpu\":0,\"stream_blocks\":0,\"streams_cpu\":0,\"ntt_gpu\":0,\"ntt_cpu\":0,\"ntt_flown\":0,\"ntt_batches\":0,\"ntt_batch_cols\":0,\"ntt_batches_refused\":0,\"win_gpu\":0,\"win_cpu\":0,\"win_drained\":0,\"win_drained_mid\":0,\"win_cross\":0,{},{}}}", window_phases_json(), msm_prep_json(None)),
    };
    publish(s);
    lock(&RESULT).len() as i32
}

/// Cap every MSM at `n` threads. `0` restores the default.
///
/// On this target it is a statement about which C routine runs, not about
/// parallelism: blst is compiled with no threads for wasm, so a cap of 1
/// selects `blst_p1s_mult_pippenger` directly — the identical routine the
/// uncapped path reaches here. It is exported because installing the same cap
/// natively is what makes a native-vs-browser comparison a comparison of one
/// algorithm.
#[no_mangle]
pub extern "C" fn pnpw_thread_cap(n: u32) -> i32 {
    let cap = if n == 0 { None } else { Some(n as usize) };
    pnp_accel::set_backend(Box::new(pnp_accel::CpuBackend { thread_cap: cap })).is_ok() as i32
}

/// Whether this module was built with the atomics feature — i.e. whether it
/// could use threads at all given a cooperating host.
#[no_mangle]
pub extern "C" fn pnpw_built_with_atomics() -> u32 {
    cfg!(target_feature = "atomics") as u32
}

/// The one lock every unit test of this crate takes: the module's state is
/// process-wide statics (the blob store, the journal, the attached keys, the
/// proof buffers), shared by the tests of `lib.rs`, `paged.rs` and `tx.rs`
/// alike — three per-module locks let two modules' tests interleave on the
/// same store ("blob 2: read past the end").
#[cfg(test)]
pub(crate) mod test_lock {
    use std::sync::{Mutex, MutexGuard};
    static L: Mutex<()> = Mutex::new(());
    pub(crate) fn serial() -> MutexGuard<'static, ()> {
        L.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnp_web::journal::summarise;

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        crate::test_lock::serial()
    }

    /// The gate, off-target: the module's own prove path reproduces the
    /// committed golden. The browser run in `e2e/node/gate.mjs` asserts the
    /// same string against the same file, so a divergence between the two is a
    /// divergence in the *target*, not in the harness.
    #[cfg(feature = "stand")]
    #[test]
    fn the_module_prove_path_reproduces_the_committed_golden() {
        let _g = serial();
        assert_eq!(pnpw_journal_attach_memory(), 0);
        let len = prove_journalled(24, 7, 1, 0, 13, 0.0);
        assert!(len > 0, "prove failed: {len}");
        let hex = lock(&DIGEST_HEX).clone();
        let golden = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test/pnp-conformance/goldens/proofs.txt"
        ))
        .expect("the goldens file");
        let want = golden
            .lines()
            .find(|l| l.starts_with("24 7 "))
            .expect("the 24/7 golden line")
            .rsplit(' ')
            .next()
            .unwrap();
        assert_eq!(hex, want, "the module's prove path left the golden");
    }

    /// The intent is durable before the attempt, not after it. Written as an
    /// ordering assertion on the journal rather than as a comment, because the
    /// ordering is the entire property: a record appended after `create_proof`
    /// returns is a record that does not exist when the killer lands.
    #[cfg(feature = "stand")]
    #[test]
    fn the_attempt_is_journalled_before_the_proof_and_flushed() {
        let _g = serial();
        assert_eq!(pnpw_journal_attach_memory(), 0);
        let flushes_before = pnpw_journal_flushes();
        assert!(prove_journalled(24, 7, 3, 1, 13, 1234.0) > 0);

        let mut guard = lock(&JOURNAL);
        let j = guard.as_mut().unwrap();
        let records = j.read_all().unwrap();
        let decoded: Vec<Record> = records.iter().map(|r| Record::decode(r).unwrap()).collect();
        assert_eq!(decoded.len(), 2, "attempt then outcome");
        assert_eq!(decoded[0].kind, Kind::Attempt);
        assert_eq!(decoded[1].kind, Kind::StepOk);
        assert_eq!(decoded[0].tx, 3);
        assert_eq!(decoded[0].step, 1);
        assert_eq!(decoded[1].a as usize, lock(&PROOF).len());
        // Two appends, two flushes: the flush is per record and it happens
        // before `append` returns.
        assert_eq!(j.flushes as f64, flushes_before + 2.0);
    }

    /// A kill between the intent and the outcome leaves a journal that names
    /// the step that was in flight. This is the read the next launch does.
    #[test]
    fn a_journal_cut_after_the_attempt_names_the_step_in_flight() {
        let _g = serial();
        assert_eq!(pnpw_journal_attach_memory(), 0);
        journal_record(Record {
            kind: Kind::TxBegin,
            step: 0,
            k: 0,
            tx: 9,
            t_ms: 0,
            a: 4,
            b: 0,
        });
        // Two legs finished, the third was entered and never reported. That is
        // the shape a real kill leaves: the last record is an Attempt with no
        // outcome after it.
        for step in 0..2u8 {
            journal_record(Record {
                kind: Kind::StepOk,
                step,
                k: 15,
                tx: 9,
                t_ms: 10,
                a: 900,
                b: 0,
            });
        }
        journal_record(Record {
            kind: Kind::Attempt,
            step: 2,
            k: 15,
            tx: 9,
            t_ms: 20,
            a: 0,
            b: 0,
        });
        let mut guard = lock(&JOURNAL);
        let j = guard.as_mut().unwrap();
        let s = summarise(&j.read_all().unwrap());
        assert_eq!(s.next_step(), Some(2), "the step that was in flight");
        assert_eq!(s.killed_at_step, Some(2), "an attempt with no outcome");
        assert_eq!(s.killed_at_k, Some(15));
        assert!(!s.tx_done);
    }

    /// An unattached module proves and says it did not journal, rather than
    /// refusing or pretending.
    #[cfg(feature = "stand")]
    #[test]
    fn an_unjournalled_module_still_proves_and_admits_it() {
        let _g = serial();
        *lock(&JOURNAL) = None;
        assert_eq!(pnpw_journal_records(), err::NO_JOURNAL);
        assert_eq!(pnpw_journal_durable(), err::NO_JOURNAL);
        assert!(prove_journalled(24, 7, 0, 0, 13, 0.0) > 0);
        assert_eq!(pnpw_journal_records(), err::NO_JOURNAL);
    }

    /// The service worker's plan is a refusal, and it names the move that
    /// fixes it. This is the JSON the browser probe really emits.
    #[test]
    fn the_service_worker_plan_is_an_honest_refusal() {
        let json = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/mv3-service-worker.json"
        ))
        .expect("the recorded probe output");
        let plan = plan_transaction_json(&json);
        assert!(!plan.contains("\"error\""), "{plan}");
        // The wire forms, not the Rust identifiers: these are what a JS host
        // reads, so asserting the enum name would let a serde rename break the
        // embedder while this test stayed green.
        assert!(
            plan.contains("move-to-persistent-context"),
            "a service worker cannot finish this transaction inside its own \
             timeout and cannot delegate; the plan must say where the work has \
             to go: {plan}"
        );
        assert!(
            !plan.contains("\"fits\""),
            "nothing about this host justifies `fits`: no ceiling was read, so \
             the honest verdict is `tight` with the reason attached: {plan}"
        );
    }

    #[test]
    fn invalid_k_is_a_json_error_instead_of_a_wasm_trap() {
        let caps = "{\"process_cap\":1073741824}";
        for k in [33, 63, 64, u32::MAX] {
            let result: serde_json::Value = serde_json::from_str(&plan_one_json(caps, k)).unwrap();
            assert!(result.get("error").is_some(), "{result}");
            assert!(result.get("feasibility").is_none());
        }
        assert!(!plan_one_json(caps, 15).contains("\"error\""));
    }

    #[test]
    fn a_bad_capability_blob_is_an_error_not_a_default() {
        let plan = plan_transaction_json("{ this is not json ");
        assert!(plan.contains("\"error\""), "{plan}");
    }

    /// `pnpw_window_prime`: a mask of eight bits, or `0x100` for "auto";
    /// anything else is refused and leaves the switch as it was. The stats'
    /// `prime` is the last numerator's record, in valid JSON.
    #[cfg(feature = "stand")]
    #[test]
    fn the_window_primer_takes_a_mask_or_auto_and_the_stats_carry_its_record() {
        use pnp_prover::window::{prime_auto, primes};
        let _g = serial();
        assert_eq!(paged::pnpw_window_prime(0x100), 0);
        assert!(prime_auto());
        assert_eq!(primes(0), (false, false), "auto primes nothing by the mask");
        for bad in [0x101, 0x1FF, 0x200, u32::MAX] {
            assert_eq!(paged::pnpw_window_prime(bad), -1, "{bad:#x}");
            assert!(prime_auto(), "{bad:#x} moved the switch");
        }
        assert_eq!(paged::pnpw_window_prime(0xE4), 0);
        assert!(!prime_auto());
        assert_eq!(
            (primes(0), primes(1), primes(2), primes(3)),
            ((false, false), (true, false), (false, true), (true, true))
        );
        // A numerator's record as the stats carry it: the mask's, then a
        // finished trial's.
        use pnp_prover::prime::{Mode, Primer};
        let stats = || -> serde_json::Value {
            serde_json::from_str(&format!("{{{}}}", window_phases_json()))
                .expect("the window fields as JSON")
        };
        Primer::new(Mode::current(), [true, true], 64, 0, true);
        assert_eq!(
            stats()["prime"],
            serde_json::json!({ "mode": "mask", "mask": 0xE4 })
        );
        assert_eq!(paged::pnpw_window_prime(0x100), 0);
        let mut p = Primer::new(Mode::current(), [true, false], 64, 0, true);
        assert!(
            stats()["prime"].is_null(),
            "a trial under way has no record yet"
        );
        let mut state = p.state(0);
        for _ in 0..64 {
            state = p.window_read(0, if state[0] { 3.0 } else { 9.0 });
        }
        let prime = &stats()["prime"];
        assert_eq!(
            (&prime["mode"], &prime["trial"], &prime["joint"]),
            (&"auto".into(), &"done".into(), &false.into()),
            "{prime}"
        );
        assert_eq!(
            (
                &prime["scratch"]["chosen"],
                &prime["scratch"]["slots"],
                &prime["key"]["tried"]
            ),
            (&true.into(), &"PppppUuuuuuuuuPpppp".into(), &false.into()),
            "{prime}"
        );
        assert_eq!(
            prime["scratch"]["ms"].as_array().map(Vec::len),
            Some(pnp_prover::prime::TRIAL_WINDOWS),
            "{prime}"
        );
        assert_eq!(paged::pnpw_window_prime(0), 0);
    }

    /// `pnpw_product_streams`: 0 turns the paged prover's product streams
    /// off, anything else leaves them to its rule; the stats'
    /// `products_streamed` is the prover's own count, a number that only
    /// grows.
    #[cfg(feature = "stand")]
    #[test]
    fn the_product_streams_switch_reaches_the_prover_and_the_stats_carry_its_count() {
        use pnp_prover::stream::{note_product_streamed, product_streams, products_streamed};
        let _g = serial();
        let stats = || -> serde_json::Value {
            serde_json::from_str(&format!("{{{}}}", window_phases_json()))
                .expect("the window fields as JSON")
        };
        assert!(product_streams(), "the rule is the default");
        pnpw_product_streams(0);
        assert!(!product_streams(), "0 turns the streams off");
        for on in [1, 7, -1] {
            pnpw_product_streams(0);
            pnpw_product_streams(on);
            assert!(product_streams(), "{on} leaves them to the rule");
        }
        let before = products_streamed();
        assert_eq!(
            stats()["products_streamed"].as_u64(),
            Some(u64::from(before))
        );
        note_product_streamed();
        assert_eq!(
            stats()["products_streamed"].as_u64(),
            Some(u64::from(before) + 1),
            "the field is the prover's count"
        );
    }
}
