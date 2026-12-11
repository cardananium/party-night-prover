//! The native context for ZKIR 2.1 circuits on the 0.7 proof line: prepare,
//! prove, info, stats and release.
//!
//! The artefact paths are trusted application configuration. They are not
//! taken from the `key_location` of the witness. All parsing is bounded. A
//! context owns its decoded material and does not reread the paths on prove.
//!
//! One handle type covers two provers.
//!
//! The **paged** context serves every ABI version and every budget:
//!
//! * It installs the proving key as a key index on disk beside the artefact,
//!   once per artefact digest, and opens the SRS file paged.
//! * It proves through `prove_paged` over a scratch store in `scratch_dir`.
//!   The store is a RAM tier first (`TieredBlob`), with sealed temp files
//!   beneath it.
//! * With `resident_budget_bytes = 0` the context derives the budget from
//!   the device (`auto.rs`). This is the default, and what ABI version 1
//!   amounts to. The memory budget is the memory reading of the device less
//!   the reserve of the policy, capped by `memory_bytes`. The context splits
//!   it into the resident budget of the blocks and the RAM tier. When the
//!   tier covers the scratch and the key index, the context holds the key
//!   index in memory too. A proof then does no disk I/O, and the journal
//!   records that in bytes.
//! * With a non-zero `resident_budget_bytes`, that number is the resident
//!   budget of the blocks, and the tier is what `memory_bytes` leaves.
//! * The plan admits the context against the paged model (the memory floor
//!   of `pnp-admit`), not against the resident envelope.
//!
//! The **resident** context decodes the key and the SRS into memory and
//! proves through `pnp_prover::v1::prove`. It is selected by
//! `PNP_RESIDENT_PROVER=1` in the environment or by
//! `PNP_CONTEXT_FLAG_RESIDENT_PROVER` in the flags word of the config
//! (`auto::choose_prover_kind`, the rule in `pnp_tx::prover_kind`). Unasked, it runs in
//! one case only, which `auto.rs` describes: the device has no room for the
//! key index and the resident forecast fits. An explicit resident budget
//! always selects the paged prover, because the application sized its
//! blocks.
//!
//! The `prover_kind` line of the journal records which prover ran and why. The
//! proof bytes are the same with either.
use crate::{
    auto::{self, BudgetSource},
    paged::{self, Shape, F},
    *,
};
use midnight_proofs_v1::{
    circuit::Value,
    transcript::{CircuitTranscript, Transcript},
    utils::SerdeFormat,
};
use midnight_serialize::{tagged_deserialize, Deserializable, Tagged};
use midnight_transient_crypto::{
    curve::Fr,
    proofs::{Proof, ProofPreimage, ProverKey, VerifierKey, PARAMS_VERIFIER},
};
use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
use midnight_zkir::IrSource;
use pnp_keygen::v1::{
    index_digest, index_digest_of_file_with, install_pk, read_head, read_pk, Forms, Key, KeyHead,
    PagedSrs, Srs, SrsSource,
};
use pnp_store::{Blob, Budget, FileBlob, MemBlob, Scratch, Store, TieredBlob};
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use std::{
    fs::File,
    io::{BufReader, Read},
    path::PathBuf,
    sync::Mutex,
};

const MAX_PROOF: usize = 1 << 20;
const MAX_IR: u64 = pnp_tx::context::MAX_IR as u64;
/// The file name of the journal of a paged context, in `scratch_dir`.
///
/// The journal is one JSON object per line, fsynced. A proof that the OS
/// killed is therefore on record with its budget.
pub const PNP_CONTEXT_JOURNAL: &str = "pnp-context.journal";

struct CheckedReader<R> {
    inner: R,
    since_check: usize,
}
impl<R> CheckedReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            since_check: 1 << 20,
        }
    }
}
impl<R: Read> Read for CheckedReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.since_check >= 1 << 20 {
            pnp_accel::execution::checkpoint();
            self.since_check = 0;
        }
        let n = self.inner.read(out)?;
        self.since_check += n;
        Ok(n)
    }
}

/// The configuration of a context, in layout versions 1 to 3.
///
/// The paths are UTF-8, NUL-terminated and borrowed only during prepare.
///
/// ABI version 2 appends the fields of the paged prover. An application
/// that sets `abi_version = 1` may pass the version-1 prefix alone: the
/// fields from `scratch_dir` down are not read. It gets the **auto**
/// context: the paged prover with a budget derived from the device, and the
/// scratch under the process's temp directory. The proof bytes are the same
/// as before.
///
/// Version 2 with `resident_budget_bytes = 0` is the auto context too, and
/// `scratch_dir` may be NULL (the temp directory). With a non-zero
/// `resident_budget_bytes` it is the paged context at exactly that budget,
/// and `scratch_dir` must name a writable directory. The resident prover is
/// selected by the flags word (`PNP_CONTEXT_FLAG_RESIDENT_PROVER`) or by
/// `PNP_RESIDENT_PROVER=1`.
///
/// ABI version 3 appends `deadline_ms`.
///
/// Every version follows one struct-size rule. The version is the first
/// word, and the struct is read only as far as the layout of that version
/// reaches: 64 bytes of `ConfigV1`, 96 of `ConfigV2`, 104 of this struct. An
/// application compiled against an older header, which passes a shorter
/// struct, is therefore not read past its end. A version-2 application may
/// keep passing 96 bytes and gets no deadline. `pnp.h` states the rule
/// beside the struct.
#[repr(C)]
pub struct PnpContextConfig {
    pub abi_version: u32,
    pub k: u32,
    /// The memory budget of the whole job, including the retained context
    /// and the buffers of the selected GPU backend.
    ///
    /// 0 (version 2) means what the device allows: the auto context reads
    /// the memory of the device, and that reading is the limit of the
    /// cooperative meter. A non-zero value caps both the budget and the
    /// meter.
    pub memory_bytes: u64,
    pub max_witness_bytes: u64,
    pub key_location: *const c_char,
    pub ir_path: *const c_char,
    pub prover_path: *const c_char,
    pub verifier_path: *const c_char,
    pub srs_path: *const c_char,
    // ----- version 2 -----
    /// The directory for the scratch store of a proof and for the journal
    /// of the context.
    ///
    /// The scratch is sealed temp files, unlinked after every proof. The key
    /// index goes here too when the directory of the artefact is not
    /// writable. NULL with `resident_budget_bytes = 0` means the process's
    /// temp directory.
    pub scratch_dir: *const c_char,
    /// The resident budget: bytes the paged prover may keep resident for its
    /// blocks.
    ///
    /// Every block and window is derived from it. With 0 the context chooses
    /// (`auto.rs`).
    pub resident_budget_bytes: u64,
    /// Bytes of scratch one proof may occupy on the volume of `scratch_dir`.
    ///
    /// The key index is included when it has to be installed. 0 means that
    /// only the free space of the volume bounds it. Prepare refuses with
    /// `PNP_ERR_BUDGET` when the estimate is over either.
    pub scratch_budget_bytes: u64,
    /// Threads the budget is derived for. 0 takes the profile of the
    /// runtime. The pool that runs the proof is still the one that
    /// `pnp_set_profile` set.
    pub threads: u32,
    /// The flags word.
    ///
    /// Bit 0 (`PNP_CONTEXT_FLAG_RESIDENT_PROVER`) selects the resident prover,
    /// kept for comparison. Bit 1 (`PNP_CONTEXT_FLAG_RESUMABLE`) selects the
    /// resumable context. Bit 2 (`PNP_CONTEXT_FLAG_PLAIN_SCRATCH`) selects a
    /// plain scratch. Every other bit must be 0. The field keeps the name it
    /// had in the first cut of version 2, when it had to be 0, so that code
    /// written against the header still compiles.
    pub reserved: u32,
    // ----- version 3 -----
    /// Milliseconds each `pnp_context_prove` of this context may take.
    ///
    /// After that the watchdog fires the cancel token of the proof, and the
    /// call returns `PNP_ERR_DEADLINE` (-17). The clock starts inside the
    /// call. The proof stops at the next checkpoint: after one block, or
    /// after the GPU submission in flight, as for a cancel. 0 means no
    /// deadline.
    pub deadline_ms: u64,
}

/// The version-2 layout: 96 bytes, ending at `reserved`.
///
/// It is read when `abi_version == 2`, so that an application compiled
/// against that header is not read past its struct. Version 3 appends
/// `deadline_ms`.
#[repr(C)]
struct ConfigV2 {
    abi_version: u32,
    k: u32,
    memory_bytes: u64,
    max_witness_bytes: u64,
    key_location: *const c_char,
    ir_path: *const c_char,
    prover_path: *const c_char,
    verifier_path: *const c_char,
    srs_path: *const c_char,
    scratch_dir: *const c_char,
    resident_budget_bytes: u64,
    scratch_budget_bytes: u64,
    threads: u32,
    reserved: u32,
}

/// The version-1 layout: 64 bytes, no scratch fields.
///
/// It is read when `abi_version == 1`, so that an application compiled
/// against the old header is not read past its struct.
#[repr(C)]
struct ConfigV1 {
    abi_version: u32,
    k: u32,
    memory_bytes: u64,
    max_witness_bytes: u64,
    key_location: *const c_char,
    ir_path: *const c_char,
    prover_path: *const c_char,
    verifier_path: *const c_char,
    srs_path: *const c_char,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct PnpContextInfo {
    pub k: u64,
    pub reserved_bytes: u64,
    pub max_witness_bytes: u64,
    pub proof_capacity: u64,
}

/// What the paged context did and what it cost.
///
/// It holds the plan's numbers from prepare and the counters of the store
/// from the last proof. Every field is a `uint64_t`, with no padding, and
/// `layout_matches_header` pins the size. A resident context reports zeros,
/// except `proofs` and `route`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PnpPagedStats {
    /// The resident budget the context runs under. 0 for a resident context.
    pub resident_budget_bytes: u64,
    /// The memory floor at that budget, from the plan's model
    /// (`paged::resident_floor`).
    pub resident_floor_bytes: u64,
    /// `B`, the transform block the budget buys.
    pub block_rows: u64,
    /// `W`, the numerator window.
    pub window_rows: u64,
    /// The streamed MSM block.
    pub msm_rows: u64,
    /// The disk space the model expects a proof to occupy. The key index is
    /// included when this prepare installed it.
    pub scratch_estimate_bytes: u64,
    /// Free bytes on the scratch volume at prepare, or 0 when unknown.
    pub scratch_free_bytes: u64,
    /// The scratch store's peak of live column bytes in the last proof.
    pub scratch_high_water: u64,
    /// The size of the scratch file at the end of the last proof, parked
    /// regions included. Judge the disk space a proof needs by this number.
    pub scratch_reserved: u64,
    /// Bytes read from / written to the scratch store in the last proof.
    pub scratch_read: u64,
    pub scratch_written: u64,
    /// The key index file's size.
    pub key_index_bytes: u64,
    /// Bytes read from the key index in the last proof.
    pub key_index_read: u64,
    /// Bytes of SRS tables read in the last proof.
    pub srs_read: u64,
    /// 1 when prepare reopened a key index that an earlier prepare left
    /// beside the artefact. 0 when it installed one.
    pub index_reused: u64,
    /// Wall milliseconds of prepare (install or reopen included) and of the
    /// last proof.
    pub prepare_ms: u64,
    pub prove_ms: u64,
    /// Proofs made through this context.
    pub proofs: u64,
    // ----- the budget split (appended; the 18 fields above keep their
    // offsets) -----
    /// The memory budget that the resident budget and the RAM tier were
    /// split from.
    ///
    /// It is the application's `resident_budget_bytes` plus what
    /// `memory_bytes` left, or the total of the auto context (`auto.rs`).
    pub total_budget_bytes: u64,
    /// Where the memory budget came from: 1 the application's
    /// `memory_bytes`, 2 the device's reading less the reserve of the
    /// policy, 3 assumed (no reading), 0 an explicit
    /// `resident_budget_bytes`.
    pub budget_source: u64,
    /// The RAM tier's cap: bytes of scratch address space kept in memory.
    pub ram_tier_bytes: u64,
    /// The RAM tier's peak in the last proof (chunks allocated).
    pub ram_tier_used: u64,
    /// Bytes read from and written to the disk under the scratch store in
    /// the last proof. Both are 0 when the RAM tier held every column.
    pub scratch_disk_read: u64,
    pub scratch_disk_written: u64,
    /// 1 when the key index is held in memory (the tier covered scratch +
    /// index at prepare), 0 when it is read from its file.
    pub index_in_ram: u64,
    /// The route the proof takes.
    ///
    /// 1 is in-core (tiered): the RAM tier covers the scratch estimate of
    /// the model. 2 is paged: some of the scratch goes to the disk. 3 is the
    /// resident prover, kept for comparison.
    pub route: u64,
    // ----- accelerator reservation (appended; the 26 fields above keep their offsets) -----
    /// What the selected GPU backend holds beside the prover.
    ///
    /// It is taken off the memory budget before the split
    /// (`resources::gpu_reservation`). It is the Metal working set that the
    /// MSM blocks of the budget imply on the selected window, capped by the
    /// `gpu_bytes` of the backend, plus the host staging. It is 0 on the
    /// CPU. `total_budget_bytes` is what was left after it.
    pub gpu_reserved_bytes: u64,
    // ----- pause accounting (appended; the 27 fields above keep their offsets) -----
    /// Milliseconds the last proof spent parked by `pnp_pause`.
    ///
    /// The time runs from the park of the first thread to the `pnp_resume`,
    /// summed over the pauses of the proof
    /// (`pnp_accel::execution::paused_ms`). `prove_ms` leaves it out.
    pub ms_paused: u64,
    // ----- resume (appended; the 28 fields above keep their offsets) -----
    /// Last proof: 0 when it ran from the start. Otherwise one more than the
    /// id of the phase boundary it resumed from (`pnp_prover::resume::Phase`:
    /// 1 instances … 11 multi_open).
    pub resumed_from_phase: u64,
    /// Last proof: the sub-step of the next phase the record it resumed from
    /// had completed (0 at a boundary).
    pub resumed_from_step: u64,
    /// Last proof: checkpoint records written (0 for a context that is not
    /// resumable).
    pub resume_checkpoints: u64,
}

pub(crate) struct Context {
    pub handle: u64,
    location: String,
    ir: IrSource,
    vk: VerifierKey,
    max_bit_len: u8,
    k: u32,
    limit: u64,
    need: u64,
    retained: u64,
    max_input: usize,
    keys: Keys,
    /// Proofs made through this context, with either prover.
    proofs: u64,
    /// `PnpContextConfig.deadline_ms`, armed by every proof.
    deadline_ms: u64,
}

enum Keys {
    /// The resident prover.
    ///
    /// `sealing` is the session key. It is handed out as on a paged context,
    /// because a wallet asks any context for it, whichever prover ran. There
    /// is no scratch for it to seal.
    Resident {
        key: Box<Key>,
        srs: Box<Srs>,
        sealing: crate::sealing::ContextSealing,
    },
    Paged(Box<PagedContext>),
}

/// The paged context's material: kilobytes of head, two open files, the
/// budget, and the model's verdict.
pub(crate) struct PagedContext {
    head: KeyHead,
    index: Store<F>,
    srs: SrsSource,
    scratch_dir: PathBuf,
    resident_budget_bytes: u64,
    /// The RAM tier's cap for the scratch store.
    ram_tier: u64,
    threads_cfg: u32,
    journal: Mutex<journal::Journal>,
    stats: PnpPagedStats,
    /// The resumable set, with its lock and files, when the context was
    /// prepared with `PNP_CONTEXT_FLAG_RESUMABLE`.
    resume: Option<crate::resume::Resumable>,
    /// Whether the scratch is plain, and the context's key.
    sealing: crate::sealing::ContextSealing,
}

impl Context {
    /// The resumable set of a context prepared with
    /// `PNP_CONTEXT_FLAG_RESUMABLE` (`resume.rs`), else `None`.
    pub(crate) fn resumable(&self) -> Option<&crate::resume::Resumable> {
        match &self.keys {
            Keys::Paged(p) => p.resume.as_ref(),
            Keys::Resident { .. } => None,
        }
    }

    /// The sealing policy and key of the context.
    ///
    /// On a paged context the key seals the scratch. On a resident context
    /// it is the session key alone, handed out the same way: any prepared
    /// context answers `pnp_context_session_key`.
    pub(crate) fn sealing(&self) -> Option<&crate::sealing::ContextSealing> {
        match &self.keys {
            Keys::Paged(p) => Some(&p.sealing),
            Keys::Resident { sealing, .. } => Some(sealing),
        }
    }

    /// What `pnp_estimate` (`estimate.rs`) needs of a prepared context.
    ///
    /// The inputs are the shape for the plan's model, from the circuit of
    /// the head, and `k`. They also give the resident budget and the RAM
    /// tier that the split settled on, the threads the budget was derived
    /// for (`default_threads` when the config left them to the runtime) and
    /// the memory budget. `None` on a resident context, which has no paged
    /// model.
    pub(crate) fn estimate_inputs(
        &self,
        default_threads: usize,
    ) -> Option<crate::estimate::Inputs> {
        match &self.keys {
            Keys::Paged(p) => Some(crate::estimate::Inputs {
                shape: crate::estimate::admit_shape(&paged::Shape::of_circuit(
                    &p.head.circuit,
                    self.k,
                )),
                k: self.k,
                budget_bytes: p.resident_budget_bytes,
                tier_bytes: p.ram_tier,
                threads: if p.threads_cfg == 0 {
                    default_threads
                } else {
                    p.threads_cfg as usize
                }
                .max(1) as u32,
                total_bytes: p.stats.total_budget_bytes,
                sealed: !p.sealing.is_plain(),
            }),
            Keys::Resident { .. } => None,
        }
    }
}

/// The decoded configuration, whichever layout it arrived in.
struct Cfg<'a> {
    k: u32,
    memory_bytes: u64,
    max_witness_bytes: u64,
    location: &'a str,
    ir: &'a str,
    pk: &'a str,
    vk: &'a str,
    srs: &'a str,
    /// `None` only for the resident prover (kept for comparison).
    paged: Option<PagedCfg<'a>>,
    /// The `deadline_ms` of version 3. 0, and every older version, means no
    /// deadline.
    deadline_ms: u64,
}
struct PagedCfg<'a> {
    /// `None`: the process's temp directory.
    scratch_dir: Option<&'a str>,
    /// 0: the context chooses (`auto.rs`).
    resident_budget_bytes: u64,
    scratch_budget_bytes: u64,
    threads: u32,
    /// `PNP_CONTEXT_FLAG_RESUMABLE` in the flags word.
    resumable: bool,
    /// `PNP_CONTEXT_FLAG_PLAIN_SCRATCH` in the flags word.
    plain_scratch: bool,
}

fn decode<T: Deserializable + midnight_serialize::Tagged>(bytes: &[u8]) -> Result<T, i32> {
    let mut r = bytes;
    let value = tagged_deserialize(CheckedReader::new(&mut r)).map_err(|_| PNP_ERR_FORMAT)?;
    if !r.is_empty() {
        return Err(PNP_ERR_FORMAT);
    }
    Ok(value)
}
fn read_bounded(path: &str, max: u64) -> Result<Vec<u8>, i32> {
    let f = File::open(path).map_err(|_| PNP_ERR_IO)?;
    let size = f.metadata().map_err(|_| PNP_ERR_IO)?.len();
    if size > max {
        return Err(PNP_ERR_BUDGET);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(usize::try_from(size).map_err(|_| PNP_ERR_BUDGET)?)
        .map_err(|_| PNP_ERR_BUDGET)?;
    CheckedReader::new(f)
        .take(max + 1)
        .read_to_end(&mut out)
        .map_err(|_| PNP_ERR_IO)?;
    if out.len() as u64 > max {
        return Err(PNP_ERR_BUDGET);
    }
    Ok(out)
}
unsafe fn string<'a>(p: *const c_char) -> Result<&'a str, i32> {
    if p.is_null() {
        return Err(PNP_ERR_NULL_ARG);
    }
    CStr::from_ptr(p).to_str().map_err(|_| PNP_ERR_NULL_ARG)
}

/// Reads whichever layout the application passed.
///
/// The version is the first `u32` of every layout. The rest of the struct is
/// read only after it, and only as far as the layout of that version
/// reaches.
unsafe fn read_config<'a>(config: *const PnpContextConfig) -> Result<Cfg<'a>, i32> {
    let version = (config as *const u32).read();
    // Version 3 is version 2's layout plus `deadline_ms`; the
    // field is read only under version 3, the rest through version 2's
    // struct so a 96-byte caller is never read past.
    let deadline_ms = if version == 3 {
        (*config).deadline_ms
    } else {
        0
    };
    let (k, memory_bytes, max_witness_bytes, strings, paged) = match version {
        1 => {
            let c = &*(config as *const ConfigV1);
            // Version 1 is the auto context: the paged prover, a budget the
            // device chooses, scratch in the temp directory — unless the
            // environment asks for the resident prover.
            let paged = (!auto::resident_prover_requested(0)).then_some(PagedCfg {
                scratch_dir: None,
                resident_budget_bytes: 0,
                scratch_budget_bytes: 0,
                threads: 0,
                resumable: false,
                plain_scratch: false,
            });
            (
                c.k,
                c.memory_bytes,
                c.max_witness_bytes,
                [
                    c.key_location,
                    c.ir_path,
                    c.prover_path,
                    c.verifier_path,
                    c.srs_path,
                ],
                paged,
            )
        }
        2 | 3 => {
            let c = &*(config as *const ConfigV2);
            if c.reserved
                & !(auto::FLAG_RESIDENT_PROVER
                    | crate::resume::FLAG_RESUMABLE
                    | crate::sealing::FLAG_PLAIN_SCRATCH)
                != 0
            {
                return Err(PNP_ERR_FORMAT);
            }
            let paged = if auto::resident_prover_requested(c.reserved) {
                None
            } else {
                // An explicit budget needs an explicit scratch directory (the
                // caller sized the disk); the auto context takes the temp
                // directory when none is given.
                let scratch_dir = if c.scratch_dir.is_null() {
                    if c.resident_budget_bytes != 0 {
                        return Err(PNP_ERR_NULL_ARG);
                    }
                    None
                } else {
                    Some(string(c.scratch_dir)?)
                };
                Some(PagedCfg {
                    scratch_dir,
                    resident_budget_bytes: c.resident_budget_bytes,
                    scratch_budget_bytes: c.scratch_budget_bytes,
                    threads: c.threads,
                    resumable: c.reserved & crate::resume::FLAG_RESUMABLE != 0,
                    plain_scratch: c.reserved & crate::sealing::FLAG_PLAIN_SCRATCH != 0,
                })
            };
            (
                c.k,
                c.memory_bytes,
                c.max_witness_bytes,
                [
                    c.key_location,
                    c.ir_path,
                    c.prover_path,
                    c.verifier_path,
                    c.srs_path,
                ],
                paged,
            )
        }
        _ => return Err(PNP_ERR_FORMAT),
    };
    if !(3..=25).contains(&k) {
        return Err(PNP_ERR_UNSUPPORTED_SIZE);
    }
    if max_witness_bytes == 0 || max_witness_bytes > 16 << 20 {
        return Err(PNP_ERR_BUDGET);
    }
    Ok(Cfg {
        k,
        memory_bytes,
        max_witness_bytes,
        location: string(strings[0])?,
        ir: string(strings[1])?,
        pk: string(strings[2])?,
        vk: string(strings[3])?,
        srs: string(strings[4])?,
        paged,
        deadline_ms,
    })
}

/// Prepares a context from the artefacts the application supplies.
///
/// The supported SRS is the SRS of the Midnight network. Proofs are verified
/// against the supplied verifier key and the parameters of the network.
///
/// # Safety
/// All config strings and the config are readable until return. `out` is writable.
#[no_mangle]
pub unsafe extern "C" fn pnp_context_prepare(
    config: *const PnpContextConfig,
    out: *mut u64,
) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    *out = 0;
    if config.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    runtime::boundary(|| {
        let cfg = read_config(config)?;
        let handle = runtime::job(0, |r| {
            if r.fixture_held() || r.context.is_some() {
                return Err(PNP_ERR_BUSY);
            }
            let mut prepared = match &cfg.paged {
                None => prepare_resident(r, &cfg, None),
                Some(p) => prepare_paged(r, &cfg, p),
            };
            if matches!(prepared, Err(PNP_ERR_BUDGET)) && r.gpu.fallback_auto()? {
                prepared = match &cfg.paged {
                    None => prepare_resident(r, &cfg, None),
                    Some(p) => prepare_paged(r, &cfg, p),
                };
            }
            prepared
        })?;
        *out = handle;
        Ok(PNP_OK)
    })
}

/// The SRS file's header and size, before anything is loaded or decompressed.
fn check_srs_file(path: &str, k: u32) -> Result<(File, [u8; 4]), i32> {
    let mut file = File::open(path).map_err(|_| PNP_ERR_IO)?;
    let mut header = [0u8; 4];
    file.read_exact(&mut header).map_err(|_| PNP_ERR_FORMAT)?;
    if u32::from_le_bytes(header) != k
        || file.metadata().map_err(|_| PNP_ERR_IO)?.len() != 4 + (192 << k) + 384
    {
        return Err(PNP_ERR_FORMAT);
    }
    Ok((file, header))
}

fn publish(r: &mut runtime::Runtime, context: Context) -> Result<u64, i32> {
    let handle = r.next_handle;
    r.next_handle = handle.checked_add(1).ok_or(PNP_ERR_HANDLE)?;
    r.context = Some(Context { handle, ..context });
    Ok(handle)
}

/// Prepares the resident context: the whole key and SRS decoded into memory.
///
/// `limit` is the memory budget of the job when the application gave none in
/// `memory_bytes`. That is the auto context routing here, with the total of
/// the device from `auto::total_budget`. The envelope reserved below must
/// fit it: 16 KiB a row, 64 MiB and the witness. Otherwise `prepare_paged`,
/// which made the call, falls back to the paged prover.
fn prepare_resident(r: &mut runtime::Runtime, cfg: &Cfg, limit: Option<u64>) -> Result<u64, i32> {
    let (k, limit, max_input) = (
        cfg.k,
        limit.unwrap_or(cfg.memory_bytes),
        cfg.max_witness_bytes,
    );
    let (loc, ir, pk, vk, srs) = (cfg.location, cfg.ir, cfg.pk, cfg.vk, cfg.srs);
    // Reserve a conservative envelope BEFORE decompressing or building
    // domain tables. Shape is checked again before loading the key.
    let base = (1u64 << k).checked_mul(16_384).ok_or(PNP_ERR_BUDGET)?;
    let need = base
        .checked_add(64 << 20)
        .and_then(|v| v.checked_add(max_input * 16))
        .ok_or(PNP_ERR_BUDGET)?;
    let _reservation = resources::Reservation::start(limit, need, r.gpu.reserved_bytes())?;
    let baseline = crate::meter::live();
    // Validate the SRS header/size before loading or decompressing keys.
    let (file, header) = check_srs_file(srs, k)?;
    let ir_bytes = read_bounded(ir, MAX_IR.min(need / 16))?;
    let ir: IrSource =
        IrSource::load_from_tagged(std::io::Cursor::new(&ir_bytes)).map_err(|_| PNP_ERR_FORMAT)?;
    let pk_bytes = read_bounded(pk, base / 4)?;
    let vk: VerifierKey = decode(&read_bounded(vk, 1 << 20)?)?;
    pnp_accel::execution::checkpoint();
    let mut payload = Vec::new();
    let mut pk_cursor = &pk_bytes[..];
    CheckedReader::new(open_prover_stream(&mut pk_cursor)?)
        .take(base / 2 + 1)
        .read_to_end(&mut payload)
        .map_err(|_| PNP_ERR_FORMAT)?;
    if payload.len() as u64 > base / 2 {
        return Err(PNP_ERR_BUDGET);
    }
    // Require the canonical application's relation bytes before reading
    // the PK. Never decode a second, potentially huge relation from it.
    let mut cursor = &payload[..];
    let max_bit_len = check_ir_prefix(&mut cursor, &ir, k)?;
    if cursor.get(1).copied() != Some(k as u8) {
        return Err(PNP_ERR_FORMAT);
    }
    let (cs, _) = pnp_lower::v1::configure_with_params::<_, MidnightCircuit<'static, IrSource>>(
        ir.used_chips(),
    );
    // Reject shapes outside this envelope rather than using a k-only
    // estimate for an arbitrary number of columns/lookups.
    let columns = cs.num_advice_columns() * 8
        + (cs.num_fixed_columns() + cs.num_selectors()) * 4
        + cs.permutation().get_columns().len() * 8
        + cs.lookups().len() * 16
        + cs.num_instance_columns() * 4
        + cs.degree().next_power_of_two() * 16;
    if columns > 512 {
        return Err(PNP_ERR_BUDGET);
    }
    pnp_accel::execution::checkpoint();
    let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
        &mut CheckedReader::new(&mut cursor),
        SerdeFormat::RawBytes,
        ir.used_chips(),
    )
    .map_err(|e| match e {
        pnp_keygen::Error::Io(e) if e.kind() == std::io::ErrorKind::OutOfMemory => PNP_ERR_BUDGET,
        _ => PNP_ERR_FORMAT,
    })?;
    if !cursor.is_empty() || key.k != k {
        return Err(PNP_ERR_FORMAT);
    }
    pnp_accel::execution::checkpoint();
    let mut srs = Srs::read(
        &mut CheckedReader::new((&header[..]).chain(file)),
        SerdeFormat::RawBytes,
    )
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::OutOfMemory {
            PNP_ERR_BUDGET
        } else {
            PNP_ERR_FORMAT
        }
    })?;
    srs.compact();
    drop((ir_bytes, pk_bytes, payload, cs));
    pnp_accel::execution::checkpoint();
    let retained = crate::meter::live().saturating_sub(baseline);
    publish(
        r,
        Context {
            handle: 0,
            location: loc.into(),
            ir,
            vk,
            max_bit_len,
            k,
            limit,
            need,
            retained,
            max_input: max_input as usize,
            keys: Keys::Resident {
                key: Box::new(key),
                srs: Box::new(srs),
                sealing: crate::sealing::ContextSealing::new(
                    cfg.paged.as_ref().is_some_and(|p| p.plain_scratch),
                ),
            },
            proofs: 0,
            deadline_ms: cfg.deadline_ms,
        },
    )
}

// ---------------------------------------------------------------------------
// The paged context.

/// Reads past the framing of a `.prover` file to the bytes of the key, as a
/// stream.
///
/// The framing is the tag `midnight:prover-key[v7](ir-source[v2]):`, then
/// the SCALE compact length of the gzip blob (a `u64`, as
/// `ProverKey::serialize` writes it), then the blob, inflated as it is
/// read. The reader then yields `[max_bit_len][k][IrSource]` followed by the
/// proving key. These are the bytes that `prepare_resident` inflates whole
/// into `payload`. Here they are not held. `Deployed::install` in
/// pnp-workload does the same walk.
fn open_prover_stream<R: Read>(
    r: &mut R,
) -> Result<flate2::read::GzDecoder<std::io::Take<&mut R>>, i32> {
    let current = format!(
        "{}{}:",
        midnight_serialize::GLOBAL_TAG,
        <ProverKey<IrSource> as Tagged>::tag()
    );
    let legacy = format!(
        "{}prover-key[v7](ir-source[v2]):",
        midnight_serialize::GLOBAL_TAG
    );
    let mut got = Vec::new();
    for _ in 0..256 {
        let mut byte = [0];
        r.read_exact(&mut byte).map_err(|_| PNP_ERR_FORMAT)?;
        got.push(byte[0]);
        if got.len() > midnight_serialize::GLOBAL_TAG.len() && byte[0] == b':' {
            break;
        }
    }
    if got != current.as_bytes() && got != legacy.as_bytes() {
        return Err(PNP_ERR_FORMAT);
    }
    let len = <u64 as Deserializable>::deserialize(r, 0).map_err(|_| PNP_ERR_FORMAT)?;
    Ok(flate2::read::GzDecoder::new(r.take(len)))
}

/// Checks the prefix of the inflated stream: `[max_bit_len][k]`, then the
/// relation.
///
/// The relation must be the application's IR byte for byte. It is compared
/// with the canonical serialisation as it streams, 64 KiB at a time, so a
/// second relation is neither decoded from the key nor held in memory.
/// Returns `max_bit_len`. The reader is left at the first byte of the
/// proving key.
fn check_ir_prefix<R: Read>(gz: &mut R, ir: &IrSource, k: u32) -> Result<u8, i32> {
    let mut hdr = [0u8; 2];
    gz.read_exact(&mut hdr).map_err(|_| PNP_ERR_FORMAT)?;
    if hdr[1] as u32 != k {
        return Err(PNP_ERR_FORMAT);
    }
    let mut canonical = Vec::new();
    ir.serialize_to_tagged(&mut canonical)
        .map_err(|_| PNP_ERR_FORMAT)?;
    let start = canonical[midnight_serialize::GLOBAL_TAG.len()..]
        .iter()
        .position(|b| *b == b':')
        .map(|n| midnight_serialize::GLOBAL_TAG.len() + n + 1)
        .ok_or(PNP_ERR_FORMAT)?;
    let canonical = &canonical[start..];
    let mut buf = vec![0u8; 64 * 1024];
    let mut at = 0;
    while at < canonical.len() {
        let take = buf.len().min(canonical.len() - at);
        gz.read_exact(&mut buf[..take])
            .map_err(|_| PNP_ERR_FORMAT)?;
        if buf[..take] != canonical[at..at + take] {
            return Err(PNP_ERR_FORMAT);
        }
        at += take;
    }
    Ok(hdr[0])
}

/// `pnp_keygen::Error` at the boundary of the paged context: memory is
/// `BUDGET`, a short or malformed payload is `FORMAT`, a storage failure is
/// `IO`.
fn keygen_error(e: &pnp_keygen::Error) -> i32 {
    use std::io::ErrorKind;
    match e {
        pnp_keygen::Error::Io(e) => match e.kind() {
            ErrorKind::OutOfMemory => PNP_ERR_BUDGET,
            ErrorKind::UnexpectedEof | ErrorKind::InvalidData | ErrorKind::InvalidInput => {
                PNP_ERR_FORMAT
            }
            _ => PNP_ERR_IO,
        },
        _ => PNP_ERR_FORMAT,
    }
}

/// Writes a journal line: `{"event":"<event>",<body>}`. Values in `body` are
/// already JSON: numbers bare, strings quoted.
fn journal_line(j: &Mutex<journal::Journal>, event: &str, body: &str) {
    if let Ok(mut j) = j.lock() {
        let _ = j.write(&format!(r#"{{"event":"{event}",{body}}}"#));
    }
}

/// Refuses with `code`, after writing the missing resource to the journal:
/// `{"event":"refused","resource":"…","need":N,"have":H}`.
fn refuse(j: &Mutex<journal::Journal>, resource: &str, need: u64, have: u64, code: i32) -> i32 {
    journal_line(
        j,
        "refused",
        &format!(r#""resource":"{resource}","need":{need},"have":{have}"#),
    );
    code
}

/// The forms of the key index (`KeyHead::forms`) in the model's terms, for
/// the I/O term of the progress plan.
fn index_forms(head: &KeyHead) -> pnp_admit::IndexForms {
    match head.forms() {
        Forms::Both => pnp_admit::IndexForms::Both,
        Forms::LagrangeOnly => pnp_admit::IndexForms::LagrangeOnly,
        Forms::WithClasses => pnp_admit::IndexForms::WithClasses,
    }
}

/// The memory floor of the paged prover, from the model of `pnp_admit`.
///
/// The model uses the `Budget` derivations the prover runs on, the phase
/// terms and the constants measured on the prover. The result is written
/// over `sizes`, the [`paged::Floor`] of this crate. The stats and the
/// journal therefore keep their fields, and the block sizes stay those of
/// `paged::resident_floor` (the same `Budget` calls). The byte terms of
/// `resident_floor` are superseded here and can be retired with their
/// constants.
fn admitted_floor(shape: &Shape, budget: &Budget, sizes: paged::Floor) -> paged::Floor {
    let admit_shape = pnp_admit::Shape {
        advice: shape.advice as u32,
        instance: shape.instance as u32,
        // `Shape::of_circuit` counts fixed columns after selector conversion,
        // which is what `pnp_admit::Shape::key_fixed` adds up to.
        fixed: shape.fixed as u32,
        selectors: 0,
        permutation: shape.perm_cols as u32,
        fixed_gates_only: shape.fixed_gates_only as u32,
        lookups: shape.lookups as u32,
        trashcans: shape.trash as u32,
        degree: shape.degree as u32,
        blinding_factors: shape.blinding_factors as u32,
        // `reach` is already `max(|rotation|, bf + 1)`; handing it over as
        // the query rotation keeps the model's `reach()` equal to it.
        max_query_rotation: shape.reach as u32,
        point_sets: shape.points as u32,
        source: pnp_admit::shape::ShapeSource::Arch,
    };
    let model = pnp_admit::PagedForecast::new(
        &admit_shape,
        shape.k,
        budget.resident_bytes,
        budget.threads.max(1) as u32,
        &pnp_admit::Calibration::native(),
    );
    let f = &model.floor;
    let b = &model.blocks;
    debug_assert_eq!(sizes.block_rows as u64, b.block_rows);
    paged::Floor {
        // The prover clamps the window to `n` (`Budget::window_rows` does
        // not); the model's is the clamped one, so the stats say what runs.
        window_rows: b.window_rows as usize,
        window_bytes: f.numerator,
        transform_bytes: pnp_admit::paged::TRANSFORM_BYTES_PER_ROW * b.block_rows,
        msm_bytes: f.advice_commit.max(f.quotient),
        sort_bytes: f.lookup_permute,
        pages_bytes: f.advice_pages,
        fixed_bytes: f.fixed,
        total: f.total,
        ..sizes
    }
}

/// Prepares the paged context.
///
/// The steps, in order:
///
/// 1. the scratch directory and its journal;
/// 2. the header of the SRS file;
/// 3. the IR and the verifier key;
/// 4. the digest of the artefact;
/// 5. the shape of the circuit, and the plan's verdict against the
///    application's budget and the scratch volume;
/// 6. the key index, reopened from the head file beside the artefact when
///    its digest matches and its columns check, and installed otherwise;
/// 7. the SRS, opened paged.
fn prepare_paged(r: &mut runtime::Runtime, cfg: &Cfg, p: &PagedCfg) -> Result<u64, i32> {
    let t0 = std::time::Instant::now();
    let (k, max_input) = (cfg.k, cfg.max_witness_bytes);
    let scratch_dir = match p.scratch_dir {
        Some(d) => PathBuf::from(d),
        // The user's own pnp-scratch-<uid> (mode 0700; refused when another user owns it).
        None => {
            let d = pnp_tx::host::default_scratch_dir("pnp-scratch");
            pnp_tx::host::private_dir(&d).map_err(|_| PNP_ERR_IO)?;
            d
        }
    };
    std::fs::create_dir_all(&scratch_dir).map_err(|_| PNP_ERR_IO)?;
    let journal = Mutex::new(
        journal::Journal::open(&scratch_dir.join(PNP_CONTEXT_JOURNAL)).map_err(|_| PNP_ERR_IO)?,
    );
    let (swept, swept_bytes) = paged::sweep_orphans(&scratch_dir);
    if swept > 0 {
        journal_line(
            &journal,
            "swept",
            &format!(r#""files":{swept},"bytes":{swept_bytes}"#),
        );
    }
    let threads = if p.threads == 0 {
        r.threads
    } else {
        p.threads as usize
    }
    .max(1);
    let gpu = r.gpu.reserved_bytes();
    let baseline = crate::meter::live();

    // The SRS file's header and size, then the IR and the VK — bounded reads,
    // as the resident context makes them. A whole-job memory budget of 0 (the
    // auto context) bounds the IR read as an unbounded one would.
    let (_srs_file, _header) = check_srs_file(cfg.srs, k)?;
    let ir_cap = if cfg.memory_bytes == 0 {
        MAX_IR
    } else {
        MAX_IR.min(cfg.memory_bytes / 16).max(64 << 10)
    };
    let ir_bytes = read_bounded(cfg.ir, ir_cap)?;
    let ir: IrSource =
        IrSource::load_from_tagged(std::io::Cursor::new(&ir_bytes)).map_err(|_| PNP_ERR_FORMAT)?;
    drop(ir_bytes);
    let vk: VerifierKey = decode(&read_bounded(cfg.vk, 1 << 20)?)?;
    pnp_accel::execution::checkpoint();

    // The shape from the application's IR — the same lowering `read_head`
    // does, from kilobytes — for the admission model, before any column is
    // read or written.
    let (cs, _) = pnp_lower::v1::configure_with_params::<_, MidnightCircuit<'static, IrSource>>(
        ir.used_chips(),
    );
    let fake = vec![vec![]; cs.num_selectors()];
    let (cs, _) = cs.directly_convert_selectors_to_fixed(fake);
    let circuit = pnp_lower::v1::lower(&cs).map_err(|_| PNP_ERR_FORMAT)?;
    drop(cs);
    let shape = Shape::of_circuit(&circuit, k);
    drop(circuit);
    let n = shape.n();
    let caps = pnp_caps::Capabilities::probe();

    // Which prover (`auto::choose_prover_kind`, the rule in `pnp_tx::prover_kind`): the
    // paged prover, unless the resident one is asked for. An explicit budget
    // is the paged prover by construction: the caller sized its blocks. The
    // journal's `prover_kind` line records the choice before anything of the paged
    // context is built.
    //
    // The resident prover is still the way out where the paged one cannot be
    // had: it reads no key index, so a device with no room for one (below)
    // proves on it when the proof is not resumable, nobody pinned the paged
    // prover, and the resident forecast (`pnp_admit`, from the shape just
    // lowered) fits the total with a quarter to spare at k ≤ 15.
    // `resident_fallback` is the total it would run under.
    let mut resident_fallback: Option<u64> = None;
    if p.resident_budget_bytes == 0 {
        let (_, _, _, _, total, _) = auto::total_budget(&caps, cfg.memory_bytes, gpu);
        let forecast =
            pnp_tx::prover_kind::resident_forecast_peak(k, shape.fixed, shape.perm_cols, threads);
        let choice = auto::choose_prover_kind(0, p.resumable, k, forecast, total);
        journal_line(
            &journal,
            "prover_kind",
            &format!(
                r#""prover_kind":"{}","reason":"{}","k":{k},"forecast":{},"total":{total},"threads":{threads}"#,
                choice.prover_kind.name(),
                choice.reason.replace('"', "'"),
                forecast.unwrap_or(0)
            ),
        );
        if std::env::var_os("PNP_TRACE_STAGES").is_some() {
            eprintln!("pnp: k={k} {}", choice.journal());
        }
        if choice.prover_kind == auto::ProverKind::Resident {
            // The resident context's own envelope (16 KiB a row + 64 MiB)
            // is checked against the same total; refused, the paged prover
            // runs — the journal says so.
            match prepare_resident(r, cfg, (cfg.memory_bytes == 0).then_some(total)) {
                Ok(handle) => return Ok(handle),
                Err(PNP_ERR_BUDGET) => {
                    journal_line(
                        &journal,
                        "prover_kind",
                        &format!(
                            r#""prover_kind":"paged","reason":"the resident envelope (16 KiB a row + 64 MiB) was refused at {total} bytes; the paged prover instead","k":{k}"#
                        ),
                    );
                }
                Err(code) => return Err(code),
            }
        } else if !p.resumable
            && !pnp_tx::prover_kind::paged_prover_requested()
            && forecast
                .is_some_and(|peak| pnp_tx::prover_kind::resident_prover_fits(k, peak, total))
        {
            resident_fallback = Some(total);
        }
    }

    // The artefact's digest keys its index. Remembered beside the file (or
    // under the scratch's index directory when the bundle is read-only)
    // against its length and mtime, so a reopen reads 120 bytes instead of
    // streaming the whole key (38 s at k=25); streamed, with a cancellation
    // checkpoint every MiB, when there is nothing remembered.
    let pk_path = PathBuf::from(cfg.pk);
    let digest =
        index_digest_of_file_with(&pk_path, Some(&scratch_dir.join("pnp-key-index")), |f| {
            index_digest(&mut CheckedReader::new(f))
        })
        .map_err(|_| PNP_ERR_IO)?;
    // What keys no longer there and processes that are gone left in the
    // scratch directory goes, at most once a day (never this key's index).
    let _ = pnp_tx::resume::sweep_scratch_due(&scratch_dir, &[digest]);
    // The index lives beside the artefact; when that directory cannot be
    // written (an app bundle), under the scratch directory instead.
    let mut index_dir = paged::index_dir_beside(&pk_path);
    if std::fs::create_dir_all(&index_dir).is_err() {
        index_dir = scratch_dir.join("pnp-key-index");
        std::fs::create_dir_all(&index_dir).map_err(|_| PNP_ERR_IO)?;
    }
    let (index_path, head_path) = paged::index_paths(&index_dir, &digest);
    let index_present = index_path.is_file() && head_path.is_file();
    let scratch_estimate = paged::scratch_estimate(&shape, index_present);
    let scratch_only = paged::scratch_estimate(&shape, true);
    // The index's bytes: the file's when it is there, the model's otherwise.
    let index_bytes_est = if index_present {
        std::fs::metadata(&index_path).map(|m| m.len()).unwrap_or(0)
    } else {
        scratch_estimate - scratch_only
    };

    // The budget. The caller's number is the
    // blocks' budget when it gave one; otherwise the device chooses. Either
    // way the whole memory budget — `memory_bytes` less the GPU's share, or the
    // host's reading less the policy's reserve — is split between the
    // blocks and the RAM tier (`pnp_store::Budget::split`), the spare
    // decides whether the index is held in memory, and the tier decides
    // the route.
    let phase_shape = shape.phase_shape();
    // What the accelerator holds beside the prover: on a GPU backend
    // the Metal working set the budget's MSM blocks imply on the selected
    // window (`resources::MetalWorkingSet`), capped by the backend's
    // `gpu_bytes`, plus the host staging — taken off the total *before*
    // the split, whichever way the total was found. The blocks depend on
    // the budget and the budget on the reservation, so the auto path
    // iterates from the unbounded blocks (the largest reservation) until
    // the two agree, keeping the larger of the last two if they do not.
    let gpu_cap = gpu;
    let gpu_model_at = |b: &Budget| resources::gpu_reservation(&r.gpu, b, n, phase_shape.advice);
    let explicit = p.resident_budget_bytes != 0;
    let (auto_budget, split, gpu, gpu_model) = if !explicit {
        let (mut gpu, mut model) = gpu_model_at(&Budget::unbounded(threads));
        let mut pair = auto::derive_reserving(
            &caps,
            cfg.memory_bytes,
            gpu,
            n,
            &phase_shape,
            threads,
            index_bytes_est,
        );
        for _ in 0..4 {
            let (next, next_model) = gpu_model_at(&pair.0.budget(threads));
            if next == gpu {
                break;
            }
            let again = auto::derive_reserving(
                &caps,
                cfg.memory_bytes,
                next,
                n,
                &phase_shape,
                threads,
                index_bytes_est,
            );
            if next > gpu {
                // Oscillating: the larger reservation is the safe one.
                (gpu, model, pair) = (next, next_model, again);
                break;
            }
            (gpu, model, pair) = (next, next_model, again);
        }
        (pair.0, Some(pair.1), gpu, model)
    } else {
        let budget = Budget {
            resident_bytes: p.resident_budget_bytes,
            threads,
        };
        let (gpu, model) = gpu_model_at(&budget);
        (
            auto::explicit_reserving(
                &caps,
                cfg.memory_bytes,
                gpu,
                budget,
                n,
                &phase_shape,
                index_bytes_est,
            ),
            None,
            gpu,
            model,
        )
    };
    let budget = auto_budget.budget(threads);
    let (ram_tier, index_in_ram) = (auto_budget.ram_tier, auto_budget.index_in_ram);
    let limit = if cfg.memory_bytes != 0 {
        cfg.memory_bytes
    } else {
        auto_budget.headroom.unwrap_or(u64::MAX)
    };
    // The block sizes from `paged::resident_floor` (the `Budget`
    // derivations), the bytes from pnp-admit's model.
    let floor = admitted_floor(&shape, &budget, paged::resident_floor(&shape, &budget));
    let route = auto_budget.route();
    // The reservation's derivation and the split's block, for the journal:
    // `gpu` is what came off the total, `gpu_cap` the backend's own cap,
    // `gpu_device` / `gpu_staging` the model's two parts, `memory budget` the
    // total before the reservation, and the block, its count per column,
    // the transform path and the modelled transform I/O (column volumes)
    // are the split's — `null` under an explicit budget, which does not
    // run the split.
    let gpu_line = format!(
        r#""gpu":{gpu},"gpu_cap":{gpu_cap},"gpu_device":{},"gpu_staging":{},"memory_budget":{},"block_rows":{},"blocks_per_column":{},"transform_path":{},"io_volumes":{}"#,
        gpu_model.map_or(0, |m| m.device_bytes),
        gpu_model.map_or(0, |m| m.host_staging_bytes),
        auto_budget.total.saturating_add(gpu),
        budget.block_rows(n),
        n / budget.block_rows(n).max(1),
        split.map_or("null".to_string(), |s| format!(
            "{:?}",
            format!("{:?}", s.transform_path)
        )),
        split.map_or("null".to_string(), |s| s.io_volumes.to_string()),
    );
    journal_line(
        &journal,
        "budget",
        &format!(
            r#""k":{k},"mode":"{}","headroom":{},"headroom_source":"{}","reserve":{},"caller":{},{gpu_line},"total":{},"source":"{}","saturating":{},"blocks_budget":{},"floor":{},"largest_phase":"{}","ram_tier":{},"spare":{},"index_in_ram":{},"index_bytes":{},"scratch_estimate":{},"route":"{route}","threads":{threads}"#,
            if explicit { "explicit" } else { "auto" },
            auto_budget.headroom.unwrap_or(0),
            auto_budget.headroom_source,
            auto_budget.reserve,
            auto_budget.caller.unwrap_or(0),
            auto_budget.total,
            match auto_budget.source {
                BudgetSource::Caller => "caller",
                BudgetSource::Device => "device",
                BudgetSource::Assumed => "assumed",
            },
            auto_budget.saturating,
            budget.resident_bytes,
            floor.total,
            auto_budget.largest_phase,
            ram_tier,
            auto_budget.spare,
            index_in_ram,
            index_bytes_est,
            auto_budget.scratch_estimate,
        ),
    );

    // Admission: the budget against the floor its own block sizes imply; the
    // whole-job memory budget against the same floor; the scratch estimate —
    // less what the RAM tier holds — against the caller's scratch budget and
    // the volumes' free space.
    if budget.resident_bytes < floor.total {
        let resource = if explicit { "resident" } else { "memory" };
        return Err(refuse(
            &journal,
            resource,
            floor.total,
            budget.resident_bytes,
            PNP_ERR_BUDGET,
        ));
    }
    if limit < floor.total {
        return Err(refuse(
            &journal,
            "memory",
            floor.total,
            limit,
            PNP_ERR_BUDGET,
        ));
    }
    let scratch_on_disk = scratch_only.saturating_sub(ram_tier);
    let scratch_estimate_disk = scratch_estimate - scratch_only + scratch_on_disk;
    if p.scratch_budget_bytes != 0 && scratch_estimate_disk > p.scratch_budget_bytes {
        return Err(refuse(
            &journal,
            "scratch_budget",
            scratch_estimate_disk,
            p.scratch_budget_bytes,
            PNP_ERR_BUDGET,
        ));
    }
    let scratch_free = paged::free_bytes(&scratch_dir);
    if let Some(free) = scratch_free {
        if free < scratch_on_disk {
            return Err(refuse(
                &journal,
                "scratch",
                scratch_on_disk,
                free,
                PNP_ERR_BUDGET,
            ));
        }
    }
    if !index_present {
        if let Some(free) = paged::free_bytes(&index_dir) {
            let index_bytes = scratch_estimate - scratch_only;
            if free < index_bytes {
                // No room for the key index. The resident prover needs none.
                if let Some(total) = resident_fallback {
                    journal_line(
                        &journal,
                        "prover_kind",
                        &format!(
                            r#""prover_kind":"resident","reason":"no room for the key index ({index_bytes} bytes wanted, {free} free): the resident prover reads none and fits","k":{k}"#
                        ),
                    );
                    match prepare_resident(r, cfg, (cfg.memory_bytes == 0).then_some(total)) {
                        Ok(handle) => return Ok(handle),
                        Err(PNP_ERR_BUDGET) => {}
                        Err(code) => return Err(code),
                    }
                }
                return Err(refuse(&journal, "index", index_bytes, free, PNP_ERR_BUDGET));
            }
        }
    }
    // What the proof holds: the floor, the tier's cap, the index when it is
    // in memory — the whole memory budget, by construction of the split.
    let need = floor
        .total
        .saturating_add(ram_tier)
        .saturating_add(if index_in_ram { index_bytes_est } else { 0 });
    let _reservation = resources::Reservation::start(limit, need, gpu)
        .map_err(|code| refuse(&journal, "memory", need.saturating_add(gpu), limit, code))?;

    // The key index: reopen, or install, holding it so that no other prover
    // (in this process or another) reopens, installs or discards it meanwhile;
    // whether it is there is read again under the lock.
    let index_lock = pnp_keygen::index_sweep::lock(&index_dir, &digest).map_err(|_| PNP_ERR_IO)?;
    let index_present = index_path.is_file() && head_path.is_file();
    let mut reopened = None;
    if index_present {
        match reopen_index(&pk_path, &index_path, &head_path, &digest, k, &ir) {
            Ok(pair) => {
                // Used now: the sweep keeps an index by its last use.
                pnp_keygen::index_sweep::touch(&head_path);
                reopened = Some(pair)
            }
            Err(why) => {
                journal_line(&journal, "index_discarded", &format!(r#""why":"{why}""#));
                let _ = std::fs::remove_file(&head_path);
                let _ = std::fs::remove_file(&index_path);
            }
        }
    }
    let index_reused = reopened.is_some();
    let (head, index, max_bit_len) = match reopened {
        Some(pair) => pair,
        None => {
            let t_install = std::time::Instant::now();
            let result = install_index(
                &pk_path,
                &index_path,
                &head_path,
                &digest,
                &ir,
                k,
                floor.block_rows,
            );
            match result {
                Ok(pair) => {
                    journal_line(
                        &journal,
                        "index_installed",
                        &format!(
                            r#""bytes":{},"block_rows":{},"ms":{}"#,
                            pair.1.reserved(),
                            floor.block_rows,
                            t_install.elapsed().as_millis()
                        ),
                    );
                    pair
                }
                Err((code, what)) => {
                    let _ = std::fs::remove_file(&head_path);
                    let _ = std::fs::remove_file(&index_path);
                    journal_line(
                        &journal,
                        "error",
                        &format!(
                            r#""where":"install","code":{code},"what":"{}""#,
                            what.replace('"', "'")
                        ),
                    );
                    return Err(code);
                }
            }
        }
    };
    drop(index_lock);
    if head.k != k || Shape::of_circuit(&head.circuit, k) != shape {
        return Err(PNP_ERR_FORMAT);
    }
    pnp_accel::execution::checkpoint();
    // The index into memory when the tier covers it: one read of the file
    // now, none per proof.
    let index_file_bytes = index.reserved();
    let index = if index_in_ram {
        let t_load = std::time::Instant::now();
        let mem = index_into_ram(&index_path, &index).map_err(|_| PNP_ERR_IO)?;
        journal_line(
            &journal,
            "index_in_ram",
            &format!(
                r#""bytes":{},"ms":{}"#,
                index_file_bytes,
                t_load.elapsed().as_millis()
            ),
        );
        drop(index);
        mem
    } else {
        index
    };
    pnp_accel::execution::checkpoint();
    let srs = SrsSource::Paged(PagedSrs::open_file(std::path::Path::new(cfg.srs)).map_err(
        |e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                PNP_ERR_FORMAT
            } else {
                PNP_ERR_IO
            }
        },
    )?);
    if srs.k() != k {
        return Err(PNP_ERR_FORMAT);
    }
    pnp_accel::execution::checkpoint();
    // The resumable set for this artefact — its lock
    // (PNP_ERR_BUSY when another context holds it), taken before the
    // context is published; the files are opened at the proof.
    let resume = if p.resumable {
        let r = crate::resume::Resumable::open(&scratch_dir, &digest)?;
        journal_line(
            &journal,
            "resumable",
            &format!(
                r#""scratch":"{}","journal":"{}","sealed":{}"#,
                r.scratch_path().display(),
                r.journal_path().display(),
                !p.plain_scratch
            ),
        );
        Some(r)
    } else {
        None
    };
    // The policy the flag names; the key comes later, from the
    // host or the first session.
    let sealing = crate::sealing::ContextSealing::new(p.plain_scratch);
    let retained = crate::meter::live().saturating_sub(baseline);
    let prepare_ms = t0.elapsed().as_millis() as u64;
    let stats = PnpPagedStats {
        resident_budget_bytes: budget.resident_bytes,
        resident_floor_bytes: floor.total,
        block_rows: floor.block_rows as u64,
        window_rows: floor.window_rows as u64,
        msm_rows: floor.msm_rows as u64,
        scratch_estimate_bytes: scratch_estimate,
        scratch_free_bytes: scratch_free.unwrap_or(0),
        key_index_bytes: index_file_bytes,
        index_reused: index_reused as u64,
        prepare_ms,
        total_budget_bytes: auto_budget.total,
        budget_source: if explicit {
            0
        } else {
            auto_budget.source as u64
        },
        ram_tier_bytes: ram_tier,
        index_in_ram: index_in_ram as u64,
        route: auto_budget.route_code(),
        gpu_reserved_bytes: gpu,
        ..Default::default()
    };
    journal_line(
        &journal,
        "prepare",
        &format!(
            r#""k":{k},"budget":{},"threads":{threads},"floor":{},"block_rows":{},"window_rows":{},"msm_rows":{},"ram_tier":{ram_tier},"index_in_ram":{index_in_ram},"route":"{route}","scratch_estimate":{},"scratch_free":{},"index":"{}","index_bytes":{},"retained":{retained},"prepare_ms":{prepare_ms}"#,
            budget.resident_bytes,
            floor.total,
            floor.block_rows,
            floor.window_rows,
            floor.msm_rows,
            scratch_estimate,
            scratch_free.unwrap_or(0),
            if index_reused { "reused" } else { "installed" },
            index_file_bytes,
        ),
    );
    publish(
        r,
        Context {
            handle: 0,
            location: cfg.location.into(),
            ir,
            vk,
            max_bit_len,
            k,
            limit,
            need,
            retained,
            max_input: max_input as usize,
            keys: Keys::Paged(Box::new(PagedContext {
                head,
                index,
                srs,
                resume,
                sealing,
                scratch_dir,
                resident_budget_bytes: budget.resident_bytes,
                ram_tier,
                threads_cfg: p.threads,
                journal,
                stats,
            })),
            proofs: 0,
            deadline_ms: cfg.deadline_ms,
        },
    )
}

/// Copies the key index file into a `MemBlob` and opens it under the same
/// layout, so that the store serves every read from memory.
///
/// The copy is one pass over the file in 1 MiB stages. The blob is extended
/// to the reserved end of the store, so a tail that was never written reads
/// as zero, as it does on the file.
fn index_into_ram(index_path: &std::path::Path, store: &Store<F>) -> std::io::Result<Store<F>> {
    let layout = store.layout();
    let file = FileBlob::open_read_only(index_path)?;
    let mem = MemBlob::new();
    let len = file.len();
    // One allocation of the index's size up front, not a blob grown write
    // by write (which doubles its way there).
    mem.set_len(len.max(store.reserved()))?;
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    while off < len {
        let take = (len - off).min(buf.len() as u64) as usize;
        file.read_at(off, &mut buf[..take])?;
        mem.write_at(off, &buf[..take])?;
        off += take as u64;
    }
    Store::<F>::open(Box::new(mem), &layout)
}

/// Reopens a key index that an earlier prepare kept.
///
/// The head file must hold this digest and `k`. The store must open over
/// the layout. The head rebuilt from the first kilobytes of the artefact
/// must check against the store. Any failure is returned as a reason, for
/// the journal, to discard the key index and install it again.
fn reopen_index(
    pk_path: &std::path::Path,
    index_path: &std::path::Path,
    head_path: &std::path::Path,
    digest: &[u8; 32],
    k: u32,
    ir: &IrSource,
) -> Result<(KeyHead, Store<F>, u8), String> {
    let kept = paged::read_index_head(head_path, digest, k).map_err(|e| e.to_string())?;
    let blob = FileBlob::open(index_path).map_err(|e| format!("open index: {e}"))?;
    let store =
        Store::<F>::open(Box::new(blob), &kept.layout).map_err(|e| format!("open store: {e}"))?;
    let mut file = BufReader::new(File::open(pk_path).map_err(|e| format!("open key: {e}"))?);
    let mut gz = open_prover_stream(&mut file).map_err(|_| "key framing".to_string())?;
    let max_bit_len = check_ir_prefix(&mut gz, ir, k).map_err(|_| "key prefix".to_string())?;
    let mut head = read_head::<_, MidnightCircuit<'static, IrSource>>(
        &mut CheckedReader::new(&mut gz),
        SerdeFormat::RawBytes,
        ir.used_chips(),
    )
    .map_err(|e| format!("read_head: {e}"))?;
    head.fixed_lagrange = kept.fixed_lagrange;
    head.fixed_coeff = kept.fixed_coeff;
    head.perm_lagrange = kept.perm_lagrange;
    head.perm_coeff = kept.perm_coeff;
    // The class forms (`Forms::WithClasses`), when the index was installed
    // with them: the fixed columns' `c` vectors, then the permutation columns'.
    let classes = head.domain.extended_classes();
    if kept.class_ids.len() == 2 * classes {
        head.fixed_class = kept.class_ids[..classes].to_vec();
        head.perm_class = kept.class_ids[classes..].to_vec();
    }
    head.check(&store).map_err(|e| format!("check: {e}"))?;
    Ok((head, store, max_bit_len))
}

/// Installs the proving key as a key index.
///
/// The artefact is streamed through the framing into `install_pk` at
/// `block` rows, and nothing may follow the last column. The store is
/// flushed, then the head file is written beside it. An error comes with
/// its text, for the journal.
fn install_index(
    pk_path: &std::path::Path,
    index_path: &std::path::Path,
    head_path: &std::path::Path,
    digest: &[u8; 32],
    ir: &IrSource,
    k: u32,
    block: usize,
) -> Result<(KeyHead, Store<F>, u8), (i32, String)> {
    let io = |what: &'static str| move |e: std::io::Error| (PNP_ERR_IO, format!("{what}: {e}"));
    // Read and write: the install reads every column back for its IFFT.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(index_path)
        .map_err(io("create index"))?;
    let store = Store::<F>::new(Box::new(
        FileBlob::from_file(file).map_err(io("index blob"))?,
    ));
    let mut key_file = BufReader::new(File::open(pk_path).map_err(io("open key"))?);
    let mut gz = open_prover_stream(&mut key_file).map_err(|c| (c, "key framing".to_string()))?;
    let max_bit_len = check_ir_prefix(&mut gz, ir, k).map_err(|c| (c, "key prefix".to_string()))?;
    pnp_accel::execution::checkpoint();
    let mut checked = CheckedReader::new(&mut gz);
    let head = install_pk::<_, MidnightCircuit<'static, IrSource>>(
        &mut checked,
        SerdeFormat::RawBytes,
        ir.used_chips(),
        &store,
        block,
    )
    .map_err(|e| (keygen_error(&e), format!("install_pk: {e}")))?;
    // As the resident context requires: nothing after the last column.
    let mut rest = [0u8; 1];
    if checked
        .read(&mut rest)
        .map_err(|e| (PNP_ERR_FORMAT, format!("key tail: {e}")))?
        != 0
    {
        return Err((PNP_ERR_FORMAT, "bytes after the key".to_string()));
    }
    drop(gz);
    if head.k != k {
        return Err((PNP_ERR_FORMAT, "key k".to_string()));
    }
    store.flush().map_err(io("flush index"))?;
    paged::write_index_head(head_path, digest, &store, &head).map_err(io("write head"))?;
    Ok((head, store, max_bit_len))
}

/// The context's `k`, reservation, witness bound and proof capacity.
/// # Safety
/// `out` points to writable `PnpContextInfo` storage.
#[no_mangle]
pub unsafe extern "C" fn pnp_context_info(handle: u64, out: *mut PnpContextInfo) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    runtime::boundary(|| {
        let r = runtime::lock()?;
        let c = r
            .context
            .as_ref()
            .filter(|c| c.handle == handle)
            .ok_or(PNP_ERR_HANDLE)?;
        *out = PnpContextInfo {
            k: c.k as u64,
            reserved_bytes: c.need.saturating_add(r.gpu.reserved_bytes()),
            max_witness_bytes: c.max_input as u64,
            proof_capacity: MAX_PROOF as u64,
        };
        Ok(PNP_OK)
    })
}

/// The numbers of the paged context (see [`PnpPagedStats`]). A resident
/// context reports zeros, except `proofs` and `route`.
/// # Safety
/// `out` points to writable `PnpPagedStats` storage.
#[no_mangle]
pub unsafe extern "C" fn pnp_context_paged_stats(handle: u64, out: *mut PnpPagedStats) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    runtime::boundary(|| {
        let r = runtime::lock()?;
        let c = r
            .context
            .as_ref()
            .filter(|c| c.handle == handle)
            .ok_or(PNP_ERR_HANDLE)?;
        *out = match &c.keys {
            Keys::Paged(p) => p.stats,
            Keys::Resident { .. } => PnpPagedStats {
                route: auto::ROUTE_RESIDENT_PROVER,
                ..Default::default()
            },
        };
        (*out).proofs = c.proofs;
        Ok(PNP_OK)
    })
}

/// Test-only: this many of the next verifications of a context's proof
/// answer "rejected" whatever the proof is, and the attempts made are
/// counted. A fault below the seam cannot be injected from a unit test, and
/// what follows a rejection has to be tested.
#[cfg(test)]
pub(crate) static REJECT_NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
#[cfg(test)]
pub(crate) static ATTEMPTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Where one proof's randomness comes from. Production draws it from the OS
/// CSPRNG. A seed exists only with the `seeded-for-tests` feature, because
/// seeded proving is for tests only: a seeded proof's blinding is
/// predictable.
#[derive(Clone, Copy)]
enum Entropy {
    /// The OS CSPRNG, the only source of a build without the feature.
    Os,
    /// A caller's seed, the conformance goldens' RNG.
    #[cfg(feature = "seeded-for-tests")]
    Seeded([u8; 32]),
}

/// Makes one proof through the context.
///
/// The witness is decoded and preprocessed. The prover of the context
/// synthesises the circuit. The proof is verified against the supplied
/// verifier key before its bytes are returned.
///
/// `entropy` is [`Entropy::Os`] for the ABI, which draws fresh OS entropy. A
/// seed exists only for the deterministic conformance path below, which a
/// build without the `seeded-for-tests` feature does not have, and
/// `budget_override` is set only there.
fn prove_job(
    r: &mut runtime::Runtime,
    handle: u64,
    witness: &[u8],
    capacity: usize,
    entropy: Entropy,
    budget_override: Option<u64>,
) -> Result<Vec<u8>, i32> {
    let c = r
        .context
        .as_ref()
        .filter(|c| c.handle == handle)
        .ok_or(PNP_ERR_HANDLE)?;
    if witness.len() > c.max_input || witness.is_empty() {
        return Err(PNP_ERR_BUDGET);
    }
    if capacity < MAX_PROOF {
        return Err(PNP_ERR_BUFFER);
    }
    // The context's deadline, from here to the return — the
    // watchdog fires this job's token and the unwind is -17 (`runtime.rs`).
    let _watchdog = runtime::Watchdog::arm(c.deadline_ms)?;
    // The progress channel's job: `pnp_progress(handle, …)`
    // admits this handle while the proof runs.
    pnp_accel::progress::set_job(handle);
    let first = prove_attempt(r, handle, witness, entropy, budget_override);
    if !matches!(first, Err(PNP_ERR_VERIFY)) {
        return first;
    }
    // The proof was rejected by the context's own verifying key. With an
    // auto-selected accelerator in use that is either the accelerator's
    // doing or nobody's (keys that do not match, a witness no prover
    // satisfies), and one more attempt on the CPU tells them apart — under
    // the same deadline and token, with fresh randomness where the ABI
    // draws it. Accepted there: the accelerator computed something wrong,
    // it is off for the process and the caller has its proof. Rejected
    // again, or not finished: the accelerator comes back as it was and the
    // caller has the error. The transaction paths do the same
    // (`tx::prove_job`, `tx_v9`), so a faulty accelerator is never left
    // selected for the next proof.
    let Some(was) = r.gpu.suspend_auto()? else {
        return first;
    };
    let second = prove_attempt(r, handle, witness, entropy, budget_override);
    match &second {
        Ok(_) => r.gpu.condemn_auto(was),
        Err(_) => r.gpu.reinstate_auto(was)?,
    }
    second
}

/// One attempt of [`prove_job`] with the backend that is selected now. The
/// reservation is taken for it, and the proof is made and verified.
fn prove_attempt(
    r: &mut runtime::Runtime,
    handle: u64,
    witness: &[u8],
    entropy: Entropy,
    budget_override: Option<u64>,
) -> Result<Vec<u8>, i32> {
    #[cfg(test)]
    ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let c = r
        .context
        .as_ref()
        .filter(|c| c.handle == handle)
        .ok_or(PNP_ERR_HANDLE)?;
    let _reservation =
        resources::Reservation::with_retained(c.limit, c.need, r.gpu.reserved_bytes(), c.retained)?;
    // Input is borrowed only for this synchronous call, never retained.
    let preimage: ProofPreimage = decode(witness).map_err(|_| PNP_ERR_WITNESS)?;
    if preimage.key_location.0.as_ref() != c.location {
        return Err(PNP_ERR_WITNESS);
    }
    let pre = pnp_zkir_vm::preprocess(&c.ir, &preimage).map_err(|_| PNP_ERR_WITNESS)?;
    pnp_accel::execution::checkpoint();
    let circuit = MidnightCircuit::new(
        &c.ir,
        Value::known(pre.pis.clone()),
        Value::known(pre.clone()),
        Some(c.max_bit_len),
    );
    let com_inst = <IrSource as Relation>::format_committed_instances(&pre);
    let pi = <IrSource as Relation>::format_instance(&pre.pis).map_err(|_| PNP_ERR_WITNESS)?;
    let seed = match entropy {
        Entropy::Os => {
            let mut seed = [0u8; 32];
            rand_core::OsRng
                .try_fill_bytes(&mut seed)
                .map_err(|_| PNP_ERR_RANDOM)?;
            seed
        }
        #[cfg(feature = "seeded-for-tests")]
        Entropy::Seeded(seed) => seed,
    };
    let mut rng = ChaCha20Rng::from_seed(seed);
    let mut transcript = CircuitTranscript::<blake2b_simd::State>::init();
    let paged_stats = match &c.keys {
        Keys::Resident { key, srs, .. } => {
            pnp_prover::v1::prove(
                srs,
                key,
                &circuit,
                1,
                &[&com_inst, &pi],
                pnp_prover::Quotient::ClassMajor,
                &mut transcript,
                &mut rng,
            )
            .map_err(|_| PNP_ERR_WITNESS)?;
            None
        }
        Keys::Paged(p) => {
            let threads = if p.threads_cfg == 0 {
                r.threads
            } else {
                p.threads_cfg as usize
            }
            .max(1);
            let budget = Budget {
                resident_bytes: budget_override.unwrap_or(p.resident_budget_bytes),
                threads,
            };
            Some(match &p.resume {
                Some(res) => prove_through_store_resumable(
                    p,
                    res,
                    &budget,
                    &circuit,
                    &[&com_inst, &pi],
                    &mut transcript,
                    &mut rng,
                    seed,
                    witness,
                )?,
                None => prove_through_store(
                    p,
                    &budget,
                    &circuit,
                    &[&com_inst, &pi],
                    &mut transcript,
                    &mut rng,
                )?,
            })
        }
    };
    let proof = Proof(transcript.finalize());
    pnp_accel::execution::checkpoint();
    // (The tests that set it hold the crate's serial lock: no race to lose.)
    #[cfg(test)]
    if REJECT_NEXT.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        REJECT_NEXT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        return Err(PNP_ERR_VERIFY);
    }
    c.vk.verify(&PARAMS_VERIFIER, &proof, pre.pis.iter().copied().map(Fr))
        .map_err(|_| PNP_ERR_VERIFY)?;
    pnp_accel::execution::checkpoint();
    if proof.0.len() > MAX_PROOF {
        return Err(PNP_ERR_FORMAT);
    }
    drop(circuit);
    // The context's counters, once the proof is good.
    if let Some(c) = r.context.as_mut() {
        c.proofs += 1;
        if let Keys::Paged(p) = &mut c.keys {
            if let Some(s) = paged_stats {
                p.stats.scratch_high_water = s.scratch_high_water;
                p.stats.scratch_reserved = s.scratch_reserved;
                p.stats.scratch_read = s.scratch_read;
                p.stats.scratch_written = s.scratch_written;
                p.stats.key_index_read = s.key_index_read;
                p.stats.srs_read = s.srs_read;
                p.stats.prove_ms = s.prove_ms;
                p.stats.ms_paused = s.ms_paused;
                p.stats.ram_tier_used = s.ram_tier_used;
                p.stats.scratch_disk_read = s.scratch_disk_read;
                p.stats.scratch_disk_written = s.scratch_disk_written;
                p.stats.resumed_from_phase = s.resumed_from_phase;
                p.stats.resumed_from_step = s.resumed_from_step;
                p.stats.resume_checkpoints = s.resume_checkpoints;
                // The route as it ran, once a proof has: the model's
                // estimate before, the counters after.
                p.stats.route = if s.scratch_disk_read == 0 && s.scratch_disk_written == 0 {
                    auto::ROUTE_IN_CORE_TIERED
                } else {
                    auto::ROUTE_PAGED
                };
            }
            p.stats.proofs = c.proofs;
        }
    }
    Ok(proof.0)
}

/// Runs the paged prover over the scratch store.
///
/// The store is a RAM tier of `ram_tier` bytes first (`TieredBlob`), with a
/// temp file in `scratch_dir` beneath it. The file follows the sealing
/// policy of the context. By default it is sealed under a fresh session key
/// from the OS. It is sealed under the application's key, or plain, when the
/// application chose that. The file is fresh, and it is unlinked when the
/// store drops: on success, on error and on unwind. The journal records the
/// attempt before the proof and the counters of the store after it, with the
/// disk and RAM halves apart.
fn prove_through_store(
    p: &PagedContext,
    budget: &Budget,
    circuit: &MidnightCircuit<'_, IrSource>,
    instances: &[&[F]],
    transcript: &mut CircuitTranscript<blake2b_simd::State>,
    rng: &mut ChaCha20Rng,
) -> Result<PnpPagedStats, i32> {
    let t0 = std::time::Instant::now();
    let index_io0 = p.index.io_bytes();
    let srs0 = p.srs.paged().map(|s| s.bytes_read()).unwrap_or(0);
    let sealing = p.sealing.scratch();
    journal_line(
        &p.journal,
        "attempt",
        &format!(
            r#""k":{},"budget":{},"threads":{},"block_rows":{},"window_rows":{},"ram_tier":{},"index_in_ram":{},"sealed":{},"host_key":{}"#,
            p.head.k,
            budget.resident_bytes,
            budget.threads,
            budget.block_rows(p.head.n()),
            p.stats.window_rows,
            p.ram_tier,
            p.stats.index_in_ram,
            sealing.is_sealed(),
            sealing.key().is_some()
        ),
    );
    let blob = FileBlob::temp_in(&p.scratch_dir).map_err(|_| PNP_ERR_IO)?;
    // A sealed open fails only on the CSPRNG (the key, the session id); a
    // plain one only on the device.
    let scratch_blob = Scratch::open(blob, &sealing, crate::resume::entropy).map_err(|_| {
        if sealing.is_plain() {
            PNP_ERR_IO
        } else {
            PNP_ERR_RANDOM
        }
    })?;
    let tiered =
        std::sync::Arc::new(TieredBlob::new(scratch_blob, p.ram_tier).map_err(|_| PNP_ERR_IO)?);
    let scratch = Store::<F>::new(Box::new(tiered.clone()));
    // What the progress channel is told before the prover runs:
    // the bytes the model expects the scratch to move at these blocks, and
    // the route the split chose.
    crate::progress::plan(
        &paged::Shape::of_circuit(&p.head.circuit, p.head.k),
        budget,
        p.stats.route,
        p.ram_tier,
        index_forms(&p.head),
    );
    let result = pnp_prover::v1::prove_paged(
        &p.srs, &p.head, &p.index, &scratch, budget, circuit, 1, instances, transcript, rng,
    );
    // Whichever way it returned, the proof is over for the channel.
    pnp_accel::progress::finish();
    let (read, written) = scratch.io_bytes();
    let split = scratch.io_split().unwrap_or_default();
    let ram_used = tiered.ram_bytes();
    // The wall less the time the proof was parked (pnp_pause →
    // pnp_resume, from the first thread's park), read while this job still
    // owns the pause state (the runtime clears it at the job boundary).
    let ms_paused = pnp_accel::execution::paused_ms();
    let stats = PnpPagedStats {
        scratch_high_water: scratch.high_water(),
        scratch_reserved: scratch.reserved(),
        scratch_read: read,
        scratch_written: written,
        key_index_read: p.index.io_bytes().0.saturating_sub(index_io0.0),
        srs_read: p
            .srs
            .paged()
            .map(|s| s.bytes_read())
            .unwrap_or(0)
            .saturating_sub(srs0),
        prove_ms: (t0.elapsed().as_millis() as u64).saturating_sub(ms_paused),
        ms_paused,
        ram_tier_bytes: p.ram_tier,
        ram_tier_used: ram_used,
        scratch_disk_read: split.disk_read,
        scratch_disk_written: split.disk_written,
        ..Default::default()
    };
    drop(scratch);
    drop(tiered);
    match result {
        Ok(()) => {
            journal_line(
                &p.journal,
                "proof",
                &format!(
                    r#""k":{},"prove_ms":{},"ms_paused":{},"store_high_water":{},"store_reserved":{},"store_read":{},"store_written":{},"ram_read":{},"ram_written":{},"disk_read":{},"disk_written":{},"ram_tier":{},"ram_tier_used":{},"index_read":{},"index_in_ram":{},"srs_read":{},"route":"{}""#,
                    p.head.k,
                    stats.prove_ms,
                    stats.ms_paused,
                    stats.scratch_high_water,
                    stats.scratch_reserved,
                    stats.scratch_read,
                    stats.scratch_written,
                    split.ram_read,
                    split.ram_written,
                    split.disk_read,
                    split.disk_written,
                    p.ram_tier,
                    ram_used,
                    stats.key_index_read,
                    p.stats.index_in_ram,
                    stats.srs_read,
                    // The route as it ran: the tier held every column, or the
                    // device took some.
                    if split.disk_read == 0 && split.disk_written == 0 {
                        "in-core (tiered)"
                    } else {
                        "paged"
                    }
                ),
            );
            Ok(stats)
        }
        Err(e) => {
            let code = match e {
                pnp_prover::Error::Store(_) => PNP_ERR_IO,
                _ => PNP_ERR_WITNESS,
            };
            journal_line(
                &p.journal,
                "error",
                &format!(
                    r#""where":"prove","code":{code},"what":"{}""#,
                    e.to_string().replace('"', "'")
                ),
            );
            Err(code)
        }
    }
}

/// [`prove_through_store`] for a resumable context.
///
/// The scratch is the named set of the artefact (`resume.rs`), under a
/// write-through RAM tier. The set is sealed under the key of the context,
/// or plain under the flag. A checkpoint record is written at every phase
/// boundary and sub-step. A record left by a killed proof of the same key
/// index and witness is resumed. On success the set is cleared. A failure
/// leaves it for the next attempt.
#[allow(clippy::too_many_arguments)]
fn prove_through_store_resumable(
    p: &PagedContext,
    res: &crate::resume::Resumable,
    budget: &Budget,
    circuit: &MidnightCircuit<'_, IrSource>,
    instances: &[&[F]],
    transcript: &mut CircuitTranscript<blake2b_simd::State>,
    rng: &mut ChaCha20Rng,
    seed: [u8; 32],
    witness: &[u8],
) -> Result<PnpPagedStats, i32> {
    let t0 = std::time::Instant::now();
    let index_io0 = p.index.io_bytes();
    let srs0 = p.srs.paged().map(|s| s.bytes_read()).unwrap_or(0);
    let sealing = p.sealing.session()?;
    let witness_digest =
        crate::resume::witness_digest(sealing.key().map(|k| k.as_bytes()), witness);
    journal_line(
        &p.journal,
        "attempt",
        &format!(
            r#""k":{},"budget":{},"threads":{},"block_rows":{},"window_rows":{},"ram_tier":{},"index_in_ram":{},"resumable":true,"sealed":{}"#,
            p.head.k,
            budget.resident_bytes,
            budget.threads,
            budget.block_rows(p.head.n()),
            p.stats.window_rows,
            p.ram_tier,
            p.stats.index_in_ram,
            sealing.is_sealed()
        ),
    );
    crate::progress::plan(
        &paged::Shape::of_circuit(&p.head.circuit, p.head.k),
        budget,
        p.stats.route,
        p.ram_tier,
        index_forms(&p.head),
    );
    let line = |event: &str, body: &str| journal_line(&p.journal, event, body);
    let (scratch, tiered, result) = crate::resume::prove(
        res,
        &sealing,
        p.ram_tier,
        seed,
        witness_digest,
        &p.srs,
        &p.head,
        &p.index,
        budget,
        circuit,
        instances,
        transcript,
        rng,
        &line,
    )?;
    pnp_accel::progress::finish();
    let (read, written) = scratch.io_bytes();
    let split = scratch.io_split().unwrap_or_default();
    let ram_used = tiered.ram_bytes();
    let flushed = tiered.flushed_bytes();
    let ms_paused = pnp_accel::execution::paused_ms();
    let report = *res.report.lock().expect("pnp-ffi: resume report lock");
    let stats = PnpPagedStats {
        scratch_high_water: scratch.high_water(),
        scratch_reserved: scratch.reserved(),
        scratch_read: read,
        scratch_written: written,
        key_index_read: p.index.io_bytes().0.saturating_sub(index_io0.0),
        srs_read: p
            .srs
            .paged()
            .map(|s| s.bytes_read())
            .unwrap_or(0)
            .saturating_sub(srs0),
        prove_ms: (t0.elapsed().as_millis() as u64).saturating_sub(ms_paused),
        ms_paused,
        ram_tier_bytes: p.ram_tier,
        ram_tier_used: ram_used,
        scratch_disk_read: split.disk_read,
        scratch_disk_written: split.disk_written,
        resumed_from_phase: report.resumed_from.map_or(0, |(ph, _)| ph.id() as u64 + 1),
        resumed_from_step: report.resumed_from.map_or(0, |(_, s)| s as u64),
        resume_checkpoints: report.checkpoints as u64,
        ..Default::default()
    };
    drop(scratch);
    drop(tiered);
    match result {
        Ok(()) => {
            // The proof is out: nothing to resume.
            res.discard();
            journal_line(
                &p.journal,
                "proof",
                &format!(
                    r#""k":{},"prove_ms":{},"ms_paused":{},"store_high_water":{},"store_reserved":{},"store_read":{},"store_written":{},"ram_read":{},"ram_written":{},"disk_read":{},"disk_written":{},"tier_flushed":{},"ram_tier":{},"ram_tier_used":{},"index_read":{},"index_in_ram":{},"srs_read":{},"route":"{}","resumable":true,"resumed_from_phase":{},"resumed_from_step":{},"checkpoints":{}"#,
                    p.head.k,
                    stats.prove_ms,
                    stats.ms_paused,
                    stats.scratch_high_water,
                    stats.scratch_reserved,
                    stats.scratch_read,
                    stats.scratch_written,
                    split.ram_read,
                    split.ram_written,
                    split.disk_read,
                    split.disk_written,
                    flushed,
                    p.ram_tier,
                    ram_used,
                    stats.key_index_read,
                    p.stats.index_in_ram,
                    stats.srs_read,
                    if split.disk_read == 0 && split.disk_written == 0 {
                        "in-core (tiered)"
                    } else {
                        "paged"
                    },
                    stats.resumed_from_phase,
                    stats.resumed_from_step,
                    stats.resume_checkpoints,
                ),
            );
            Ok(stats)
        }
        Err(e) => {
            let code = match e {
                pnp_prover::Error::Store(_) => PNP_ERR_IO,
                _ => PNP_ERR_WITNESS,
            };
            journal_line(
                &p.journal,
                "error",
                &format!(
                    r#""where":"prove","code":{code},"what":"{}""#,
                    e.to_string().replace('"', "'")
                ),
            );
            Err(code)
        }
    }
}

/// Proves a tagged ProofPreimage from the application, with fresh OS entropy.
///
/// The application owns the output buffer, and no Rust allocation crosses
/// the ABI. A failure writes no proof and sets `written` to 0. The exception
/// is `PNP_ERR_BUFFER`, which reports the required capacity in `written`.
///
/// # Safety
/// Readable witness and writable output/written ranges must not overlap.
#[no_mangle]
pub unsafe extern "C" fn pnp_context_prove(
    handle: u64,
    witness: *const u8,
    witness_len: usize,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    if written.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    *written = 0;
    if handle == 0 {
        return PNP_ERR_HANDLE;
    }
    if witness.is_null() || out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    if witness_len == 0 || witness_len > 16 << 20 {
        return PNP_ERR_BUDGET;
    }
    let witness = std::slice::from_raw_parts(witness, witness_len);
    // The accelerator's counters before and after (the `gpu_*` events;
    // the counters are read under the runtime lock, so around the job, not in it).
    let gpu0 = crate::progress::gpu_sample();
    let result = runtime::job(handle, |r| {
        prove_job(r, handle, witness, capacity, Entropy::Os, None)
    });
    crate::progress::gpu_report(gpu0);
    // A cancelled proof, or one past its deadline, is
    // not resumed — its set goes, as on completion and release.
    if matches!(result, Err(PNP_ERR_CANCELLED) | Err(PNP_ERR_DEADLINE)) {
        if let Ok(r) = runtime::lock() {
            if let Some(res) = r
                .context
                .as_ref()
                .filter(|c| c.handle == handle)
                .and_then(|c| c.resumable())
            {
                res.discard();
            }
        }
    }
    match result {
        Ok(proof) => {
            std::ptr::copy_nonoverlapping(proof.as_ptr(), out, proof.len());
            *written = proof.len();
            PNP_OK
        }
        Err(PNP_ERR_BUFFER) => {
            *written = MAX_PROOF;
            PNP_ERR_BUFFER
        }
        Err(code) => code,
    }
}

/// The deterministic conformance path: the context's proof with
/// a caller seed — the byte gate's RNG, so the bytes can be held against
/// `goldens/deployed.txt` — and, for a paged context, an optional resident
/// budget that bypasses prepare's admission so a test can force blocks
/// smaller than `n` at the deployed `k`. Seeded proving is for tests only:
/// this exists only with the `seeded-for-tests` feature, and is Rust-only
/// (not `extern "C"`, not in `pnp.h`); a C, Swift or React Native caller
/// cannot reach it, and nothing that processes real private inputs may,
/// because a seeded proof's blinding is predictable.
#[cfg(feature = "seeded-for-tests")]
#[doc(hidden)]
pub fn context_prove_seeded(
    handle: u64,
    witness: &[u8],
    seed: [u8; 32],
    budget_override: Option<u64>,
) -> Result<Vec<u8>, i32> {
    if handle == 0 {
        return Err(PNP_ERR_HANDLE);
    }
    let gpu0 = crate::progress::gpu_sample();
    let result = runtime::job(handle, |r| {
        prove_job(
            r,
            handle,
            witness,
            MAX_PROOF,
            Entropy::Seeded(seed),
            budget_override,
        )
    });
    crate::progress::gpu_report(gpu0);
    result
}

#[no_mangle]
pub extern "C" fn pnp_context_release(handle: u64) -> i32 {
    runtime::boundary(|| {
        let mut r = runtime::lock()?;
        if r.context.as_ref().map(|c| c.handle) != Some(handle) {
            return Err(PNP_ERR_HANDLE);
        }
        r.context = None;
        Ok(PNP_OK)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn caller_witness_randomness_proof_ownership_and_validation() {
        check_caller_api(0);
    }

    #[test]
    #[cfg(target_vendor = "apple")]
    #[ignore = "requires real Metal GPU"]
    fn native_context_with_caller_witness_uses_metal_and_verifies() {
        check_caller_api(1);
    }

    /// A proof the context's verifying key rejects, with no auto-selected
    /// accelerator in use: the error, after one attempt — there is nobody
    /// else to ask.
    #[test]
    fn a_rejected_proof_without_an_auto_accelerator_is_not_proved_twice() {
        rejected_proofs(false);
    }

    /// The same with an accelerator `auto` chose: the proof is made once
    /// more on the CPU, and that attempt is the verdict — accepted, the
    /// accelerator is retired for the process and the caller has a proof;
    /// rejected again, the accelerator is back and the caller has the error.
    #[test]
    #[cfg(target_vendor = "apple")]
    #[ignore = "requires real Metal GPU"]
    fn a_rejected_proof_on_an_auto_accelerator_is_proved_again_on_the_cpu() {
        rejected_proofs(true);
    }

    fn rejected_proofs(accelerated: bool) {
        use std::sync::atomic::Ordering::SeqCst;
        // `PnpGpuStatus::reason`, as the header numbers them.
        const ENABLED: u64 = 1;
        const RECOVERED: u64 = 8;
        let _serial = runtime::TESTS.lock().unwrap_or_else(|e| e.into_inner());
        if !pnp_workload::deployed::fixtures_present() {
            return;
        }
        let root = pnp_zk_params::cache_dir();
        let files = [
            "dust/9/spend.bzkir",
            "dust/9/spend.prover",
            "dust/9/spend.verifier",
            "bls_midnight_2p13",
        ];
        if let Some(missing) = files.iter().find(|f| !root.join(f).is_file()) {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                eprintln!(
                    "SKIPPING rejected_proofs (PNP_ALLOW_NO_ARTEFACTS is set): {missing} not in {}",
                    root.display()
                );
                return;
            }
            panic!("{missing} is not in {}; run ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1", root.display());
        }
        // The resident prover, as `check_caller_api`: the auto context would
        // install a key index beside the user's artefacts.
        let was = std::env::var_os(auto::PNP_RESIDENT_PROVER_ENV);
        std::env::set_var(auto::PNP_RESIDENT_PROVER_ENV, "1");
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                REJECT_NEXT.store(0, SeqCst);
                let _ = runtime::job(0, |r| r.gpu.reset_auto_for_tests());
                match self.0.take() {
                    Some(v) => std::env::set_var(auto::PNP_RESIDENT_PROVER_ENV, v),
                    None => std::env::remove_var(auto::PNP_RESIDENT_PROVER_ENV),
                }
            }
        }
        let _restore = Restore(was);
        assert_eq!(pnp_trim(), PNP_OK);
        assert!(pnp_set_profile(1, 2) > 0);
        let enable = || runtime::job(0, |r| r.gpu.enable_auto_for_tests(64 << 20, r.threads));
        let policy = || runtime::job(0, |r| Ok(r.gpu.auto_for_tests())).unwrap();
        if accelerated {
            enable().expect("the candidate accelerator");
        } else {
            runtime::job(0, |r| r.gpu.reset_auto_for_tests()).unwrap();
        }
        let strings: Vec<_> = ["midnight/dust/spend".to_owned()]
            .into_iter()
            .chain(files.iter().map(|f| root.join(f).display().to_string()))
            .map(|s| CString::new(s).unwrap())
            .collect();
        let config = ConfigV1 {
            abi_version: 1,
            k: 13,
            memory_bytes: 1 << 30,
            max_witness_bytes: 1 << 20,
            key_location: strings[0].as_ptr(),
            ir_path: strings[1].as_ptr(),
            prover_path: strings[2].as_ptr(),
            verifier_path: strings[3].as_ptr(),
            srs_path: strings[4].as_ptr(),
        };
        let mut handle = 0;
        assert_eq!(
            unsafe {
                pnp_context_prepare(
                    &config as *const ConfigV1 as *const PnpContextConfig,
                    &mut handle,
                )
            },
            PNP_OK
        );
        let witness = pnp_workload::deployed::preimage_bytes(pnp_workload::deployed::CIRCUITS[0].0)
            .expect("checked by fixtures_present");
        let fixture = pnp_workload::deployed::Deployed::prepare("midnight/dust/spend").unwrap();
        let mut out = vec![0u8; MAX_PROOF];
        let mut prove = || {
            let mut len = 0;
            let before = ATTEMPTS.load(SeqCst);
            let rc = unsafe {
                pnp_context_prove(
                    handle,
                    witness.as_ptr(),
                    witness.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut len,
                )
            };
            (rc, out[..len].to_vec(), ATTEMPTS.load(SeqCst) - before)
        };

        // One rejection.
        REJECT_NEXT.store(1, SeqCst);
        let (rc, proof, attempts) = prove();
        assert_eq!(REJECT_NEXT.load(SeqCst), 0);
        if !accelerated {
            assert_eq!(
                (rc, attempts),
                (PNP_ERR_VERIFY, 1),
                "nothing to set aside: the error, after one attempt"
            );
            assert!(proof.is_empty());
            let (rc, proof, attempts) = prove();
            assert_eq!((rc, attempts), (PNP_OK, 1));
            assert!(fixture.verify(&proof));
            assert_eq!(pnp_context_release(handle), PNP_OK);
            return;
        }
        assert_eq!(
            (rc, attempts),
            (PNP_OK, 2),
            "the CPU's attempt is the caller's proof"
        );
        assert!(fixture.verify(&proof));
        assert_eq!(
            policy(),
            (RECOVERED, 0, true),
            "accepted on the CPU: the accelerator is retired for the process"
        );
        // It stays retired: the next proof is the CPU's alone, and a new
        // `auto` selection answers the same.
        let (rc, proof, attempts) = prove();
        assert_eq!((rc, attempts), (PNP_OK, 1));
        assert!(fixture.verify(&proof));
        let mut status = crate::gpu::PnpGpuStatus::default();
        assert_eq!(
            unsafe { crate::gpu::pnp_gpu_auto(1, 1 << 30, 0, 0, &mut status) },
            PNP_OK
        );
        assert_eq!((status.reason, status.backend), (RECOVERED, 0));

        // Two rejections: the CPU's proof is rejected as well, so nothing
        // shows the accelerator at fault — it is back, and proves.
        enable().expect("the candidate accelerator, again");
        REJECT_NEXT.store(2, SeqCst);
        let (rc, proof, attempts) = prove();
        assert_eq!(REJECT_NEXT.load(SeqCst), 0);
        assert_eq!((rc, attempts), (PNP_ERR_VERIFY, 2));
        assert!(proof.is_empty());
        let (reason, backend, unhealthy) = policy();
        assert_eq!(
            (reason, unhealthy),
            (ENABLED, false),
            "rejected on the CPU too: not the accelerator's fault"
        );
        assert_ne!(backend, 0, "the accelerator is selected again");
        let (rc, proof, attempts) = prove();
        assert_eq!((rc, attempts), (PNP_OK, 1));
        assert!(fixture.verify(&proof));
        let gpu = runtime::lock().unwrap().gpu.stats();
        assert!(
            gpu.gpu_calls > 0,
            "the reinstated accelerator took the proof's calls: {gpu:?}"
        );
        assert_eq!(pnp_context_release(handle), PNP_OK);
    }

    /// The three layouts: 64 bytes of version 1, 96 of version 2, 104 of
    /// version 3, each the prefix of the next.
    #[test]
    fn config_layouts_are_the_headers() {
        assert_eq!(std::mem::size_of::<ConfigV1>(), 64);
        assert_eq!(std::mem::size_of::<ConfigV2>(), 96);
        assert_eq!(std::mem::size_of::<PnpContextConfig>(), 104);
        assert_eq!(std::mem::align_of::<PnpContextConfig>(), 8);
        assert_eq!(
            std::mem::offset_of!(PnpContextConfig, srs_path),
            std::mem::offset_of!(ConfigV1, srs_path)
        );
        assert_eq!(std::mem::offset_of!(PnpContextConfig, scratch_dir), 64);
        assert_eq!(
            std::mem::offset_of!(PnpContextConfig, reserved),
            std::mem::offset_of!(ConfigV2, reserved)
        );
        assert_eq!(std::mem::offset_of!(PnpContextConfig, deadline_ms), 96);
        assert_eq!(std::mem::size_of::<PnpPagedStats>(), 31 * 8);
        assert_eq!(
            std::mem::offset_of!(PnpPagedStats, resumed_from_phase),
            28 * 8
        );
        assert_eq!(
            std::mem::offset_of!(PnpPagedStats, total_budget_bytes),
            18 * 8
        );
        assert_eq!(std::mem::offset_of!(PnpPagedStats, route), 25 * 8);
        assert_eq!(
            std::mem::offset_of!(PnpPagedStats, gpu_reserved_bytes),
            26 * 8
        );
        assert_eq!(std::mem::offset_of!(PnpPagedStats, ms_paused), 27 * 8);
    }

    /// A version-1 struct is read as version 1 even when a longer allocation
    /// follows it, and is the auto context; a version-2 struct with no
    /// budget is the auto context too, with or without a scratch directory;
    /// an explicit budget needs one; the resident prover is the flags word's
    /// or the environment's; unknown versions and unknown flag bits are
    /// FORMAT.
    #[test]
    fn config_versions_are_read_by_their_own_layout() {
        let _serial = runtime::TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let was = std::env::var_os(auto::PNP_RESIDENT_PROVER_ENV);
        std::env::remove_var(auto::PNP_RESIDENT_PROVER_ENV);
        let s = CString::new("x").unwrap();
        let v1 = ConfigV1 {
            abi_version: 1,
            k: 13,
            memory_bytes: 1,
            max_witness_bytes: 1,
            key_location: s.as_ptr(),
            ir_path: s.as_ptr(),
            prover_path: s.as_ptr(),
            verifier_path: s.as_ptr(),
            srs_path: s.as_ptr(),
        };
        let cfg =
            unsafe { read_config(&v1 as *const ConfigV1 as *const PnpContextConfig) }.unwrap();
        let p = cfg.paged.expect("version 1 is the auto context");
        assert_eq!((p.scratch_dir, p.resident_budget_bytes), (None, 0));
        assert_eq!(cfg.k, 13);
        let mut v2 = PnpContextConfig {
            abi_version: 2,
            k: 13,
            memory_bytes: 1,
            max_witness_bytes: 1,
            key_location: s.as_ptr(),
            ir_path: s.as_ptr(),
            prover_path: s.as_ptr(),
            verifier_path: s.as_ptr(),
            srs_path: s.as_ptr(),
            scratch_dir: std::ptr::null(),
            resident_budget_bytes: 0,
            scratch_budget_bytes: 0,
            threads: 0,
            reserved: 0,
            deadline_ms: 0,
        };
        let p = unsafe { read_config(&v2) }
            .unwrap()
            .paged
            .expect("budget 0 is the auto context");
        assert_eq!((p.scratch_dir, p.resident_budget_bytes), (None, 0));
        v2.resident_budget_bytes = 1 << 30;
        assert_eq!(
            unsafe { read_config(&v2) }.err(),
            Some(PNP_ERR_NULL_ARG),
            "an explicit budget needs a scratch dir"
        );
        v2.scratch_dir = s.as_ptr();
        let p = unsafe { read_config(&v2) }.unwrap().paged.unwrap();
        assert_eq!(
            (p.scratch_dir, p.resident_budget_bytes),
            (Some("x"), 1 << 30)
        );
        v2.resident_budget_bytes = 0;
        let p = unsafe { read_config(&v2) }.unwrap().paged.unwrap();
        assert_eq!((p.scratch_dir, p.resident_budget_bytes), (Some("x"), 0));
        // The resident prover: the flag, then the environment.
        v2.reserved = auto::FLAG_RESIDENT_PROVER;
        assert!(
            unsafe { read_config(&v2) }.unwrap().paged.is_none(),
            "the flag selects the resident prover"
        );
        // Bit 1 is PNP_CONTEXT_FLAG_RESUMABLE, bit 2
        // PNP_CONTEXT_FLAG_PLAIN_SCRATCH; bit 3 is the first
        // unknown one.
        v2.reserved = 8;
        assert_eq!(
            unsafe { read_config(&v2) }.err(),
            Some(PNP_ERR_FORMAT),
            "an unknown flag bit is FORMAT"
        );
        v2.reserved = crate::sealing::FLAG_PLAIN_SCRATCH;
        let p = unsafe { read_config(&v2) }
            .unwrap()
            .paged
            .expect("a plain scratch is still the paged prover");
        assert!(p.plain_scratch && !p.resumable, "the plain flag alone");
        v2.reserved = crate::sealing::FLAG_PLAIN_SCRATCH | crate::resume::FLAG_RESUMABLE;
        let p = unsafe { read_config(&v2) }.unwrap().paged.unwrap();
        assert!(
            p.plain_scratch && p.resumable,
            "a plain resumable set is allowed"
        );
        v2.reserved = 0;
        assert!(
            !unsafe { read_config(&v2) }
                .unwrap()
                .paged
                .unwrap()
                .plain_scratch,
            "sealed by default"
        );
        std::env::set_var(auto::PNP_RESIDENT_PROVER_ENV, "1");
        assert!(
            unsafe { read_config(&v2) }.unwrap().paged.is_none(),
            "the environment selects the resident prover"
        );
        assert!(
            unsafe { read_config(&v1 as *const ConfigV1 as *const PnpContextConfig) }
                .unwrap()
                .paged
                .is_none()
        );
        std::env::remove_var(auto::PNP_RESIDENT_PROVER_ENV);
        // Version 3 reads `deadline_ms`; version 2 never does
        // (the same bytes, the field set: not read); version 4 is unknown.
        v2.deadline_ms = 2500;
        assert_eq!(
            unsafe { read_config(&v2) }.unwrap().deadline_ms,
            0,
            "version 2 stops at `reserved`"
        );
        v2.abi_version = 3;
        let cfg = unsafe { read_config(&v2) }.unwrap();
        assert_eq!(cfg.deadline_ms, 2500);
        assert!(
            cfg.paged.is_some(),
            "version 3 is the auto context like version 2"
        );
        v2.abi_version = 4;
        assert_eq!(unsafe { read_config(&v2) }.err(), Some(PNP_ERR_FORMAT));
        match was {
            Some(v) => std::env::set_var(auto::PNP_RESIDENT_PROVER_ENV, v),
            None => std::env::remove_var(auto::PNP_RESIDENT_PROVER_ENV),
        }
    }

    fn check_caller_api(backend: u32) {
        let _serial = runtime::TESTS.lock().unwrap();
        if !pnp_workload::deployed::fixtures_present() {
            return;
        }
        // The resident prover, under the A/B switch: this test runs against
        // the artefacts in the user's zk-params cache, and the auto context
        // would install a key index beside them (`tests/auto_context.rs`
        // covers the auto path on copies).
        let was = std::env::var_os(auto::PNP_RESIDENT_PROVER_ENV);
        std::env::set_var(auto::PNP_RESIDENT_PROVER_ENV, "1");
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(v) => std::env::set_var(auto::PNP_RESIDENT_PROVER_ENV, v),
                    None => std::env::remove_var(auto::PNP_RESIDENT_PROVER_ENV),
                }
            }
        }
        let _restore = Restore(was);
        assert_eq!(pnp_trim(), PNP_OK);
        assert!(pnp_set_profile(1, 2) > 0);
        assert_eq!(
            crate::gpu::select_backend(backend, if backend == 0 { 0 } else { 64 << 20 }, 16),
            PNP_OK
        );
        let root = std::env::var_os("MIDNIGHT_PP")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(std::env::var_os("HOME").unwrap())
                    .join(".cache/midnight/zk-params")
            });
        let strings: Vec<_> = [
            "midnight/dust/spend".to_owned(),
            root.join("dust/9/spend.bzkir").display().to_string(),
            root.join("dust/9/spend.prover").display().to_string(),
            root.join("dust/9/spend.verifier").display().to_string(),
            root.join("bls_midnight_2p13").display().to_string(),
        ]
        .into_iter()
        .map(|s| CString::new(s).unwrap())
        .collect();
        let mut config = ConfigV1 {
            abi_version: 1,
            k: 13,
            memory_bytes: 1,
            max_witness_bytes: 1 << 20,
            key_location: strings[0].as_ptr(),
            ir_path: strings[1].as_ptr(),
            prover_path: strings[2].as_ptr(),
            verifier_path: strings[3].as_ptr(),
            srs_path: strings[4].as_ptr(),
        };
        let config_ptr = &config as *const ConfigV1 as *const PnpContextConfig;
        let mut handle = 99;
        assert_eq!(
            unsafe { pnp_context_prepare(config_ptr, &mut handle) },
            PNP_ERR_BUDGET
        );
        assert_eq!(handle, 0);
        config.memory_bytes = 1 << 30;
        config.k = 64;
        assert_eq!(
            unsafe { pnp_context_prepare(config_ptr, &mut handle) },
            PNP_ERR_UNSUPPORTED_SIZE
        );
        config.k = 13;
        assert_eq!(
            unsafe { pnp_context_prepare(config_ptr, &mut handle) },
            PNP_OK
        );
        let mut info = PnpContextInfo::default();
        assert_eq!(unsafe { pnp_context_info(handle, &mut info) }, PNP_OK);
        assert_eq!(info.k, 13);
        assert!(info.reserved_bytes <= config.memory_bytes);
        let witness = pnp_workload::deployed::preimage_bytes(pnp_workload::deployed::CIRCUITS[0].0)
            .expect("checked by fixtures_present");
        let mut out = vec![0x55; info.proof_capacity as usize];
        let mut written = 999;
        assert_eq!(
            unsafe {
                pnp_context_prove(
                    handle,
                    witness.as_ptr(),
                    witness.len(),
                    out.as_mut_ptr(),
                    1,
                    &mut written,
                )
            },
            PNP_ERR_BUFFER
        );
        assert_eq!(written as u64, info.proof_capacity);
        assert!(out.iter().all(|x| *x == 0x55));
        let run = |input: &[u8], out: &mut Vec<u8>| {
            let mut len = 0;
            assert_eq!(
                unsafe {
                    pnp_context_prove(
                        handle,
                        input.as_ptr(),
                        input.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut len,
                    )
                },
                PNP_OK
            );
            out[..len].to_vec()
        };
        let first = run(witness, &mut out);
        let second = run(witness, &mut out);
        assert_ne!(first, second, "every call obtains fresh OS randomness");
        let mut changed: ProofPreimage = decode(witness).unwrap();
        changed.binding_input = changed.binding_input + Fr::from(1u64);
        let mut alternate = Vec::new();
        midnight_serialize::tagged_serialize(&changed, &mut alternate).unwrap();
        let third = run(&alternate, &mut out);
        assert_ne!(first, third);
        let mut resources = PnpResourceStats::default();
        assert_eq!(unsafe { pnp_resource_stats(&mut resources) }, PNP_OK);
        assert!(resources.peak_rust_bytes <= config.memory_bytes);
        eprintln!(
            "native API backend={backend} reserved={} peak_rust={} proof_len={}",
            resources.reserved_bytes,
            resources.peak_rust_bytes,
            third.len()
        );
        if backend != 0 {
            let gpu = runtime::lock().unwrap().gpu.stats();
            assert!(gpu.gpu_calls > 0);
            assert_eq!(gpu.recovered_calls, 0);
            eprintln!("native API GPU stats: {gpu:?}");
        }
        let fixture = pnp_workload::deployed::Deployed::prepare("midnight/dust/spend").unwrap();
        assert!(fixture.verify(&first));
        assert!(fixture.verify(&second));
        assert!(
            !fixture.verify(&third),
            "changed public binding requires the changed statement"
        );
        let mut corrupt = first.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(!fixture.verify(&corrupt));
        let invalid = [0u8; 32];
        out.fill(0x55);
        assert_eq!(
            unsafe {
                pnp_context_prove(
                    handle,
                    invalid.as_ptr(),
                    invalid.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut written,
                )
            },
            PNP_ERR_WITNESS
        );
        assert_eq!(written, 0);
        assert!(out.iter().all(|x| *x == 0x55));
        let mut stats = PnpResourceStats::default();
        assert_eq!(unsafe { pnp_resource_stats(&mut stats) }, PNP_OK);
        assert!(stats.reserved_bytes > 0);
        let mut paged = PnpPagedStats::default();
        assert_eq!(
            unsafe { pnp_context_paged_stats(handle, &mut paged) },
            PNP_OK
        );
        assert_eq!(
            paged.resident_budget_bytes, 0,
            "the resident prover has no budget"
        );
        assert_eq!(paged.route, auto::ROUTE_RESIDENT_PROVER);
        assert_eq!(paged.proofs, 3);
        assert_eq!(pnp_context_release(handle), PNP_OK);
        assert_eq!(pnp_context_release(handle), PNP_ERR_HANDLE);
        assert_eq!(
            unsafe {
                pnp_context_prove(
                    handle,
                    witness.as_ptr(),
                    witness.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut written,
                )
            },
            PNP_ERR_HANDLE
        );
        assert_eq!(written, 0);
    }
}
