//! The paged context of each key location, and the cache that holds them.
//!
//! A [`Context`] is what the proofs of one location need, opened once. It is
//! built as `pnp_context_prepare` builds its context:
//!
//! * the IR and the verifier key are decoded;
//! * the `.prover` artefact is streamed into a **persistent key index**,
//!   keyed by the digest of the artefact. An index that an earlier prepare
//!   left is reopened in milliseconds, whether this crate, the FFI or
//!   `pnp-artefacts` installed it. Otherwise the index is installed;
//! * the SRS file is opened paged;
//! * the shape of the circuit is read off the head, for the model the plan
//!   uses.
//!
//! # The cache
//!
//! A [`Contexts`] cache holds one context for each location. Its key is the
//! location **and the [`Identity`] of the material**: the IR, the verifier
//! key and the artefact. A call whose verifier key differs from the cached
//! one reopens the context, so a proof is always self-verified against the
//! key of its call. The cache is warmed at plan time for every location a
//! transaction names.
//!
//! `plan.rs` gives each proof its budget: `Budget::split` for each context,
//! from the memory budget divided by the number of proofs at once. The call
//! carries the budgets in its plan and hands one to every proof. Nothing of
//! one call's plan is stored on the shared context.
//!
//! # One proof
//!
//! [`Context::prove`] runs `prove_paged` over a fresh tiered scratch, with
//! the RNG it is given, which is the provider's `StdRng` child. The proof is
//! self-verified against the verifier key of the location before its bytes
//! are returned. The bytes are those of the per-proof goldens, on the
//! resident prover and on the paged prover alike.
//!
//! The scratch follows the prover's sealing policy (`Config::sealing`). By
//! default it is sealed under a fresh session key from the host's CSPRNG for
//! each proof. It can also be sealed under the host's key, or be plain when
//! the host asks for that. Natively the scratch is a temporary file in the
//! scratch directory, unlinked when the store drops. In the browser it is the
//! pool's scratch slot, truncated.
//!
//! # The host
//!
//! Everything that depends on the platform goes through the [`Host`] the
//! [`Contexts`] were built with (`host.rs`): the scratch, the place of the
//! key index, the SRS blob, the clock and the entropy. The install and the
//! reopen are the same functions on every host ([`install_index`],
//! [`reopen_index`]). The head they keep has one format, shared with the FFI
//! and `pnp-artefacts` (`host::encode_head`).

use std::{
    collections::HashMap,
    io::{self, Read},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use midnight_proofs_v1::{
    circuit::Value,
    transcript::{CircuitTranscript, Transcript},
    utils::SerdeFormat,
};
use midnight_serialize::{tagged_deserialize, Deserializable, Tagged};
use midnight_transient_crypto::{
    curve::Fr,
    proofs::{Proof, ProofPreimage, ProverKey as UpstreamProverKey, VerifierKey, PARAMS_VERIFIER},
};
use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
use midnight_zkir::IrSource;
use pnp_accel_core::pool::PowerMode;
use pnp_keygen::v1::{
    install_pk_with, read_head, read_pk, Forms, Key, KeyHead, PagedSrs, Srs, SrsSource,
};
use pnp_store::{Budget, PhaseShape, Scratch, Sealing, Store, TieredBlob};
use rand::{CryptoRng, RngCore};

use crate::{
    host::{self, Host},
    keys::{Identity, KeySource, Material, ProverId, ProverKey},
    prover_kind::{self, ProverKind},
    Kind, TxError,
};

/// The field the deployed line proves over.
pub type F = midnight_curves_v1::Fq;

/// The largest circuit IR (`.bzkir`) accepted, on both ledger epochs.
///
/// Compiled contract circuits measured 0.07-0.16 bytes of IR per row at
/// `k = 13` to `15`, 0.8-2.3 at `k = 20` (a hash-heavy contract) and at most
/// 3.9 for the smallest circuits (`k = 6` to `9`). A circuit at the largest
/// `k` the prover takes (25) therefore stays near 130 MB at the densest. The
/// cap allows 32 bytes per row at `k = 25`.
///
/// The cap refuses inputs that no circuit produces. It is not a memory
/// budget: the plan works out what fits.
pub const MAX_IR: usize = 1 << 30;
/// The largest verifier key accepted; verifier keys are a few KiB at any k.
pub const MAX_VK: usize = 1 << 20;
/// The largest proof accepted.
const MAX_PROOF: usize = 1 << 20;

/// The configuration of a prover: how its contexts are built and where
/// their files go.
#[derive(Clone, Debug)]
pub struct Config {
    /// The directory for the scratch of every proof.
    ///
    /// It also holds the key index of a key passed as bytes (a contract
    /// circuit's) and of a key in a cache that cannot be written. Only the
    /// native host uses it: a host over blobs ignores it. The default is
    /// `pnp-tx` under the system's temporary directory.
    pub scratch_dir: PathBuf,
    /// The threads the proofs may use in total.
    ///
    /// 0 (the default) uses the pool policy's count for `power_mode`
    /// (`pnp_accel_core::pool::threads_for`).
    pub threads: usize,
    /// The QoS class of the proving threads.
    pub power_mode: PowerMode,
    /// The resident budget the key index is installed at
    /// (`Budget::block_rows`).
    ///
    /// The default is 256 MiB, which gives `B = n` (one block holds every
    /// row) up to `k = 20`.
    pub install_budget_bytes: u64,
    /// The forms a key index is installed with.
    ///
    /// `None` (the default) applies the rule. Natively, the rule first reads
    /// `PNP_KEY_INDEX_FORMS` from the environment. Otherwise it is
    /// `Forms::default_for(k)`: the class forms (`Forms::WithClasses`) up to
    /// `k = 15`, and `Forms::Both` above. The class forms make the paged
    /// prover considerably faster at `k = 13` to `15`, for a key index three
    /// times the size.
    ///
    /// A key index already on the host keeps the forms it was installed
    /// with.
    pub index_forms: Option<Forms>,
    /// How the threads are shared between proofs in flight (`plan.rs`).
    pub thread_split: ThreadSplit,
    /// The most proofs in flight at once, however many the memory budget
    /// admits.
    ///
    /// 0 (the default) means one per logical CPU.
    pub max_concurrency: usize,
    /// How the scratch, the resumable sets and the kept-proof records of
    /// this prover are stored on the device.
    ///
    /// They are sealed (encrypted and authenticated) under a fresh key per
    /// proof (`Sealing::Fresh`, the default), sealed under the host's key
    /// (`Sealing::Key`), or plain (`Sealing::Plain`). The bytes of the
    /// proofs are the same in every case.
    pub sealing: Sealing,
}

/// `Config::default`'s scratch directory: the user's own `pnp-tx-<uid>` in
/// the temp directory natively (`host::default_scratch_dir`, made mode 0700
/// by the host), the temp directory's `pnp-tx` elsewhere.
fn default_scratch() -> PathBuf {
    #[cfg(not(target_arch = "wasm32"))]
    {
        host::default_scratch_dir("pnp-tx")
    }
    #[cfg(target_arch = "wasm32")]
    {
        std::env::temp_dir().join("pnp-tx")
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            scratch_dir: default_scratch(),
            threads: 0,
            power_mode: PowerMode::default(),
            install_budget_bytes: 256 << 20,
            index_forms: None,
            thread_split: ThreadSplit::default(),
            max_concurrency: 0,
            sealing: Sealing::Fresh,
        }
    }
}

impl Config {
    /// The threads the proofs may use in total.
    pub fn threads(&self) -> usize {
        if self.threads == 0 {
            pnp_accel_core::pool::threads_for(self.power_mode).max(1)
        } else {
            self.threads
        }
    }
}

/// How `threads` are divided between the proofs in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ThreadSplit {
    /// The pool of every slot has all the threads.
    ///
    /// `c` proofs in flight run on `c·threads` pool threads, and the OS
    /// interleaves them. This is the default, chosen by measurement
    /// (`plan.rs`).
    #[default]
    Shared,
    /// Each slot has `threads / c` threads.
    ///
    /// There is no oversubscription, and a proof in a serial section leaves
    /// its share idle.
    Partitioned,
}

/// What one proof reported (the FFI's `PnpPagedStats`, the half a proof
/// fills).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProofStats {
    /// Wall-clock time of `prove_paged`, less the time the proof was parked,
    /// in ms.
    pub prove_ms: u64,
    /// The time this proof was paused, in ms.
    ///
    /// It is the change of the process-wide pause accumulator over the span
    /// of this proof (`pnp_accel_core::execution::paused_ms`). A pause
    /// during the proof counts here. A pause before the proof started or
    /// after it ended does not.
    pub ms_paused: u64,
    pub scratch_high_water: u64,
    pub scratch_reserved: u64,
    /// Scratch bytes read and written, RAM tier and disk together.
    pub scratch_read: u64,
    pub scratch_written: u64,
    /// The disk halves.
    pub scratch_disk_read: u64,
    pub scratch_disk_written: u64,
    pub ram_tier_used: u64,
    /// The bytes read from the context's key index over the span of this
    /// proof.
    ///
    /// The key index is one store per location, so a proof of the same
    /// location in flight at the same time adds its reads here. The
    /// transaction's `bytes_done` takes the change of each context once
    /// (`Session::bytes`).
    pub key_index_read: u64,
    /// The context's SRS reads over this proof's span (as above).
    pub srs_read: u64,
    /// A resumable proof: the record it resumed from (`phase id + 1`,
    /// step; 0 when it started fresh) and the checkpoints it wrote.
    pub resumed_from_phase: u64,
    pub resumed_from_step: u64,
    pub resume_checkpoints: u64,
    /// Whether the proof was reused in a resumable call after a kill.
    ///
    /// The killed call had finished the proof and kept its bytes in its set.
    /// This call verified the bytes and did not prove again. `prove_ms` is
    /// then the time of the verification.
    pub reused: bool,
    /// Whether the resident prover ran (`prover_kind.rs`: only when it is asked
    /// for).
    ///
    /// The resident prover has no scratch store, so every scratch counter
    /// above is 0. `key_index_read` is 0 too: the key was read decoded, once
    /// per context, not per proof.
    pub resident: bool,
}

impl ProofStats {
    /// The bytes the scratch store of this proof moved, reads and writes
    /// together.
    ///
    /// The count is exact per proof.
    pub fn scratch_bytes(&self) -> u64 {
        self.scratch_read + self.scratch_written
    }
}

/// A proof and what came with it.
pub struct Proved {
    /// The proof bytes, self-verified.
    pub bytes: Vec<u8>,
    /// The public inputs the proof was verified against.
    pub pis: Vec<Fr>,
    pub stats: ProofStats,
}

/// What one call's plan assigned a context (`plan.rs`); carried by the
/// call, handed to each proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assigned {
    /// The share of the total this context was split from.
    pub share_bytes: u64,
    /// The budget `prove_paged` runs under.
    pub budget: Budget,
    /// The scratch store's RAM tier.
    pub ram_tier: u64,
    /// The memory floor the model gives at that budget.
    pub floor: u64,
    /// Whether the memory floor fits the share.
    pub fits: bool,
    /// The bytes the model expects the stores to move for one proof.
    pub planned_io: u64,
    /// `"in-core (tiered)"` when the tier covers the scratch estimate,
    /// `"paged"` otherwise.
    pub route: &'static str,
    /// The model's wall-clock time for one proof of this context at this
    /// assignment, in ms (`PagedEstimate::pinned`, for the CPU).
    ///
    /// The slot queue orders the proofs by it, longest first (`exec.rs`).
    pub wall_ms: u64,
    /// The prover a proof of this context runs on under this assignment
    /// (`prover_kind.rs`): the paged prover, or the resident prover when it is
    /// asked for.
    ///
    /// [`Context::prove`] follows it. A resumable call is planned for the
    /// paged prover and runs `prove_resumable` regardless.
    pub prover_kind: ProverKind,
    /// The reason for the choice, in the journal's words.
    pub prover_kind_reason: &'static str,
    /// The resident forecast's peak the choice was made against (0 when
    /// there was none).
    pub resident_forecast_bytes: u64,
    /// The bytes this proof's scratch is predicted to hold on the device at
    /// this assignment: the scratch estimate less the RAM tier, as the
    /// device holds it ([`crate::limit::device_bytes`]). 0 when the tier
    /// covers the estimate (the scratch never leaves memory) and for the
    /// resident prover.
    pub scratch_device_bytes: u64,
    /// The share this proof has of the scratch ceiling of the call:
    /// `Options::scratch_limit_bytes` divided by the number of proofs at
    /// once.
    ///
    /// The scratch on the device may not grow past this length
    /// ([`crate::limit::LimitedBlob`]). 0 means no scratch ceiling, and the blob is
    /// the host's.
    pub scratch_limit_bytes: u64,
}

/// The counts that the plan's model and the split read off a lowered
/// circuit.
///
/// It is the `Shape` of `pnp-ffi/src/paged.rs`, rebuilt here from the
/// `pnp_ir::Circuit` of the head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub k: u32,
    pub fixed: usize,
    pub advice: usize,
    pub instance: usize,
    pub perm_cols: usize,
    /// Fixed columns nothing reads in Lagrange form
    /// (`pnp_keygen::lagrange_readers`): the index holds no Lagrange column
    /// of them.
    pub fixed_gates_only: usize,
    pub perm_sets: usize,
    pub lookups: usize,
    pub trash: usize,
    pub degree: usize,
    pub blinding_factors: usize,
    pub reach: usize,
    pub points: usize,
}

impl Shape {
    pub fn of_circuit(c: &pnp_ir::Circuit<F>, k: u32) -> Shape {
        let degree = c.degree.max(2);
        let chunk = (degree - 2).max(1);
        let rotations = c
            .advice_queries
            .iter()
            .chain(c.instance_queries.iter())
            .chain(c.fixed_queries.iter())
            .map(|(_, r)| r.0);
        let reach = rotations
            .clone()
            .map(|r| r.unsigned_abs() as usize)
            .max()
            .unwrap_or(0)
            .max(c.blinding_factors + 1);
        let mut rots: Vec<i32> = rotations.collect();
        rots.extend([0, 1, -1, -((c.blinding_factors as i32) + 1)]);
        rots.sort_unstable();
        rots.dedup();
        Shape {
            k,
            fixed: c.num_fixed,
            advice: c.num_advice,
            instance: c.num_instance,
            perm_cols: c.permutation_columns.len(),
            fixed_gates_only: pnp_keygen::lagrange_readers(c)
                .iter()
                .filter(|&&read| !read)
                .count(),
            perm_sets: c.permutation_columns.len().div_ceil(chunk),
            lookups: c.lookups.len(),
            trash: c.trashcans.len(),
            degree,
            blinding_factors: c.blinding_factors,
            reach,
            points: rots.len(),
        }
    }

    pub fn n(&self) -> usize {
        1usize << self.k
    }

    /// Classified columns one class of the numerator windows at once.
    pub fn bands(&self) -> usize {
        self.fixed
            + self.advice
            + self.instance
            + self.perm_cols
            + self.perm_sets
            + 3 * self.lookups
            + self.trash
    }

    /// The counts `pnp_store::Budget::split` reads.
    pub fn phase_shape(&self) -> PhaseShape {
        PhaseShape {
            bands: self.bands(),
            reach: self.reach,
            advice: self.advice,
            lookups: self.lookups,
            degree: self.degree,
            point_sets: self.points,
        }
    }

    /// The counts `pnp_admit`'s estimate reads.
    pub fn admit_shape(&self) -> pnp_admit::Shape {
        pnp_admit::Shape {
            advice: self.advice as u32,
            instance: self.instance as u32,
            fixed: self.fixed as u32,
            selectors: 0,
            permutation: self.perm_cols as u32,
            fixed_gates_only: self.fixed_gates_only as u32,
            lookups: self.lookups as u32,
            trashcans: self.trash as u32,
            degree: self.degree as u32,
            blinding_factors: self.blinding_factors as u32,
            max_query_rotation: self.reach as u32,
            point_sets: self.points as u32,
            source: pnp_admit::shape::ShapeSource::Arch,
        }
    }
}

/// One location's paged context.
pub struct Context {
    host: Arc<dyn Host>,
    pub location: String,
    pub k: u32,
    /// Whether the application supplied the material.
    pub external: bool,
    /// The digest of the artefact, which names the key index.
    pub digest: [u8; 32],
    /// The material's identity (`keys.rs`): what the cache compares.
    pub identity: Identity,
    ir: IrSource,
    vk: VerifierKey,
    max_bit_len: u8,
    head: KeyHead,
    index: Store<F>,
    srs: SrsSource,
    shape: Shape,
    /// The index file's bytes, and whether an earlier prepare's was reopened.
    pub index_bytes: u64,
    pub index_reused: bool,
    pub prepare_ms: u64,
    /// The prover's sealing policy at open (`Config::sealing`).
    sealing: Sealing,
    /// The artefact, for the resident prover's decode (`resident_keys`).
    prover_key: ProverKey,
    /// The key and the SRS decoded for the resident prover.
    ///
    /// They are decoded once per context, on the first resident proof, and
    /// kept for the next, as the FFI's resident context keeps them. A decode
    /// for every proof would cost more than the resident prover once saved
    /// at `k = 13`.
    resident: Mutex<Option<Arc<ResidentKeys>>>,
}

/// The resident prover's material: `pnp_prover::v1::prove`'s two inputs,
/// decoded exactly as `pnp-ffi`'s `prepare_resident` decodes them.
struct ResidentKeys {
    key: Key,
    srs: Srs,
}

impl Context {
    /// Build the context for `location` from `m` on `host`: the IR and the
    /// verifier key decoded, the key index reopened or installed, the SRS
    /// opened.
    pub fn open(
        host: &Arc<dyn Host>,
        location: &str,
        m: &Material,
        keys: &dyn KeySource,
        cfg: &Config,
    ) -> Result<Context, TxError> {
        let t0 = host.now_ms();
        let loc = location;
        let format = |what: &str, e: &dyn std::fmt::Display| {
            TxError::new(Kind::Format, format!("{loc}: {what}: {e}"))
        };
        if m.ir_source.len() > MAX_IR || m.verifier_key.len() > MAX_VK {
            return Err(TxError::new(
                Kind::Format,
                format!("{loc}: the IR or the verifier key is over the cap"),
            ));
        }
        let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source[..]))
            .map_err(|e| format("ir_source", &e))?;
        let vk: VerifierKey =
            tagged_deserialize(&mut &m.verifier_key[..]).map_err(|e| format("verifier_key", &e))?;
        pnp_accel_core::execution::checkpoint();
        // Bytes and blobs were digested once when the material was made; a
        // file is read from the sidecar `pnp_keygen` keeps against its
        // length and mtime (`ProverKey::digest_in`: beside an artefact, else
        // in the host's key records directory; a caller's file only there),
        // and streamed only when there is none — once, not once per open.
        let digest = match &m.identity.prover {
            ProverId::Digest(d) => *d,
            ProverId::File { .. } => m
                .prover_key
                .digest_in(host.key_records_dir().as_deref())
                .map_err(|e| TxError::new(Kind::Io, format!("{loc}: digest: {e}")))?,
        };
        // Then the scratch directory loses what keys no longer there and
        // processes that are gone left in it (at most once a day; never this
        // key's index).
        host.sweep_scratch(&digest);
        pnp_accel_core::execution::checkpoint();
        // The index where the host keeps one for this key and digest:
        // reopened when an earlier prepare (this crate's, the FFI's,
        // `pnp-artefacts`', the loader's) left a usable one, installed
        // otherwise — an unusable one is discarded first.
        let index_lock = host
            .index_lock(&m.prover_key, &digest)
            .map_err(|e| TxError::new(e.kind, format!("{loc}: {}", e.what)))?;
        let reopened = match reopen_index(&**host, &m.prover_key, &ir, &digest) {
            Ok(r) => r,
            Err(_) => {
                host.index_discard(&m.prover_key, &digest);
                None
            }
        };
        let index_reused = reopened.is_some();
        let (head, index, max_bit_len) = match reopened {
            Some(r) => r,
            None => {
                let (_, k) =
                    key_header(&mut m.prover_key.open().map_err(|e| {
                        TxError::new(Kind::Io, format!("{loc}: open prover key: {e}"))
                    })?)
                    .map_err(|e| format("prover_key", &e))?;
                let block = Budget {
                    resident_bytes: cfg.install_budget_bytes,
                    threads: 1,
                }
                .block_rows(1usize << k);
                match install_index(&**host, &m.prover_key, &ir, &digest, block, cfg.index_forms) {
                    Ok(r) => r,
                    Err(e) => {
                        host.index_discard(&m.prover_key, &digest);
                        return Err(TxError::new(e.kind, format!("{loc}: {}", e.what)));
                    }
                }
            }
        };
        drop(index_lock);
        pnp_accel_core::execution::checkpoint();
        let k = head.k;
        let srs_blob = keys
            .srs_blob(k)
            .map_err(|e| TxError::new(Kind::Artefacts, format!("{loc}: SRS for k={k}: {e}")))?;
        let srs = PagedSrs::open(srs_blob).map_err(|e| {
            TxError::new(
                if e.kind() == io::ErrorKind::InvalidData {
                    Kind::Format
                } else {
                    Kind::Io
                },
                format!("{loc}: SRS for k={k}: {e}"),
            )
        })?;
        if srs.k() != k {
            return Err(TxError::new(
                Kind::Format,
                format!("{loc}: the SRS is k={}, the key k={k}", srs.k()),
            ));
        }
        let shape = Shape::of_circuit(&head.circuit, k);
        let index_bytes = index.reserved();
        Ok(Context {
            host: host.clone(),
            location: loc.to_string(),
            k,
            external: m.external,
            digest,
            identity: m.identity.clone(),
            ir,
            vk,
            max_bit_len,
            head,
            index,
            srs: SrsSource::Paged(srs),
            shape,
            index_bytes,
            index_reused,
            prepare_ms: host.now_ms().saturating_sub(t0),
            sealing: cfg.sealing.clone(),
            prover_key: m.prover_key.clone(),
            resident: Mutex::new(None),
        })
    }

    /// The resident prover's key and SRS, decoded on the first call and kept
    /// (`ResidentKeys`): the artefact through its framing and the IR check
    /// into `read_pk`, nothing after the key; the SRS whole from the paged
    /// file (`PagedSrs::read_resident`: the same bytes as `Srs::read` on
    /// it), compacted to the affine tables as the FFI's resident context
    /// holds them. Two proofs of one location racing here decode once: the
    /// second waits on the lock and finds the first's.
    fn resident_keys(&self) -> Result<Arc<ResidentKeys>, TxError> {
        let mut slot = self.resident.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(keys) = slot.as_ref() {
            return Ok(keys.clone());
        }
        let loc = &self.location;
        let io = |what: &str, e: io::Error| TxError::new(Kind::Io, format!("{loc}: {what}: {e}"));
        let format = |what: &str, e: &dyn std::fmt::Display| {
            TxError::new(Kind::Format, format!("{loc}: prover_key: {what}: {e}"))
        };
        let mut r = self
            .prover_key
            .open()
            .map_err(|e| io("open prover key", e))?;
        let mut gz = open_prover_stream(&mut r).map_err(|e| format("framing", &e))?;
        let (_, k) = check_ir_prefix(&mut gz, &self.ir).map_err(|e| format("relation", &e))?;
        if k != self.k {
            return Err(TxError::new(
                Kind::Format,
                format!("{loc}: the key says k={k}, the context k={}", self.k),
            ));
        }
        pnp_accel_core::execution::checkpoint();
        let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
            &mut gz,
            SerdeFormat::RawBytes,
            self.ir.used_chips(),
        )
        .map_err(|e| format("read_pk", &e))?;
        let mut rest = [0u8; 1];
        if gz.read(&mut rest).map_err(|e| format("tail", &e))? != 0 {
            return Err(TxError::new(
                Kind::Format,
                format!("{loc}: bytes after the key"),
            ));
        }
        drop(gz);
        if key.k != k {
            return Err(TxError::new(
                Kind::Format,
                format!("{loc}: the key says k={k} and its columns k={}", key.k),
            ));
        }
        pnp_accel_core::execution::checkpoint();
        let paged = self.srs.paged().ok_or_else(|| {
            TxError::new(Kind::Io, format!("{loc}: the SRS is not the paged file"))
        })?;
        let mut srs = paged.read_resident().map_err(|e| io("SRS", e))?;
        srs.compact();
        pnp_accel_core::execution::checkpoint();
        let keys = Arc::new(ResidentKeys { key, srs });
        *slot = Some(keys.clone());
        Ok(keys)
    }

    /// The bytes this context holds decoded for the resident prover now.
    ///
    /// It is the `key_resident_bytes` of the forecast once `resident_keys`
    /// has run, and 0 before. The plan takes it off the memory budget for
    /// locations outside the transaction (`plan.rs`).
    pub fn resident_retained_bytes(&self) -> u64 {
        if self
            .resident
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_none()
        {
            return 0;
        }
        prover_kind::resident_forecast(self.k, self.shape.fixed, self.shape.perm_cols, 1)
            .map_or(0, |f| f.key_resident_bytes)
    }

    /// Drops the decoded key and SRS of the resident prover, if held.
    pub fn release_resident(&self) {
        *self.resident.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// The host this context's blobs come from.
    pub fn host(&self) -> &Arc<dyn Host> {
        &self.host
    }

    /// The location's IR.
    pub fn ir(&self) -> &IrSource {
        &self.ir
    }

    /// The circuit's shape, for the model.
    pub fn shape(&self) -> &Shape {
        &self.shape
    }

    /// The forms the location's key index holds (`KeyHead::forms`): what
    /// the plan's I/O term is computed for.
    pub fn index_forms(&self) -> pnp_admit::IndexForms {
        match self.head.forms() {
            Forms::Both => pnp_admit::IndexForms::Both,
            Forms::LagrangeOnly => pnp_admit::IndexForms::LagrangeOnly,
            Forms::WithClasses => pnp_admit::IndexForms::WithClasses,
        }
    }

    /// The IR's chips: `(jubjub, poseidon, sha2_256)`, for the estimate's
    /// architecture row.
    pub fn arch(&self) -> (bool, bool, bool) {
        let a = self.ir.used_chips();
        (a.jubjub, a.poseidon, a.sha2_256)
    }

    /// Key index bytes read through this context so far (every proof of
    /// the location).
    pub fn index_read(&self) -> u64 {
        self.index.io_bytes().0
    }

    /// The digest of the verifier key's bytes.
    ///
    /// It identifies the key a proof was verified against.
    pub fn vk_digest(&self) -> [u8; 32] {
        self.identity.vk
    }

    /// The out-of-circuit run: the pi skips the ledger's `check` wants, or
    /// the witness's fault.
    pub fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, TxError> {
        if preimage.key_location.0.as_ref() != self.location {
            return Err(TxError::new(
                Kind::Witness,
                format!(
                    "{}: a preimage for '{}'",
                    self.location, preimage.key_location.0
                ),
            ));
        }
        pnp_zkir_vm::preprocess(&self.ir, preimage)
            .map(|p| p.pi_skips)
            .map_err(|e| TxError::new(Kind::Witness, format!("{}: check: {e}", self.location)))
    }

    /// Whether the location's verifier key accepts `proof` for `pis`.
    pub fn verify(&self, proof: &[u8], pis: &[Fr]) -> bool {
        self.vk
            .verify(
                &PARAMS_VERIFIER,
                &Proof(proof.to_vec()),
                pis.iter().copied(),
            )
            .is_ok()
    }

    /// Makes one proof of `preimage`, drawing from `rng`, and self-verifies
    /// it.
    ///
    /// The proof runs on the prover that `assigned` names. `assigned` is the
    /// call's plan for this location: the paged prover under its budget, or
    /// the resident prover when it was asked for (`prover_kind.rs`). Both provers
    /// get the same transcript, instances and RNG, so the bytes are the same
    /// (the comparison is in `pnp-ffi/tests/auto_context.rs`).
    ///
    /// The errors are:
    ///
    /// * `Kind::Witness` when the circuit rejects the preimage;
    /// * `Kind::Verify` when the verifier key rejects the proof. The proving
    ///   key and the verifier key do not match, as in a dApp's mismatched key
    ///   pair, and the error names the location;
    /// * `Kind::Io` when a store failed;
    /// * `Kind::Cancelled` when the token was set. The slot catches the
    ///   unwind.
    pub fn prove<R: RngCore + CryptoRng>(
        &self,
        preimage: &ProofPreimage,
        assigned: &Assigned,
        rng: &mut R,
    ) -> Result<Proved, TxError> {
        self.prove_witnessed(preimage, None, assigned, rng)
    }

    /// [`Self::prove`] with the witness, when it is already known.
    ///
    /// The walk of the transaction without proving ran this preimage through
    /// the program of this circuit (`transaction.rs`, `Trace`). Its result is
    /// what `preprocess` would compute here again, because it is the same
    /// function of the same IR and the same preimage. The prover therefore
    /// takes it. With `None`, the program runs here.
    pub fn prove_witnessed<R: RngCore + CryptoRng>(
        &self,
        preimage: &ProofPreimage,
        witness: Option<pnp_zkir_vm::Preprocessed>,
        assigned: &Assigned,
        rng: &mut R,
    ) -> Result<Proved, TxError> {
        let loc = &self.location;
        if preimage.key_location.0.as_ref() != self.location {
            return Err(TxError::new(
                Kind::Witness,
                format!("{loc}: a preimage for '{}'", preimage.key_location.0),
            ));
        }
        let pre = match witness {
            Some(pre) => pre,
            None => pnp_zkir_vm::preprocess(&self.ir, preimage)
                .map_err(|e| TxError::new(Kind::Witness, format!("{loc}: preprocess: {e}")))?,
        };
        pnp_accel_core::execution::checkpoint();
        let circuit = MidnightCircuit::new(
            &self.ir,
            Value::known(pre.pis.clone()),
            Value::known(pre.clone()),
            Some(self.max_bit_len),
        );
        let com_inst = <IrSource as Relation>::format_committed_instances(&pre);
        let pi = <IrSource as Relation>::format_instance(&pre.pis)
            .map_err(|e| TxError::new(Kind::Witness, format!("{loc}: instance: {e}")))?;
        let mut transcript = CircuitTranscript::<blake2b_simd::State>::init();

        let (result, stats) = if assigned.prover_kind == ProverKind::Resident {
            // The resident prover: the key and the SRS decoded (once per
            // context), no scratch store; cancel, the deadline and pause
            // through the same checkpoints as the paged prover's.
            let keys = self.resident_keys()?;
            let paused0 = host::park::paused_ms();
            let t0 = self.host.now_ms();
            let result = pnp_prover::v1::prove(
                &keys.srs,
                &keys.key,
                &circuit,
                1,
                &[&com_inst[..], &pi[..]],
                pnp_prover::Quotient::ClassMajor,
                &mut transcript,
                rng,
            )
            .map_err(|e| TxError::new(Kind::Witness, format!("{loc}: prove: {e}")));
            pnp_accel_core::progress::finish();
            let ms_paused = host::park::paused_ms().saturating_sub(paused0);
            let stats = ProofStats {
                prove_ms: self
                    .host
                    .now_ms()
                    .saturating_sub(t0)
                    .saturating_sub(ms_paused),
                ms_paused,
                resident: true,
                ..ProofStats::default()
            };
            (result, stats)
        } else {
            // The scratch: the host's fresh scratch blob (a temp file in the
            // scratch directory, unlinked when the store drops; the pool's slot
            // in a browser) under the prover's sealing policy (by
            // default sealed under a fresh session key from the host's CSPRNG),
            // a RAM tier in front of it.
            let io =
                |what: &str, e: io::Error| TxError::new(Kind::Io, format!("{loc}: {what}: {e}"));
            let blob = self
                .host
                .scratch()
                .map_err(|e| TxError::new(e.kind, format!("{loc}: {}", e.what)))?;
            // The call's scratch ceiling, when it has one: this proof's share
            // of it under the blob the store writes to, so the device copy
            // cannot be made longer than the plan allowed (`limit.rs`).
            let blob: Box<dyn pnp_store::Blob> = if assigned.scratch_limit_bytes != 0 {
                Box::new(crate::limit::LimitedBlob::new(
                    blob,
                    assigned.scratch_limit_bytes,
                ))
            } else {
                blob
            };
            let host = self.host.clone();
            let sealed =
                Scratch::open(blob, &self.sealing, move |b| host.entropy(b)).map_err(|e| {
                    if crate::limit::is_exceeded(&e) {
                        TxError::new(Kind::ScratchLimit, format!("{loc}: scratch: {e}"))
                    } else if self.sealing.is_plain() {
                        io("scratch", e)
                    } else {
                        TxError::new(Kind::Random, format!("{loc}: session key: {e}"))
                    }
                })?;
            let tiered =
                Arc::new(TieredBlob::new(sealed, assigned.ram_tier).map_err(|e| io("tier", e))?);
            let scratch = Store::<F>::new(Box::new(tiered.clone()));
            let index_io0 = self.index.io_bytes();
            let srs0 = self.srs.paged().map(|s| s.bytes_read()).unwrap_or(0);
            let paused0 = host::park::paused_ms();
            let t0 = self.host.now_ms();
            let result = pnp_prover::v1::prove_paged(
                &self.srs,
                &self.head,
                &self.index,
                &scratch,
                &assigned.budget,
                &circuit,
                1,
                &[&com_inst[..], &pi[..]],
                &mut transcript,
                rng,
            );
            pnp_accel_core::progress::finish();
            let (read, written) = scratch.io_bytes();
            let split = scratch.io_split().unwrap_or_default();
            let ms_paused = host::park::paused_ms().saturating_sub(paused0);
            let stats = ProofStats {
                prove_ms: self
                    .host
                    .now_ms()
                    .saturating_sub(t0)
                    .saturating_sub(ms_paused),
                ms_paused,
                scratch_high_water: scratch.high_water(),
                scratch_reserved: scratch.reserved(),
                scratch_read: read,
                scratch_written: written,
                scratch_disk_read: split.disk_read,
                scratch_disk_written: split.disk_written,
                ram_tier_used: tiered.ram_bytes(),
                key_index_read: self.index.io_bytes().0.saturating_sub(index_io0.0),
                srs_read: self
                    .srs
                    .paged()
                    .map(|s| s.bytes_read())
                    .unwrap_or(0)
                    .saturating_sub(srs0),
                ..ProofStats::default()
            };
            drop(scratch);
            drop(tiered);
            let result = result.map_err(|e| match e {
                pnp_prover::Error::Store(e) if crate::limit::is_exceeded(&e) => {
                    TxError::new(Kind::ScratchLimit, format!("{loc}: store: {e}"))
                }
                pnp_prover::Error::Store(e) => TxError::new(Kind::Io, format!("{loc}: store: {e}")),
                other => TxError::new(Kind::Witness, format!("{loc}: prove: {other}")),
            });
            (result, stats)
        };
        result?;
        let bytes = transcript.finalize();
        pnp_accel_core::execution::checkpoint();
        if bytes.len() > MAX_PROOF {
            return Err(TxError::new(
                Kind::Format,
                format!("{loc}: a proof over the cap"),
            ));
        }
        let pis: Vec<Fr> = pre.pis.iter().copied().map(Fr).collect();
        // Self-verification against the location's verifier key: the proof
        // server does the same; a mismatched key pair fails here, by name,
        // not on chain.
        if !self.verify(&bytes, &pis) {
            return Err(TxError::new(
                Kind::Verify,
                format!(
                    "{loc}: self-verification failed (the prover and verifier keys do not match?)"
                ),
            ));
        }
        pnp_accel_core::execution::checkpoint();
        Ok(Proved { bytes, pis, stats })
    }

    /// [`prove`](Self::prove) under a resumable set (`resume.rs`).
    ///
    /// The scratch is the named, sealed file of the set, under a
    /// write-through RAM tier. A checkpoint record goes to the journal of the
    /// set at every phase boundary and sub-step. A record left by a killed
    /// proof of the same key index and witness is resumed. The RNG is the
    /// `ChaCha12Rng` that the `StdRng` of the leaf is, from `leaf_seed`.
    ///
    /// On success the scratch, the journal and the lock of the set are
    /// removed. When the record is refused, with an error that gives the
    /// reason, the proof runs fresh, once. `interrupt` is for tests: the proof
    /// ends there as a kill would end it (`Kind::Io`, "interrupted"), and the
    /// set is kept for the next call.
    ///
    /// The bytes of a finished proof are kept in the set
    /// (`ProofSet::save_proof`) until the transaction is out. A call after a
    /// kill therefore **reuses** the proofs the killed call finished: they
    /// are verified against the verifier key and not proven again
    /// (`ProofStats::reused`). It resumes the proof that was in flight. The
    /// bytes are those a fresh proof of that leaf would produce.
    pub fn prove_resumable(
        &self,
        preimage: &ProofPreimage,
        assigned: &Assigned,
        leaf_seed: [u8; 32],
        set: &crate::resume::ProofSet,
        interrupt: Option<pnp_prover::v1::resume::Interrupt>,
    ) -> Result<Proved, TxError> {
        self.prove_resumable_witnessed(preimage, None, assigned, leaf_seed, set, interrupt)
    }

    /// [`Self::prove_resumable`] with the witness, when it is already known,
    /// as in [`Self::prove_witnessed`].
    pub fn prove_resumable_witnessed(
        &self,
        preimage: &ProofPreimage,
        witness: Option<pnp_zkir_vm::Preprocessed>,
        assigned: &Assigned,
        leaf_seed: [u8; 32],
        set: &crate::resume::ProofSet,
        interrupt: Option<pnp_prover::v1::resume::Interrupt>,
    ) -> Result<Proved, TxError> {
        use rand_chacha::ChaCha12Rng;
        use rand_core::SeedableRng as _;
        let loc = &self.location;
        if preimage.key_location.0.as_ref() != self.location {
            return Err(TxError::new(
                Kind::Witness,
                format!("{loc}: a preimage for '{}'", preimage.key_location.0),
            ));
        }
        let pre = match witness {
            Some(pre) => pre,
            None => pnp_zkir_vm::preprocess(&self.ir, preimage)
                .map_err(|e| TxError::new(Kind::Witness, format!("{loc}: preprocess: {e}")))?,
        };
        pnp_accel_core::execution::checkpoint();
        let circuit = MidnightCircuit::new(
            &self.ir,
            Value::known(pre.pis.clone()),
            Value::known(pre.clone()),
            Some(self.max_bit_len),
        );
        let com_inst = <IrSource as Relation>::format_committed_instances(&pre);
        let pi = <IrSource as Relation>::format_instance(&pre.pis)
            .map_err(|e| TxError::new(Kind::Witness, format!("{loc}: instance: {e}")))?;
        let mut witness = Vec::new();
        midnight_serialize::tagged_serialize(preimage, &mut witness)
            .map_err(|e| TxError::new(Kind::Format, format!("{loc}: preimage: {e}")))?;
        let witness_digest = set.witness_digest(&witness);
        drop(witness);
        let t0 = self.host.now_ms();
        // The killed call finished this proof: its bytes, verified, are it.
        if let Some(bytes) = set.load_proof(&self.digest, &witness_digest) {
            let pis: Vec<Fr> = pre.pis.iter().copied().map(Fr).collect();
            if bytes.len() <= MAX_PROOF && self.verify(&bytes, &pis) {
                let stats = ProofStats {
                    prove_ms: self.host.now_ms().saturating_sub(t0),
                    reused: true,
                    ..ProofStats::default()
                };
                return Ok(Proved { bytes, pis, stats });
            }
            // Not this key pair's (the verifier key changed since): proven again.
            set.remove_proof();
        }
        let index_io0 = self.index.io_bytes();
        let srs0 = self.srs.paged().map(|s| s.bytes_read()).unwrap_or(0);
        let paused0 = host::park::paused_ms();
        let mut attempt = 0;
        let mut interrupt = interrupt;
        loop {
            attempt += 1;
            let opened =
                crate::resume::open_scratch(set, &self.digest, &witness_digest, assigned.ram_tier)?;
            let crate::resume::Opened {
                record,
                discarded: _,
                tier,
                store,
                mut journal,
                lock,
            } = opened;
            let resumed_from = record.as_ref().map(|cp| (cp.phase, cp.step));
            let mut transcript = CircuitTranscript::<blake2b_simd::State>::init();
            let mut rng = ChaCha12Rng::from_seed(leaf_seed);
            let (result, rstats) = {
                let mut sink = crate::resume::Sink {
                    tier: &tier,
                    journal: &mut journal,
                };
                let mut session = crate::resume::session(
                    &mut sink,
                    leaf_seed,
                    self.digest,
                    witness_digest,
                    record,
                    interrupt.take(),
                );
                let r = pnp_prover::v1::prove_paged_resumable(
                    &self.srs,
                    &self.head,
                    &self.index,
                    &store,
                    &assigned.budget,
                    &circuit,
                    1,
                    &[&com_inst[..], &pi[..]],
                    &mut transcript,
                    &mut rng,
                    &mut session,
                );
                (r, session.stats.clone())
            };
            pnp_accel_core::progress::finish();
            let (read, written) = store.io_bytes();
            let split = store.io_split().unwrap_or_default();
            let ms_paused = host::park::paused_ms().saturating_sub(paused0);
            let stats = ProofStats {
                prove_ms: self
                    .host
                    .now_ms()
                    .saturating_sub(t0)
                    .saturating_sub(ms_paused),
                ms_paused,
                scratch_high_water: store.high_water(),
                scratch_reserved: store.reserved(),
                scratch_read: read,
                scratch_written: written,
                scratch_disk_read: split.disk_read,
                scratch_disk_written: split.disk_written,
                ram_tier_used: tier.ram_bytes(),
                key_index_read: self.index.io_bytes().0.saturating_sub(index_io0.0),
                srs_read: self
                    .srs
                    .paged()
                    .map(|s| s.bytes_read())
                    .unwrap_or(0)
                    .saturating_sub(srs0),
                resumed_from_phase: rstats.resumed_from.map_or(0, |(ph, _)| ph.id() as u64 + 1),
                resumed_from_step: rstats.resumed_from.map_or(0, |(_, st)| st as u64),
                resume_checkpoints: rstats.checkpoints as u64,
                reused: false,
                resident: false,
            };
            match result {
                // A resumed attempt the store refused (a set the files no
                // longer bear out), or a record refused by name: the set goes
                // and the proof runs fresh, once.
                Err(pnp_prover::Error::Store(_)) if attempt == 1 && resumed_from.is_some() => {
                    let _ = journal.clear();
                    drop(store);
                    drop(tier);
                    continue;
                }
                Err(pnp_prover::Error::Resume(_)) if attempt == 1 => {
                    let _ = journal.clear();
                    drop(store);
                    drop(tier);
                    continue;
                }
                Err(pnp_prover::Error::Interrupted) => {
                    // The set stays: the next call resumes it.
                    drop(store);
                    drop(tier);
                    return Err(TxError::new(
                        Kind::Io,
                        format!(
                            "{loc}: interrupted at a checkpoint (a test's kill); the set is kept"
                        ),
                    ));
                }
                Err(pnp_prover::Error::Store(e)) => {
                    drop(store);
                    drop(tier);
                    return Err(TxError::new(Kind::Io, format!("{loc}: store: {e}")));
                }
                Err(other) => {
                    drop(store);
                    drop(tier);
                    return Err(TxError::new(
                        Kind::Witness,
                        format!("{loc}: prove: {other}"),
                    ));
                }
                Ok(()) => {
                    let _ = journal.clear();
                    drop(journal);
                    drop(store);
                    drop(tier);
                    let bytes = transcript.finalize();
                    pnp_accel_core::execution::checkpoint();
                    if bytes.len() > MAX_PROOF {
                        drop(lock);
                        set.remove_scratch();
                        return Err(TxError::new(
                            Kind::Format,
                            format!("{loc}: a proof over the cap"),
                        ));
                    }
                    let pis: Vec<Fr> = pre.pis.iter().copied().map(Fr).collect();
                    if !self.verify(&bytes, &pis) {
                        drop(lock);
                        set.remove_scratch();
                        return Err(TxError::new(Kind::Verify, format!("{loc}: self-verification failed (the prover and verifier keys do not match?)")));
                    }
                    // Kept for a call after a kill; the scratch, journal and
                    // lock go now; the whole set goes with the transaction.
                    let _ = set.save_proof(&self.digest, &witness_digest, &bytes);
                    drop(lock);
                    set.remove_scratch();
                    pnp_accel_core::execution::checkpoint();
                    return Ok(Proved { bytes, pis, stats });
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The `.prover` artefact and the key index.

/// Past the framing of a `.prover` artefact to the key's bytes: the tag,
/// the SCALE length of the gzip blob, then the blob inflated as it is read.
fn open_prover_stream<R: Read>(r: &mut R) -> io::Result<flate2::read::GzDecoder<io::Take<&mut R>>> {
    let current = format!(
        "{}{}:",
        midnight_serialize::GLOBAL_TAG,
        <UpstreamProverKey<IrSource> as Tagged>::tag()
    );
    let legacy = format!(
        "{}prover-key[v7](ir-source[v2]):",
        midnight_serialize::GLOBAL_TAG
    );
    let mut got = Vec::new();
    for _ in 0..256 {
        let mut byte = [0];
        r.read_exact(&mut byte)?;
        got.push(byte[0]);
        if got.len() > midnight_serialize::GLOBAL_TAG.len() && byte[0] == b':' {
            break;
        }
    }
    if got != current.as_bytes() && got != legacy.as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a midnight prover key (tag mismatch)",
        ));
    }
    let len = <u64 as Deserializable>::deserialize(r, 0)?;
    Ok(flate2::read::GzDecoder::new(r.take(len)))
}

/// `(max_bit_len, k)` from a `.prover` artefact's first bytes: nothing past
/// the inflated stream's first two is read.
pub fn key_header<R: Read>(r: &mut R) -> io::Result<(u8, u32)> {
    let mut gz = open_prover_stream(r)?;
    let mut hdr = [0u8; 2];
    gz.read_exact(&mut hdr)?;
    Ok((hdr[0], hdr[1] as u32))
}

/// The inflated stream's prefix — `[max_bit_len][k]`, then the relation,
/// which must be `ir` byte for byte (compared as it streams; a second
/// relation is never decoded). The reader is left at the proving key.
fn check_ir_prefix<R: Read>(gz: &mut R, ir: &IrSource) -> io::Result<(u8, u32)> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_string());
    let mut hdr = [0u8; 2];
    gz.read_exact(&mut hdr)
        .map_err(|e| bad(&format!("key header: {e}")))?;
    let mut canonical = Vec::new();
    ir.serialize_to_tagged(&mut canonical)?;
    let start = canonical[midnight_serialize::GLOBAL_TAG.len()..]
        .iter()
        .position(|b| *b == b':')
        .map(|n| midnight_serialize::GLOBAL_TAG.len() + n + 1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid canonical IR tag"))?;
    let canonical = &canonical[start..];
    let mut buf = vec![0u8; 64 * 1024];
    let mut at = 0;
    while at < canonical.len() {
        let take = buf.len().min(canonical.len() - at);
        gz.read_exact(&mut buf[..take])
            .map_err(|e| bad(&format!("key relation: {e}")))?;
        if buf[..take] != canonical[at..at + take] {
            return Err(bad("the relation inside the key is not the IR"));
        }
        at += take;
    }
    Ok((hdr[0], hdr[1] as u32))
}

/// The head of a key alone, without a key index.
///
/// It is `(KeyHead, max_bit_len)`, rebuilt from the first kilobytes of the
/// artefact, with empty id vectors. A host reads it to describe a key, and
/// the pin of the head codec encodes it.
pub fn read_key_head(key: &ProverKey, ir: &IrSource) -> Result<(KeyHead, u8), TxError> {
    let bad = |what: String| TxError::new(Kind::Format, format!("prover_key: {what}"));
    let mut r = key
        .open()
        .map_err(|e| TxError::new(Kind::Io, format!("open prover key: {e}")))?;
    let mut gz = open_prover_stream(&mut r).map_err(|e| bad(format!("key framing: {e}")))?;
    let (max_bit_len, _) = check_ir_prefix(&mut gz, ir).map_err(|e| bad(e.to_string()))?;
    let head = read_head::<_, MidnightCircuit<'static, IrSource>>(
        &mut gz,
        SerdeFormat::RawBytes,
        ir.used_chips(),
    )
    .map_err(|e| bad(format!("read_head: {e}")))?;
    Ok((head, max_bit_len))
}

/// Reopens a key index that an earlier prepare left on `host`.
///
/// The index may come from this crate, the FFI, `pnp-artefacts` or the
/// loader: they write one format (`host::encode_head`). Three checks must
/// pass:
///
/// * the head names this digest and `k`;
/// * the store opens over the layout;
/// * the head rebuilt from the first kilobytes of the artefact checks
///   against the store.
///
/// The result is `Ok(None)` when there is no index. It is `Err` when there is
/// one and it is unusable. The calling code then discards the index and
/// installs it again.
pub fn reopen_index(
    host: &dyn Host,
    key: &ProverKey,
    ir: &IrSource,
    digest: &[u8; 32],
) -> Result<Option<(KeyHead, Store<F>, u8)>, TxError> {
    let Some((bytes, blob)) = host.index_open(key, digest)? else {
        return Ok(None);
    };
    let bad =
        |what: String| TxError::new(Kind::Io, format!("key index {}: {what}", host::hex(digest)));
    let mut r = key.open().map_err(|e| bad(format!("open key: {e}")))?;
    let mut gz = open_prover_stream(&mut r).map_err(|e| bad(format!("key framing: {e}")))?;
    let (max_bit_len, k) = check_ir_prefix(&mut gz, ir).map_err(|e| bad(e.to_string()))?;
    let kept = host::decode_head(&bytes, digest, k).map_err(|e| bad(e.to_string()))?;
    let store =
        Store::<F>::open(blob, &kept.layout).map_err(|e| bad(format!("open store: {e}")))?;
    let mut head = read_head::<_, MidnightCircuit<'static, IrSource>>(
        &mut gz,
        SerdeFormat::RawBytes,
        ir.used_chips(),
    )
    .map_err(|e| bad(format!("read_head: {e}")))?;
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
    head.check(&store).map_err(|e| bad(format!("check: {e}")))?;
    Ok(Some((head, store, max_bit_len)))
}

/// Installs the key as a key index on `host`.
///
/// The artefact is streamed through its framing into `install_pk`, `block`
/// rows at a time. No byte may follow the last column. The store is flushed,
/// and then the head is committed beside it (`Host::index_commit`; natively
/// `.head.tmp`, then a rename).
///
/// The bytes the store writes are the same on every host, because the layout
/// and the columns come from `install_pk` alone. An index that the loader
/// installed can therefore be pinned against the native one by digest.
///
/// `forms` is the host's choice of index forms, or `None` for the rule
/// (`Forms::for_install`). The rule takes the override from the environment
/// natively. Otherwise it takes the class forms up to `CLASS_FORMS_MAX_K`,
/// and both forms above.
pub fn install_index(
    host: &dyn Host,
    key: &ProverKey,
    ir: &IrSource,
    digest: &[u8; 32],
    block: usize,
    forms: Option<Forms>,
) -> Result<(KeyHead, Store<F>, u8), TxError> {
    let io = |what: &str, e: io::Error| {
        TxError::new(
            Kind::Io,
            format!("key index {}: {what}: {e}", host::hex(digest)),
        )
    };
    let store = Store::<F>::new(host.index_create(key, digest)?);
    let mut r = key
        .open()
        .map_err(|e| TxError::new(Kind::Io, format!("open prover key: {e}")))?;
    let mut gz = open_prover_stream(&mut r)
        .map_err(|e| TxError::new(Kind::Format, format!("prover_key: {e}")))?;
    let (max_bit_len, k) = check_ir_prefix(&mut gz, ir)
        .map_err(|e| TxError::new(Kind::Format, format!("prover_key: {e}")))?;
    pnp_accel_core::execution::checkpoint();
    let head = install_pk_with::<_, MidnightCircuit<'static, IrSource>>(
        &mut gz,
        SerdeFormat::RawBytes,
        ir.used_chips(),
        &store,
        block,
        |k| forms.unwrap_or_else(|| Forms::for_install(k)),
    )
    .map_err(|e| TxError::new(Kind::Format, format!("install_pk: {e}")))?;
    let mut rest = [0u8; 1];
    if gz
        .read(&mut rest)
        .map_err(|e| TxError::new(Kind::Format, format!("key tail: {e}")))?
        != 0
    {
        return Err(TxError::new(Kind::Format, "bytes after the key"));
    }
    drop(gz);
    if head.k != k {
        return Err(TxError::new(
            Kind::Format,
            format!("the key says k={k} and its columns k={}", head.k),
        ));
    }
    store.flush().map_err(|e| io("flush", e))?;
    let out = host::encode_head(digest, head.k, &store.layout(), &head);
    host.index_commit(key, digest, &out)?;
    Ok((head, store, max_bit_len))
}

// ---------------------------------------------------------------------------
// The cache.

/// The cache of paged contexts: one for each location, opened once and shared
/// by every proof of that location.
///
/// It is the counterpart, for the paged prover, of `Circuits` in
/// `pnp-conformance`. The material of a location comes from the key source of
/// the call (`keys.rs`): the built-in locations from the base, the others
/// from the supplied material first.
///
/// A cached context is returned only when the [`Identity`] of the material
/// (IR, verifier key, artefact) equals the cached one. Otherwise the context
/// is reopened and replaces the cached one. Opens are serialised (`opening`),
/// so two calls that warm one location install its key index once.
pub struct Contexts {
    host: Arc<dyn Host>,
    cfg: Config,
    keys: Box<dyn KeySource>,
    map: Mutex<HashMap<String, Arc<Context>>>,
    opening: Mutex<()>,
}

impl Contexts {
    /// On the native host (`host::NativeHost` over `cfg.scratch_dir`).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(keys: impl KeySource + 'static, cfg: Config) -> Contexts {
        let host: Arc<dyn Host> = Arc::new(host::NativeHost::new(cfg.scratch_dir.clone()));
        Contexts::with_host(host, keys, cfg)
    }

    /// On `host`: the browser module's `OpfsHost`, or any other.
    pub fn with_host(host: Arc<dyn Host>, keys: impl KeySource + 'static, cfg: Config) -> Contexts {
        Contexts {
            host,
            cfg,
            keys: Box::new(keys),
            map: Mutex::new(HashMap::new()),
            opening: Mutex::new(()),
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The host every context's blobs, clock and entropy come from.
    pub fn host(&self) -> &Arc<dyn Host> {
        &self.host
    }

    pub fn keys(&self) -> &dyn KeySource {
        &*self.keys
    }

    /// The cached context for `location`, if opened.
    pub fn cached(&self, location: &str) -> Option<Arc<Context>> {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(location)
            .cloned()
    }

    /// The context for `location` over `source` (the call's supplied
    /// material layered on the cache), opened once per identity.
    /// `Kind::Artefacts` when nothing resolves the location.
    pub fn get(&self, location: &str, source: &dyn KeySource) -> Result<Arc<Context>, TxError> {
        let m = source
            .material(location)
            .map_err(|e| TxError::new(Kind::Io, format!("{location}: {e}")))?
            .ok_or_else(|| {
                TxError::new(
                    Kind::Artefacts,
                    format!("{location}: no key material in the cache or the supplied keys"),
                )
            })?;
        if let Some(c) = self.cached(location) {
            if c.identity == m.identity {
                // Used without a reopen: its index's last use is now, as an open would mark it.
                self.host.index_touch(&m.prover_key, &c.digest);
                return Ok(c);
            }
        }
        let _opening = self.opening.lock().unwrap_or_else(|p| p.into_inner());
        // Another caller may have opened it while this one waited.
        if let Some(c) = self.cached(location) {
            if c.identity == m.identity {
                return Ok(c);
            }
        }
        let c = Arc::new(Context::open(&self.host, location, &m, source, &self.cfg)?);
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(location.to_string(), c.clone());
        Ok(c)
    }

    /// Open every location now (the plan-time warm-up: shared per-circuit
    /// state must be warm before the workers start).
    pub fn warm<'a>(
        &self,
        locations: impl IntoIterator<Item = &'a str>,
        source: &dyn KeySource,
    ) -> Result<Vec<Arc<Context>>, TxError> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for loc in locations {
            if seen.insert(loc.to_string()) {
                out.push(self.get(loc, source)?);
            }
        }
        Ok(out)
    }

    /// The resident keys held decoded by every cached context whose
    /// location is not among `except` (`Context::resident_retained_bytes`):
    /// what a plan takes off its total for the locations it does not
    /// charge through a forecast.
    pub fn resident_retained_except(&self, except: &[Arc<Context>]) -> u64 {
        let map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        map.values()
            .filter(|c| !except.iter().any(|e| e.location == c.location))
            .map(|c| c.resident_retained_bytes())
            .sum()
    }

    /// Drop every cached context (their index stores and SRS files close).
    pub fn clear(&self) {
        self.map.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
}
