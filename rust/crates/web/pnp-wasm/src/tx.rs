//! The transaction on the browser host: `pnpw_prove_tx`, `pnpw_check_tx`,
//! `pnpw_estimate_tx`
//! over `pnp_tx::Prover` on [`OpfsHost`] — the same walk, the same paged
//! contexts, the same `PnpProvider` and the same bytes as `pnp_prove_tx`
//! natively, over the OPFS blobs the loader opened.
//!
//! # The ledger epoch
//!
//! Ledger 8 and ledger 9 transactions run over one host, one attachment
//! table, one scratch and one set of result buffers. The three entry points
//! that differ by epoch — [`pnpw_prove_tx`], [`pnpw_check_tx`] and
//! [`pnpw_estimate_tx`] — take it as their first argument ([`ledger`]: 8 or
//! 9); an epoch the module does not know is a [`codes::FORMAT`] with the
//! reason in [`pnpw_tx_error`]. Every other export (the host, the
//! attachments, the digests, the errors, the statistics, the prover) is the
//! same call for both, and a reconfiguration drops the ledger 9 contexts as
//! well ([`crate::tx_v9`] keeps them).
//!
//! # `OpfsHost`
//!
//! `pnp_tx::Host` (the seam) over the module's pool:
//!
//! * the **scratch** is the pool's scratch slot ([`pnpw_tx_host`], default
//!   `POOL.scratch`), truncated when a proof opens it and again when the
//!   proof's store drops (`SlotScratch`: the bytes go as a native temp
//!   file's do), sealed under a session key
//!   from `pnpw_entropy` — or under the host's key, or
//!   plain, as the instance's `pnpw_scratch_sealing` policy says
//!   (`Config::sealing`) — the RAM tier in front of it, what
//!   `pnpw_store_open_tiered` composes for a paged proof;
//! * the **key index** of a location is the slot the loader attached for
//!   it (`attachTxKeys({indexes})` → [`pnpw_tx_attach_index`]): the store
//!   `pnp_tx::install_index` builds, the same bytes as
//!   `pnp_artefacts::index::install`'s natively (a loader test
//!   pins the digest), after a 64 KiB header holding
//!   the native head (`pnp_tx::host::encode_head`) behind a `u32` length —
//!   so a second load reopens it in milliseconds; a location without a
//!   slot gets its index in linear memory (`MemBlob`) for this instance's
//!   life, which is the "index in RAM" route and costs its size;
//! * the **journal** of a resumable set is the pool's checkpoint slot
//!   (default `POOL.checkpoint`), the set's scratch the scratch slot, and
//!   the **lock** is the sync access handle's own exclusivity (Chrome
//!   grants one `FileSystemSyncAccessHandle` per file: a second worker
//!   cannot open the pool's journal at all), so `Host::set_lock` is a unit;
//!   the kept proof of a killed call has no slot here and
//!   [`pnpw_prove_tx`] runs non-resumable (`Options::resumable = None`);
//! * **`run`** is inline: the check, the warm-up and the plan run on the
//!   calling thread (`run_blocking`), and every proof runs inside the
//!   provider's `submit` ([`InlineSlots`]: `Submitted::ready`), so the
//!   ledger's `join_all` settles in one poll — the model `pnp-tx-host`'s
//!   `drive` established. Slots are **one**: the proofs of a transaction
//!   run one after another, each with the threads build's rayon pool
//!   inside it (`Config.threads = pnpw_threads()`); inter-proof
//!   concurrency in a browser is a second worker with its own pool
//!   (measured, N=2);
//! * the **clock** is the host's `performance.now()`, learned through the
//!   `pnpw_progress` import (the module has no clock of its own; the call
//!   carries the running proof's own snapshot, so it is one more progress
//!   message, never a fabricated one); the **entropy** is `pnpw_entropy`;
//!   the **memory budget** is the loader's ([`pnpw_tx_host`]'s `total_bytes`,
//!   `autoBudget`'s total), never a device reading the module cannot take;
//!   the calibration and the floor overheads are the wasm host's, the same
//!   the split uses for a paged proof.
//!
//! # Keys
//!
//! "Keys per location installed by the loader": the loader fetches each
//! built-in location's `.prover`, `.verifier` and `.bzkir` and every needed
//! `bls_midnight_2p<k>` into OPFS blobs (`fetchArtefacts`) and attaches
//! their ids here — [`pnpw_tx_attach`] per location, [`pnpw_tx_attach_srs`]
//! per `k`, [`pnpw_tx_attach_index`] for the index slot. The `.prover` is
//! read where it lies (`pnp_tx::ProverKey::Blob`), digested once per
//! attach for the context cache's identity; the SRS is opened paged over
//! its blob. The dApp's material comes with the transaction in the input
//! buffer, framed as `pnp_tx_host::decode_keys` reads it, layered under the
//! attached built-ins in upstream's resolver order (`pnp_tx::keys`).
//! `pnpw_key_install` / `pnpw_key_open` accept a deployed `.prover` too
//! ([`install_deployed`], [`reopen_deployed`]): the loader's
//! `installDeployedKey` installs the index ahead of the first transaction
//! and the module reopens it.
//!
//! # Randomness
//!
//! [`pnpw_prove_tx`] seeds the walk's root `StdRng` from the host's CSPRNG
//! (`pnp_tx::seed_from` over `OpfsHost::entropy`, `crypto.getRandomValues`
//! into linear memory, never a JavaScript copy); no seed crosses the
//! export.
//!
//! Seeded proving is for tests only. `pnpw_prove_tx_seeded` (a `stand` build
//! only) is the conformance twin — the goldens' root
//! `StdRng::seed_from_u64(seed)` — and, like `pnpw_prove_paged`'s golden
//! mode, never sees a real witness. A module built without `stand` has no
//! seeded path at all: the export is absent and the tx crates are built
//! without their `seeded-for-tests` feature.
//!
//! # The channels
//!
//! The channels' cell and imports carry the transaction: the cancel cell is
//! read at every checkpoint of every proof (inside the blocks, as for a
//! paged proof — a cancel is a trap on this target, the instance is
//! condemned), `pnpw_event(9, done, total)` marks the plan and each proof's
//! end (`pnp_tx::Session::record`), and `pnpw_progress_snapshot` carries
//! `proofs_done` / `proofs_total` from the prover's own progress callback.
//! The deadline is the loader's cell (a cancel from a clock; `Host::deadline`
//! answers `None` here). A pause is n/a on this target.

use std::{
    collections::HashMap,
    io,
    sync::{
        atomic::{AtomicI32, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use midnight_zkir::IrSource;
use pnp_accel::{execution::CancelToken, pool::PowerMode};
use pnp_admit::Calibration;
use pnp_store::{Blob, FloorOverheads, MemBlob};
use pnp_tx::{
    host::{Deadline, Host, Lock, ProofSlots, SetPart},
    BlobReader, BudgetSource, Config, KeySource, Kind, Material, Options, ProverKey, Supplied,
    TxError,
};
use pnp_tx_host::{decode_keys, ProvingKeyMaterial};

use crate::{
    err, lock,
    paged::{host_store_blob, OffsetBlob, KEY_INDEX_HEADER_BYTES},
    publish_text, INPUT,
};

/// Error codes this module returns, beside [`crate::err`]'s.
pub mod codes {
    /// The transaction bytes, the keys blob or key material did not decode;
    /// `pnpw_tx_error` says which.
    pub const FORMAT: i32 = -21;
    /// A location neither attached nor supplied, or no SRS for its `k`.
    pub const ARTEFACTS: i32 = -22;
    /// A preimage its circuit rejects.
    pub const WITNESS: i32 = -23;
    /// A proof its verifier key rejects.
    pub const VERIFY: i32 = -24;
    /// A blob read failed; `pnpw_tx_error` says which.
    pub const IO: i32 = -25;
    /// The host's `pnpw_entropy` answered nothing.
    pub const RANDOM: i32 = -26;
    /// The largest circuit does not fit the memory budget at one proof at a time.
    pub const BUDGET: i32 = -27;
    /// The token was set (a cancel that arrived between the proofs; inside
    /// one it is a trap, never a return).
    pub const CANCELLED: i32 = -28;
    /// The deadline passed (as `CANCELLED`, by the cell's value 2).
    pub const DEADLINE: i32 = -29;
    /// The transaction's scratch ceiling ([`super::pnpw_tx_scratch_limit`])
    /// is not met: what its proofs would put on the pool's scratch slot does
    /// not fit it (refused before any proof), or a proof outgrew its share.
    /// Not `BUDGET`, which is the memory budget's; `pnpw_tx_error` says
    /// which proof, what it needs and the scratch ceiling.
    pub const SCRATCH_LIMIT: i32 = -30;
}

/// The default slots the host takes when [`pnpw_tx_host`] was not called:
/// the loader's `POOL.scratch` and `POOL.checkpoint`.
pub const DEFAULT_SCRATCH_ID: u32 = 5;
pub const DEFAULT_JOURNAL_ID: u32 = 6;

/// Key handles at or above this are deployed keys of this module
/// (`pnpw_key_install` on a deployed `.prover`); below, `paged.rs`'s.
pub const DEPLOYED_HANDLE_BASE: i32 = 1 << 24;

/// The ledger epochs a transaction entry point names in its first argument.
pub mod ledger {
    /// The ledger 8 line (proofs 0.7).
    pub const V8: u32 = 8;
    /// The ledger 9 line (both proof versions, ZKIR 2 and 3 circuits).
    pub const V9: u32 = 9;
}

/// A transaction entry point given an epoch it does not serve.
fn unknown_ledger(epoch: u32) -> i32 {
    fail(TxError::new(
        Kind::Format,
        format!("pnp-wasm: unknown ledger epoch {epoch} (8 or 9)"),
    ))
}

/// A call that changed what the ledger 9 contexts were built over (the host's
/// slots and memory budget, an attachment) drops them, as the ledger 8 prover is
/// dropped by `pnpw_tx_detach`; a refused call (a negative `result`) changed
/// nothing.
fn reset_ledger9(result: i32) -> i32 {
    if result >= 0 {
        crate::tx_v9::reset();
    }
    result
}

// ---------------------------------------------------------------------------
// What the loader attached
// ---------------------------------------------------------------------------

/// One attached location: the three artefact blobs and, optionally, the
/// index slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Attach {
    prover: u32,
    verifier: u32,
    ir: u32,
    index: Option<u32>,
    /// The `.prover`'s `index_digest` as the loader remembers it
    /// (`pnpw_tx_attach_hinted`) or as this instance last found it (an
    /// install or a reopen): used in place of streaming the blob only once
    /// the slot's head is seen to name it (`hinted_digest`).
    hint: Option<[u8; 32]>,
}

/// The loader's digest hint for an attached location, confirmed: `Some`
/// only when the location has an index slot whose head names the hinted
/// digest for this key's `k` (the native head format, `decode_head`), so
/// that what the hint saves is exactly the hash a successful reopen would
/// have repeated — 1.4 s at k=20 per reopen. Anything else —
/// no hint, no slot, an empty or torn slot, another digest in it — is
/// `None`, and the key is streamed as before. A hint can therefore never
/// name an index that is not there: an install always hashes.
fn hinted_digest(attach: &Attach, key: &ProverKey) -> io::Result<Option<[u8; 32]>> {
    let (Some(hint), Some(slot)) = (attach.hint, attach.index) else {
        return Ok(None);
    };
    let blob = host_store_blob(slot)?;
    let Some(head) = OpfsHost::read_slot_head(&*blob)? else {
        return Ok(None);
    };
    // ZKIR3 keys have a different header. Their current engine validates
    // and reopens the index itself; do not reject them while consulting a
    // retained-format digest hint.
    let k = match pnp_tx::context::key_header(&mut key.open()?) {
        Ok((_, k)) => k,
        Err(_) => return Ok(None),
    };
    Ok(pnp_tx::host::decode_head(&head, &hint, k)
        .ok()
        .map(|_| hint))
}

/// Remember `digest` as the location's hint (what `hinted_digest` will
/// confirm against the slot next time).
fn remember_digest(loc: &str, digest: [u8; 32]) {
    if let Some(k) = attached().keys.get_mut(loc) {
        k.hint = Some(digest);
    }
}

#[derive(Default)]
struct Attached {
    keys: HashMap<String, Attach>,
    srs: HashMap<u32, u32>,
    /// The material per location as last built, with the ids it was built
    /// from: the `.prover` is digested once per attach, not per call.
    materials: HashMap<String, (Attach, Material)>,
    /// Locations attached but not this call's ([`pnpw_tx_hide`]): no key
    /// material is found there, while the attachment, its material and the
    /// warm context built over it stay for the next call that shows it.
    hidden: std::collections::HashSet<String>,
}

static ATTACHED: std::sync::LazyLock<Mutex<Attached>> =
    std::sync::LazyLock::new(|| Mutex::new(Attached::default()));

/// The attached table.
fn attached() -> std::sync::MutexGuard<'static, Attached> {
    lock(&ATTACHED)
}
/// The last failure's text.
pub(crate) static LAST_ERROR: Mutex<String> = Mutex::new(String::new());
/// `(proofs_done, proofs_total)` of the running (or last) transaction.
pub(crate) static PROOFS_DONE: AtomicU64 = AtomicU64::new(0);
pub(crate) static PROOFS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// The last proven transaction's proofs — `(location, k, stats)` in
/// completion order — for [`pnpw_tx_proof_stats`].
pub(crate) static LAST_PROOFS: Mutex<Vec<(String, u32, pnp_tx::ProofStats)>> =
    Mutex::new(Vec::new());

/// What a transaction call answers when a step failed after its attempt was
/// journalled: the journal's own answer to a failed step (`BAD_WITNESS`),
/// except for the scratch ceiling's refusal, which keeps its code so that a
/// caller tells it from a failed proof by the code alone (the text is
/// [`pnpw_tx_error`]'s either way).
pub(crate) fn failed_step(own: i32, journalled: i32) -> i32 {
    if own == codes::SCRATCH_LIMIT {
        own
    } else {
        journalled
    }
}

/// The last failure's own code, as [`fail`] gave it: a journalled step
/// answers `BAD_WITNESS` whatever failed ([`failed_step`]), so a host that
/// must tell a witness its circuit rejects from material that does not
/// decode, read or verify reads this ([`pnpw_tx_error_code`]). Each
/// transaction call and key install starts at 0.
pub(crate) static LAST_CODE: AtomicI32 = AtomicI32::new(0);

pub(crate) fn begin_call() {
    LAST_CODE.store(0, Ordering::Relaxed);
}

pub(crate) fn fail(e: TxError) -> i32 {
    *lock(&LAST_ERROR) = e.what;
    let code = code_of(e.kind);
    LAST_CODE.store(code, Ordering::Relaxed);
    code
}

fn code_of(kind: Kind) -> i32 {
    match kind {
        Kind::Format => codes::FORMAT,
        Kind::Artefacts => codes::ARTEFACTS,
        Kind::Witness => codes::WITNESS,
        Kind::Verify => codes::VERIFY,
        Kind::Io => codes::IO,
        Kind::Random => codes::RANDOM,
        Kind::Budget => codes::BUDGET,
        Kind::ScratchLimit => codes::SCRATCH_LIMIT,
        Kind::Cancelled => codes::CANCELLED,
        Kind::Deadline => codes::DEADLINE,
    }
}

fn read_blob(id: u32) -> io::Result<Vec<u8>> {
    let blob = host_store_blob(id)?;
    let mut out = Vec::with_capacity(blob.len().min(1 << 24) as usize);
    io::Read::read_to_end(&mut BlobReader::new(blob), &mut out)?;
    Ok(out)
}

/// The attached blobs as a `pnp_tx::KeySource`: the `.bzkir` and the
/// `.verifier` read whole (kilobytes), the `.prover` left in its blob, the
/// material cached per attach; the SRS as its blob.
pub(crate) struct OpfsKeys {
    pub(crate) host: Arc<OpfsHost>,
}

impl KeySource for OpfsKeys {
    fn material(&self, location: &str) -> io::Result<Option<Material>> {
        let attach = {
            let a = attached();
            if a.hidden.contains(location) {
                return Ok(None);
            }
            let Some(&attach) = a.keys.get(location) else {
                return Ok(None);
            };
            if let Some((ids, m)) = a.materials.get(location) {
                if *ids == attach {
                    return Ok(Some(m.clone()));
                }
            }
            attach
        };
        let ir = read_blob(attach.ir)?;
        let vk = read_blob(attach.verifier)?;
        let key = ProverKey::Blob(host_store_blob(attach.prover)?);
        // The digest the slot's head already names, when the loader (or an
        // earlier install here) said which: the blob is not streamed.
        let current_line = match midnight_serialize::peek_tag(&mut io::Cursor::new(&ir))?.as_str() {
            "ir-source[v3-generic]" => true,
            "ir-source[v2-generic]" => matches!(
                IrSource::load_from_tagged(io::Cursor::new(&ir))?.version,
                midnight_zkir::IrMinorVersion::V2
            ),
            _ => false,
        };
        let external = !pnp_tx::is_builtin(location);
        let m = if current_line {
            // The two index digests include different proof-line domains.
            // Bind the OPFS slot under the same identity Context_v3 uses.
            let digest = pnp_keygen::v2::index_digest(&mut key.open()?)?;
            Material::with_prover_id(
                Arc::new(ir),
                Arc::new(vk),
                key,
                external,
                pnp_tx::ProverId::Digest(digest),
            )
        } else {
            match hinted_digest(&attach, &key)? {
                Some(d) => Material::with_prover_id(
                    Arc::new(ir),
                    Arc::new(vk),
                    key,
                    external,
                    pnp_tx::ProverId::Digest(d),
                ),
                None => Material::new(Arc::new(ir), Arc::new(vk), key, external)?,
            }
        };
        // The index slot is bound to the artefact's digest, which is what
        // `pnp_tx::Context::open` asks the host by; the digest is kept as
        // the location's hint, so the next material (this instance's, or
        // the loader's next load through `pnpw_tx_index_digest`) finds it
        // in the slot's head instead of the blob.
        let mut attach = attach;
        if let pnp_tx::ProverId::Digest(d) = &m.identity.prover {
            self.host.bind_index(*d, attach.index);
            attach.hint = Some(*d);
        }
        let mut a = attached();
        a.keys.insert(location.to_string(), attach);
        a.materials
            .insert(location.to_string(), (attach, m.clone()));
        Ok(Some(m))
    }

    fn srs_path(&self, k: u32) -> io::Result<std::path::PathBuf> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("pnp-wasm: the SRS for k={k} is a blob, not a file (pnpw_tx_attach_srs)"),
        ))
    }

    fn srs_blob(&self, k: u32) -> io::Result<Box<dyn Blob>> {
        let Some(&id) = attached().srs.get(&k) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("pnp-wasm: no SRS blob attached for k={k} (pnpw_tx_attach_srs)"),
            ));
        };
        Ok(Box::new(host_store_blob(id)?))
    }
}

// ---------------------------------------------------------------------------
// The host
// ---------------------------------------------------------------------------

/// What the loader told the host about the pool and the memory budget
/// ([`pnpw_tx_host`]).
#[derive(Clone, Copy, Debug)]
struct HostConfig {
    scratch_id: u32,
    journal_id: u32,
    /// The whole transaction's memory budget; 0 = the assumed 256 MiB.
    total_bytes: u64,
    /// The scratch the transaction's proofs may put on the pool's scratch
    /// slot at once ([`pnpw_tx_scratch_limit`]); 0 = no scratch ceiling.
    scratch_limit: u64,
}

/// `pnp_tx::Host` over the module's pool (module doc).
pub struct OpfsHost {
    cfg: Mutex<HostConfig>,
    /// The index slot per artefact digest, as the key source bound it;
    /// `None` when the loader attached no slot for the location.
    slots: Mutex<HashMap<[u8; 32], Option<u32>>>,
    /// Indexes with no slot: linear memory, this instance's life.
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    in_ram: Mutex<HashMap<[u8; 32], (Vec<u8>, Arc<MemBlob>)>>,
}

impl OpfsHost {
    fn new(cfg: HostConfig) -> OpfsHost {
        OpfsHost {
            cfg: Mutex::new(cfg),
            slots: Mutex::new(HashMap::new()),
            in_ram: Mutex::new(HashMap::new()),
        }
    }

    fn bind_index(&self, digest: [u8; 32], slot: Option<u32>) {
        lock(&self.slots).insert(digest, slot);
    }

    fn slot_of(&self, digest: &[u8; 32]) -> Option<u32> {
        lock(&self.slots).get(digest).copied().flatten()
    }

    fn io(what: &str, e: impl std::fmt::Display) -> TxError {
        TxError::new(Kind::Io, format!("pnp-wasm: {what}: {e}"))
    }

    /// The header region of an index slot: `[u32 0][u32 len][head bytes]`,
    /// zero-padded to `KEY_INDEX_HEADER_BYTES`; the store's bytes follow.
    ///
    /// The first word is zero on purpose. A slot of the key index's format 1
    /// began with the head's length, and the builds that wrote it answer a
    /// head they cannot decode with a store error that ends the loader's
    /// `installDeployedKey` (fixed in this build's `reopen_deployed`, but
    /// not in theirs). A zero there is, to them, "no head": a build of the
    /// format before that meets this build's slot installs over it, as this
    /// build installs over theirs — whose non-zero first word is not this
    /// layout, so not a head either.
    fn read_slot_head(blob: &dyn Blob) -> io::Result<Option<Vec<u8>>> {
        if blob.len() < SLOT_HEAD_AT {
            return Ok(None);
        }
        let mut words = [0u8; SLOT_HEAD_AT as usize];
        blob.read_at(0, &mut words)?;
        if words[..4] != [0u8; 4] {
            return Ok(None);
        }
        let len = u32::from_le_bytes(words[4..].try_into().expect("four bytes")) as u64;
        if len == 0
            || len > KEY_INDEX_HEADER_BYTES - SLOT_HEAD_AT
            || blob.len() < SLOT_HEAD_AT + len
        {
            return Ok(None);
        }
        let mut head = vec![0u8; len as usize];
        blob.read_at(SLOT_HEAD_AT, &mut head)?;
        Ok(Some(head))
    }
}

/// Where the head starts in an index slot: after the zero word and the
/// length ([`OpfsHost::read_slot_head`]).
const SLOT_HEAD_AT: u64 = 8;

/// The pool's scratch slot as one proof's scratch. Natively a proof's
/// scratch is a temp file, unlinked when its store drops (`host.rs`,
/// `FileBlob::temp_in`); the slot is one file for every proof, so its bytes
/// go at the same moment instead — the slot truncated to nothing when the
/// store drops, after `Phase::Done` or after a proof that failed. Without
/// it the file kept its high-water length until the next proof opened it:
/// 90 GiB in the browser's profile after a k=25 proof. A
/// resumable set's scratch is [`Host::set_open`]'s, not this — it has to
/// outlive a kill, and `resume.rs` removes it when the set is finished.
struct SlotScratch(Arc<dyn Blob>);

impl Blob for SlotScratch {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.0.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        self.0.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        self.0.write_at(off, from)
    }
    fn flush(&self) -> io::Result<()> {
        self.0.flush()
    }
    fn advise(&self, ranges: &[(u64, u64)]) {
        self.0.advise(ranges)
    }
    fn io_split(&self) -> Option<pnp_store::IoSplit> {
        self.0.io_split()
    }
}

impl Drop for SlotScratch {
    fn drop(&mut self) {
        // Best effort: a slot that cannot be truncated is the next proof's
        // `scratch()` to truncate (and to report), not this drop's.
        if self.0.set_len(0).is_ok() {
            let _ = self.0.flush();
        }
    }
}

impl Host for OpfsHost {
    fn scratch(&self) -> Result<Box<dyn Blob>, TxError> {
        let id = lock(&self.cfg).scratch_id;
        let blob = host_store_blob(id).map_err(|e| Self::io("scratch slot", e))?;
        blob.set_len(0).map_err(|e| Self::io("scratch slot", e))?;
        Ok(Box::new(SlotScratch(blob)))
    }

    fn index_open(
        &self,
        _key: &ProverKey,
        digest: &[u8; 32],
    ) -> Result<Option<(Vec<u8>, Box<dyn Blob>)>, TxError> {
        if let Some((head, mem)) = lock(&self.in_ram).get(digest) {
            return Ok(Some((head.clone(), Box::new(mem.clone()))));
        }
        let Some(slot) = self.slot_of(digest) else {
            return Ok(None);
        };
        let blob = host_store_blob(slot).map_err(|e| Self::io("index slot", e))?;
        let Some(head) =
            Self::read_slot_head(&*blob).map_err(|e| Self::io("index slot head", e))?
        else {
            return Ok(None);
        };
        Ok(Some((
            head,
            Box::new(OffsetBlob::new(blob, KEY_INDEX_HEADER_BYTES)),
        )))
    }

    fn index_create(&self, _key: &ProverKey, digest: &[u8; 32]) -> Result<Box<dyn Blob>, TxError> {
        match self.slot_of(digest) {
            Some(slot) => {
                let blob = host_store_blob(slot).map_err(|e| Self::io("index slot", e))?;
                // A stale header over freshly written bytes would be a
                // valid-looking index of the wrong key.
                blob.set_len(0).map_err(|e| Self::io("index slot", e))?;
                Ok(Box::new(OffsetBlob::new(blob, KEY_INDEX_HEADER_BYTES)))
            }
            None => {
                let mem = Arc::new(MemBlob::new());
                lock(&self.in_ram).insert(*digest, (Vec::new(), mem.clone()));
                Ok(Box::new(mem))
            }
        }
    }

    fn index_commit(
        &self,
        _key: &ProverKey,
        digest: &[u8; 32],
        head: &[u8],
    ) -> Result<(), TxError> {
        if let Some(entry) = lock(&self.in_ram).get_mut(digest) {
            entry.0 = head.to_vec();
            return Ok(());
        }
        let Some(slot) = self.slot_of(digest) else {
            return Err(TxError::new(Kind::Io, "pnp-wasm: no index to commit"));
        };
        if head.len() as u64 > KEY_INDEX_HEADER_BYTES - SLOT_HEAD_AT {
            return Err(TxError::new(Kind::Format, format!("pnp-wasm: a key head of {} bytes exceeds the {KEY_INDEX_HEADER_BYTES}-byte header", head.len())));
        }
        let blob = host_store_blob(slot).map_err(|e| Self::io("index slot", e))?;
        // The bytes first, the zero word and the length last: a header cut
        // mid-write has a zero length and reads as "not installed".
        blob.write_at(SLOT_HEAD_AT, head)
            .map_err(|e| Self::io("index slot head", e))?;
        blob.flush().map_err(|e| Self::io("index slot head", e))?;
        let mut words = [0u8; SLOT_HEAD_AT as usize];
        words[4..].copy_from_slice(&(head.len() as u32).to_le_bytes());
        blob.write_at(0, &words)
            .map_err(|e| Self::io("index slot head", e))?;
        blob.flush().map_err(|e| Self::io("index slot head", e))
    }

    fn index_discard(&self, _key: &ProverKey, digest: &[u8; 32]) {
        lock(&self.in_ram).remove(digest);
        if let Some(slot) = self.slot_of(digest) {
            if let Ok(blob) = host_store_blob(slot) {
                let _ = blob.set_len(0);
            }
        }
    }

    fn set_open(&self, set: &str, part: SetPart, truncate: bool) -> Result<Box<dyn Blob>, TxError> {
        let cfg = *lock(&self.cfg);
        let id = match part {
            SetPart::Scratch => cfg.scratch_id,
            SetPart::Journal => cfg.journal_id,
            SetPart::Proof | SetPart::Lock => {
                return Err(TxError::new(Kind::Io, format!("pnp-wasm: resumable set {set}: no pool slot for a kept proof on this host (the transaction is not resumable across a kill in this revision)")));
            }
        };
        let blob = host_store_blob(id).map_err(|e| Self::io("set slot", e))?;
        if truncate {
            blob.set_len(0).map_err(|e| Self::io("set slot", e))?;
        }
        Ok(Box::new(blob))
    }

    fn set_exists(&self, _set: &str, part: SetPart) -> bool {
        let cfg = *lock(&self.cfg);
        let id = match part {
            SetPart::Scratch => cfg.scratch_id,
            SetPart::Journal => cfg.journal_id,
            SetPart::Proof | SetPart::Lock => return false,
        };
        host_store_blob(id).map(|b| !b.is_empty()).unwrap_or(false)
    }

    fn set_remove(&self, _set: &str, part: SetPart) {
        let cfg = *lock(&self.cfg);
        let id = match part {
            SetPart::Scratch => cfg.scratch_id,
            SetPart::Journal => cfg.journal_id,
            SetPart::Proof | SetPart::Lock => return,
        };
        if let Ok(blob) = host_store_blob(id) {
            let _ = blob.set_len(0);
        }
    }

    /// The sync access handle's own exclusivity (module doc): nothing to
    /// take here, nothing another worker could take either.
    fn set_lock(&self, _set: &str) -> Result<Lock, TxError> {
        Ok(Lock::new(()))
    }

    fn run_blocking(
        &self,
        _threads: usize,
        _mode: PowerMode,
        token: &CancelToken,
        job: &mut (dyn FnMut() + Send),
    ) -> Result<(), TxError> {
        if token.is_cancelled() {
            return Err(TxError::new(Kind::Cancelled, "cancelled"));
        }
        job();
        Ok(())
    }

    fn slots(
        &self,
        _count: usize,
        threads_per_slot: usize,
        _mode: PowerMode,
        token: CancelToken,
    ) -> Result<Arc<dyn ProofSlots>, TxError> {
        Ok(Arc::new(InlineSlots {
            token,
            threads: threads_per_slot.max(1),
        }))
    }

    fn deadline(&self, _token: &CancelToken, _after: Duration) -> Option<Box<dyn Deadline>> {
        None
    }

    fn entropy(&self, buf: &mut [u8]) -> io::Result<()> {
        crate::paged::host_entropy(buf)
    }

    fn now_ms(&self) -> u64 {
        clock_ms()
    }

    fn memory_budget(&self, caller: Option<u64>) -> (u64, BudgetSource, Option<u64>) {
        match caller.filter(|&c| c != 0) {
            Some(c) => (c, BudgetSource::Caller, None),
            None => (
                pnp_tx::plan::ASSUMED_TOTAL_BYTES,
                BudgetSource::Assumed,
                None,
            ),
        }
    }

    fn max_slots(&self) -> usize {
        1
    }

    fn calibration(&self) -> Calibration {
        Calibration::wasm()
    }

    fn floor_overheads(&self) -> FloorOverheads {
        crate::paged::floor_overheads()
    }
}

/// The one slot of this host: the job runs inside `submit`, on the calling
/// thread, with the module's rayon pool inside it; the future comes back
/// resolved.
struct InlineSlots {
    token: CancelToken,
    threads: usize,
}

impl ProofSlots for InlineSlots {
    fn submit(
        &self,
        job: Box<dyn FnOnce() -> Result<pnp_tx::context::Proved, TxError> + Send + 'static>,
    ) -> pnp_tx::exec::Submitted<pnp_tx::context::Proved> {
        if self.token.is_cancelled() {
            return pnp_tx::exec::Submitted::ready(Err(TxError::new(
                Kind::Cancelled,
                "cancelled before the proof started",
            )));
        }
        pnp_tx::exec::Submitted::ready(job())
    }
    fn count(&self) -> usize {
        1
    }
    fn threads_per_slot(&self) -> usize {
        self.threads
    }
    fn token(&self) -> &CancelToken {
        &self.token
    }
}

/// The host's clock: `performance.now()` as `pnpw_progress` returns it,
/// the call carrying the running proof's own snapshot. Off target, the
/// process clock.
fn clock_ms() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        let s = pnp_accel::progress::snapshot();
        // SAFETY: a host import taking scalars; no memory is touched.
        let now = unsafe {
            imp::pnpw_progress(
                s.phase,
                s.bytes_done as f64,
                s.bytes_planned as f64,
                s.blocks_done as f64,
            )
        };
        if now.is_finite() && now > 0.0 {
            now as u64
        } else {
            0
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        static ANCHOR: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        ANCHOR
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64
            + 1
    }
}

#[cfg(target_arch = "wasm32")]
mod imp {
    #[link(wasm_import_module = "pnpw_host")]
    extern "C" {
        /// The same import `progress.rs` calls (ABI 6); a second declaration
        /// of one import, not a second import.
        pub fn pnpw_progress(
            phase: u32,
            bytes_done: f64,
            bytes_planned: f64,
            blocks_done: f64,
        ) -> f64;
    }
}

// ---------------------------------------------------------------------------
// The prover, kept across calls
// ---------------------------------------------------------------------------

static HOST: Mutex<Option<Arc<OpfsHost>>> = Mutex::new(None);
/// The prover, with the thread count and the scratch sealing policy it
/// was built for (`pnpw_scratch_sealing` after a build rebuilds
/// it, as a pool size change does).
// Spelled out where it is used; an alias would only rename it.
#[allow(clippy::type_complexity)]
static PROVER: Mutex<
    Option<(
        (usize, pnp_store::Sealing, Option<pnp_keygen::v1::Forms>),
        Arc<pnp_tx::Prover>,
    )>,
> = Mutex::new(None);

pub(crate) fn host() -> Arc<OpfsHost> {
    let mut h = lock(&HOST);
    h.get_or_insert_with(|| {
        Arc::new(OpfsHost::new(HostConfig {
            scratch_id: DEFAULT_SCRATCH_ID,
            journal_id: DEFAULT_JOURNAL_ID,
            total_bytes: 0,
            scratch_limit: 0,
        }))
    })
    .clone()
}

/// The `pnp_tx::Prover` on this host, rebuilt when the pool's size changed
/// (`pnpw_threads_start` after the first call) or the scratch sealing
/// policy did (`pnpw_scratch_sealing`).
fn prover() -> Arc<pnp_tx::Prover> {
    let threads = crate::threads::pnpw_threads().max(1) as usize;
    let sealing = crate::paged::scratch_sealing();
    let forms = index_forms_v1();
    let mut p = lock(&PROVER);
    if let Some((built_for, prover)) = &*p {
        if *built_for == (threads, sealing.clone(), forms) {
            return prover.clone();
        }
    }
    let host = host();
    let cfg = Config {
        // Unused on this host: the scratch and the indexes are pool slots.
        scratch_dir: std::path::PathBuf::from("/pnp-tx"),
        threads,
        power_mode: PowerMode::default(),
        install_budget_bytes: 256 << 20,
        // The index forms are the module's switch (`pnpw_key_index_forms`):
        // the context's own installs (a key first met inside a transaction)
        // follow it as `install_deployed` does; `None` is the rule by `k`.
        index_forms: forms,
        thread_split: pnp_tx::ThreadSplit::Shared,
        // Slots are one (module doc); the host caps it too.
        max_concurrency: 1,
        // The instance's policy: sealed under a fresh key per
        // proof by default, the host's key, or plain.
        sealing: sealing.clone(),
    };
    let keys = OpfsKeys { host: host.clone() };
    let prover = Arc::new(pnp_tx::Prover::with_host(host, keys, cfg));
    *p = Some(((threads, sealing, forms), prover.clone()));
    prover
}

/// The module's index-forms switch (`pnpw_key_index_forms`) as the v1
/// enum the transaction line installs with; `None` is the rule by `k`.
pub(crate) fn index_forms_v1() -> Option<pnp_keygen::v1::Forms> {
    crate::paged::key_index_forms().map(|f| match f {
        pnp_keygen::v2::Forms::Both => pnp_keygen::v1::Forms::Both,
        pnp_keygen::v2::Forms::LagrangeOnly => pnp_keygen::v1::Forms::LagrangeOnly,
        pnp_keygen::v2::Forms::WithClasses => pnp_keygen::v1::Forms::WithClasses,
    })
}

pub(crate) fn total_bytes() -> u64 {
    lock(&host().cfg).total_bytes
}

/// The scratch ceiling the loader set ([`pnpw_tx_scratch_limit`]); 0 = none.
pub(crate) fn scratch_limit() -> u64 {
    lock(&host().cfg).scratch_limit
}

// ---------------------------------------------------------------------------
// Exports: the pool and the keys
// ---------------------------------------------------------------------------

/// Tell the host which pool slots it owns and the memory budget: `scratch_id`
/// the scratch every proof of a transaction runs on (`POOL.scratch` until
/// set), `journal_id` a resumable set's journal (`POOL.checkpoint` until
/// set), `total_bytes` the whole transaction's memory budget in linear memory
/// — `autoBudget(...).totalBytes` from the loader (the assumed 256 MiB
/// until set). A zero leaves that setting as it is, so a caller can set
/// the memory budget alone. Additive (ABI 6); a loader that never calls it
/// gets the defaults.
#[no_mangle]
pub extern "C" fn pnpw_tx_host(scratch_id: u32, journal_id: u32, total_bytes: f64) -> i32 {
    if !(total_bytes.is_finite() && total_bytes >= 0.0) {
        return err::BAD_JSON;
    }
    let host = host();
    let mut cfg = lock(&host.cfg);
    if scratch_id != 0 {
        cfg.scratch_id = scratch_id;
    }
    if journal_id != 0 {
        cfg.journal_id = journal_id;
    }
    if total_bytes != 0.0 {
        cfg.total_bytes = total_bytes as u64;
    }
    drop(cfg);
    reset_ledger9(0)
}

/// Set the scratch ceiling of the transaction calls that follow
/// ([`pnpw_prove_tx`], [`pnpw_estimate_tx`], either ledger epoch):
/// `limit_bytes` is the most the transaction's proofs may put on the pool's
/// scratch slot at once — what the OPFS file holds, sealed as it is written;
/// the RAM tier, the key index slots and the SRS are not scratch and are not
/// counted. 0 clears it (the default: no scratch ceiling, the call is what it was
/// before the export). The plan predicts what each proof puts on the slot
/// against the scratch ceiling's equal shares and refuses a transaction no
/// concurrency fits before any proof begins; a proof that outgrows its share
/// fails; both are [`codes::SCRATCH_LIMIT`] with the reason in
/// [`pnpw_tx_error`] (`pnp_tx::limit`). It is not `pnpw_tx_host`'s: that
/// call's zeros leave a setting as it is, and a scratch ceiling has to be clearable.
/// Additive (ABI 7), detected by name; a loader that never calls it has no
/// scratch ceiling. Returns 0, or [`err::BAD_JSON`] for a value that is not a
/// non-negative number.
#[no_mangle]
pub extern "C" fn pnpw_tx_scratch_limit(limit_bytes: f64) -> i32 {
    if !(limit_bytes.is_finite() && limit_bytes >= 0.0) {
        return err::BAD_JSON;
    }
    lock(&host().cfg).scratch_limit = limit_bytes as u64;
    0
}

/// Attach a built-in location's material: the location's UTF-8 name is
/// the first `loc_len` bytes of the input buffer (`pnpw_input_ptr`), the
/// three blobs hold its `.prover`, `.verifier` and `.bzkir`. Returns the
/// number of attached locations, or [`err::BAD_JSON`] for a bad name. A
/// re-attach with other ids re-digests the key; the index slot, if one was
/// attached, stays.
#[no_mangle]
pub extern "C" fn pnpw_tx_attach(loc_len: u32, prover: u32, verifier: u32, ir: u32) -> i32 {
    reset_ledger9(attach_with(loc_len, prover, verifier, ir, None))
}

/// [`pnpw_tx_attach`] with the `.prover`'s `index_digest` as the loader
/// remembers it: `hint_len` 32 and the 32 bytes at `hint_ptr` in this
/// module's linear memory (past the location's bytes at `pnpw_input_ptr`,
/// say), or `hint_len` 0 for no hint (then exactly `pnpw_tx_attach`).
/// Any other length is [`err::BAD_JSON`].
///
/// The hint is used only once the location's index slot is seen to name
/// it (`hinted_digest`): then the key is not streamed to learn a digest
/// the slot already states — the 1.4 s at k=20 every reopen paid. A hint
/// the slot does not name, or a location without a slot, is
/// ignored and the key streamed as before; an install always hashes. So a
/// stale or wrong hint costs nothing and changes nothing. The loader
/// learns the digest to remember from [`pnpw_tx_index_digest`] (or
/// `pnpw_index_digest` on a key handle) after a first open or install,
/// and keys it by the artefact's SHA-256 it verified.
#[no_mangle]
pub extern "C" fn pnpw_tx_attach_hinted(
    loc_len: u32,
    prover: u32,
    verifier: u32,
    ir: u32,
    hint_ptr: *const u8,
    hint_len: u32,
) -> i32 {
    match crate::paged::read_hint(hint_ptr, hint_len) {
        Ok(hint) => reset_ledger9(attach_with(loc_len, prover, verifier, ir, hint)),
        Err(code) => code,
    }
}

fn attach_with(loc_len: u32, prover: u32, verifier: u32, ir: u32, hint: Option<[u8; 32]>) -> i32 {
    let Some(loc) = input_location(loc_len) else {
        return err::BAD_JSON;
    };
    let mut a = attached();
    // An attach is the location's material for the calls from here on.
    a.hidden.remove(&loc);
    let before = a.keys.get(&loc);
    let index = before.and_then(|k| k.index);
    // A hint this instance found for the same `.prover` blob outlives a
    // re-attach without one; other bytes, another digest.
    let hint = hint.or_else(|| before.filter(|k| k.prover == prover).and_then(|k| k.hint));
    a.keys.insert(
        loc,
        Attach {
            prover,
            verifier,
            ir,
            index,
            hint,
        },
    );
    a.keys.len() as i32
}

/// Hide an attached location from the calls from here on (`hidden` 1), or
/// show it again (0): a hidden location finds no key material — a call
/// whose transaction needs it fails by name ([`codes::ARTEFACTS`], "no key
/// material") — while its attachment, its material and the warm context
/// over it stay, so showing it again costs nothing; nothing else is
/// detached or reset. The location's UTF-8 name is the first `loc_len`
/// bytes of the input buffer. Returns 0, [`codes::ARTEFACTS`] when the
/// location is not attached, or [`err::BAD_JSON`] for a bad name. A host
/// that attaches a key only for the calls that name it (a key read in
/// place, its file open during those calls alone) hides it from the rest.
#[no_mangle]
pub extern "C" fn pnpw_tx_hide(loc_len: u32, hidden: u32) -> i32 {
    let Some(loc) = input_location(loc_len) else {
        return err::BAD_JSON;
    };
    let mut a = attached();
    if !a.keys.contains_key(&loc) {
        return codes::ARTEFACTS;
    }
    if hidden != 0 {
        a.hidden.insert(loc);
    } else {
        a.hidden.remove(&loc);
    }
    0
}

/// The bytes the key index of an attached location would take, read from
/// its key's head before any install (`pnp_tx_v9::index_bytes`: the forms
/// this module's install would choose, each column on the store's 64 KiB
/// boundaries, and the working column a transforming install leaves
/// reserved — the most the slot holds after it, its header aside). What a
/// host makes room for when the storage refuses the slot. The location's
/// UTF-8 name is the first `loc_len` bytes of the input buffer. Returns the
/// bytes (a whole number as an `f64`), or a negative code with the reason in
/// [`pnpw_tx_error`]: [`codes::ARTEFACTS`] for a location not attached, a
/// format code for a retained-line key (its index is `pnp_tx`'s, not sized
/// here) or a key that does not read.
#[no_mangle]
pub extern "C" fn pnpw_tx_index_bytes(loc_len: u32) -> f64 {
    begin_call();
    let Some(loc) = input_location(loc_len) else {
        return f64::from(err::BAD_JSON);
    };
    match index_bytes_inner(&loc) {
        Ok(b) => b as f64,
        Err(e) => f64::from(fail(e)),
    }
}

fn index_bytes_inner(loc: &str) -> Result<u64, TxError> {
    let Some(attach) = attached().keys.get(loc).copied() else {
        return Err(TxError::new(
            Kind::Artefacts,
            format!("pnp-wasm: {loc}: not attached"),
        ));
    };
    let ir_bytes = read_blob(attach.ir).map_err(|e| {
        TxError::new(
            Kind::Io,
            format!("pnp-wasm: {loc}: .bzkir blob {}: {e}", attach.ir),
        )
    })?;
    let key = ProverKey::Blob(host_store_blob(attach.prover).map_err(|e| {
        TxError::new(
            Kind::Io,
            format!("pnp-wasm: {loc}: .prover blob {}: {e}", attach.prover),
        )
    })?);
    pnp_tx_v9::index_bytes(loc, &ir_bytes, &key, &crate::tx_v9::index_config())
        .map_err(|e| TxError::new(e.kind, format!("pnp-wasm: {loc}: {}", e.what)))
}

/// The `index_digest` an attached location's key was last found to have
/// — by a material built for a proof or an estimate, an install or a
/// reopen through `pnpw_key_install` / `pnpw_key_open`, or a confirmed
/// hint — written as 32 bytes at `out_ptr` (this module's linear memory;
/// `pnpw_input_ptr(32)` serves). Returns 0 when written, 1 when the
/// location is attached but nothing has yet found its digest (prove,
/// estimate or open first), [`codes::ARTEFACTS`] when it is not attached,
/// [`err::BAD_JSON`] for a bad name. What the loader stores against the
/// artefact's SHA-256 and hands back to [`pnpw_tx_attach_hinted`].
#[no_mangle]
pub extern "C" fn pnpw_tx_index_digest(loc_len: u32, out_ptr: *mut u8) -> i32 {
    let Some(loc) = input_location(loc_len) else {
        return err::BAD_JSON;
    };
    let a = attached();
    let Some(attach) = a.keys.get(&loc) else {
        return codes::ARTEFACTS;
    };
    let known = attach.hint.or_else(|| match a.materials.get(&loc) {
        Some((_, m)) => match &m.identity.prover {
            pnp_tx::ProverId::Digest(d) => Some(*d),
            _ => None,
        },
        None => None,
    });
    match known {
        Some(d) => {
            crate::paged::write_digest(out_ptr, &d);
            0
        }
        None => 1,
    }
}

/// Attach the key index slot of a location (the name as [`pnpw_tx_attach`]
/// takes it): the blob the index is installed into and reopened from
/// across loads. Without one the index lives in linear memory for this
/// instance. Returns the number of locations with a slot.
#[no_mangle]
pub extern "C" fn pnpw_tx_attach_index(loc_len: u32, index: u32) -> i32 {
    let Some(loc) = input_location(loc_len) else {
        return err::BAD_JSON;
    };
    let mut a = attached();
    let Some(k) = a.keys.get_mut(&loc) else {
        return err::BAD_HANDLE;
    };
    k.index = Some(index);
    // The material's digest, if it was built, now binds to the slot.
    if let Some((ids, m)) = a.materials.get_mut(&loc) {
        ids.index = Some(index);
        if let pnp_tx::ProverId::Digest(d) = &m.identity.prover {
            host().bind_index(*d, Some(index));
        }
    }
    let slots = a.keys.values().filter(|k| k.index.is_some()).count() as i32;
    drop(a);
    reset_ledger9(slots)
}

/// Attach the SRS blob for `k`. Returns the number of attached SRS files.
#[no_mangle]
pub extern "C" fn pnpw_tx_attach_srs(k: u32, blob: u32) -> i32 {
    if k == 0 || k > 32 {
        return err::BAD_JSON;
    }
    let mut a = attached();
    a.srs.insert(k, blob);
    let attached_srs = a.srs.len() as i32;
    drop(a);
    reset_ledger9(attached_srs)
}

/// Forget every attached location and SRS, and the prover's warm contexts
/// (their stores over the pool's blobs close with them).
#[no_mangle]
pub extern "C" fn pnpw_tx_detach() -> i32 {
    crate::tx_v9::reset();
    *attached() = Attached::default();
    *lock(&PROVER) = None;
    if let Some(h) = &*lock(&HOST) {
        lock(&h.slots).clear();
        lock(&h.in_ram).clear();
    }
    0
}

fn input_location(loc_len: u32) -> Option<String> {
    let input = lock(&INPUT);
    let n = (loc_len as usize).min(input.len());
    match std::str::from_utf8(&input[..n]) {
        Ok(s) if !s.is_empty() => Some(s.to_string()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Deployed keys through pnpw_key_install / pnpw_key_open (paged.rs
// dispatches here on the deployed framing and on handles ≥ DEPLOYED_HANDLE_BASE)
// ---------------------------------------------------------------------------

/// A deployed key this module installed or reopened.
pub(crate) struct DeployedKey {
    pub(crate) location: String,
    pub(crate) k: u32,
    pub(crate) digest: [u8; 32],
    pub(crate) columns: usize,
    pub(crate) index_bytes: u64,
    pub(crate) installed: bool,
    pub(crate) slot: Option<u32>,
}

static DEPLOYED: Mutex<Vec<(i32, Arc<DeployedKey>)>> = Mutex::new(Vec::new());
static NEXT_DEPLOYED: AtomicU64 = AtomicU64::new(DEPLOYED_HANDLE_BASE as u64);

/// Whether blob `src` starts as a deployed `.prover` does
/// (`midnight:prover-key…`), as opposed to `real_key`'s
/// `[u64 bytes][u32 k]`.
pub(crate) fn is_deployed_framing(src: &dyn Blob) -> bool {
    let mut head = [0u8; 9];
    src.len() >= 9 && src.read_at(0, &mut head).is_ok() && &head == b"midnight:"
}

/// The attached location whose `.prover` is blob `prover`, and its IR's
/// bytes (which proof line the key is of is the IR's to say).
fn attached_by_prover(prover: u32) -> Result<(String, Attach, Vec<u8>), TxError> {
    let a = attached();
    let Some((loc, attach)) = a
        .keys
        .iter()
        .find(|(_, k)| k.prover == prover)
        .map(|(l, k)| (l.clone(), *k))
    else {
        return Err(TxError::new(Kind::Artefacts, format!("pnp-wasm: blob {prover} is not an attached location's .prover (pnpw_tx_attach first)")));
    };
    drop(a);
    let ir_bytes = read_blob(attach.ir).map_err(|e| {
        TxError::new(
            Kind::Io,
            format!("pnp-wasm: {loc}: .bzkir blob {}: {e}", attach.ir),
        )
    })?;
    Ok((loc, attach, ir_bytes))
}

/// A retained-line IR (ZKIR 2 minor versions 0 and 1), decoded.
fn retained_ir(loc: &str, ir: &[u8]) -> Result<IrSource, TxError> {
    IrSource::load_from_tagged(io::Cursor::new(ir))
        .map_err(|e| TxError::new(Kind::Format, format!("pnp-wasm: {loc}: ir_source: {e}")))
}

/// Whether the attached IR is of the current proof line (ZKIR 3, or ZKIR 2
/// minor version 2): its key index is `pnp_tx_v9::context_v3`'s, named by
/// its own digest, not the retained line's.
fn current_line(loc: &str, ir: &[u8]) -> Result<bool, TxError> {
    pnp_tx_v9::decode_ir(ir)
        .map_err(|e| TxError::new(e.kind, format!("pnp-wasm: {loc}: {}", e.what)))
}

/// Whether index slot `index`'s head names `digest`: a current-line head
/// begins with the index magic and the digest it was installed under.
fn slot_names(index: u32, digest: &[u8; 32]) -> bool {
    let Ok(blob) = host_store_blob(index) else {
        return false;
    };
    let Ok(Some(head)) = OpfsHost::read_slot_head(&*blob) else {
        return false;
    };
    let magic = pnp_tx::host::HEAD_MAGIC;
    head.len() >= magic.len() + 32
        && head[..magic.len()] == magic[..]
        && head[magic.len()..magic.len() + 32] == digest[..]
}

/// The current-line digest of the `.prover` in `key`.
fn current_digest(loc: &str, key: &ProverKey) -> Result<[u8; 32], TxError> {
    pnp_tx_v9::context_v3::index_digest(key)
        .map_err(|e| TxError::new(Kind::Io, format!("pnp-wasm: {loc}: digest: {e}")))
}

fn register_deployed(k: DeployedKey) -> i32 {
    let h = NEXT_DEPLOYED.fetch_add(1, Ordering::Relaxed) as i32;
    lock(&DEPLOYED).push((h, Arc::new(k)));
    h
}

pub(crate) fn deployed_of(handle: i32) -> Option<Arc<DeployedKey>> {
    lock(&DEPLOYED)
        .iter()
        .find(|(h, _)| *h == handle)
        .map(|(_, k)| k.clone())
}

pub(crate) fn deployed_release(handle: i32) -> bool {
    let mut d = lock(&DEPLOYED);
    let n = d.len();
    d.retain(|(h, _)| *h != handle);
    d.len() != n
}

/// `pnpw_key_install` on a deployed `.prover` (blob `src`, attached by
/// `pnpw_tx_attach`): the index into blob `index` — bound as the
/// location's slot, whatever `pnpw_tx_attach_index` said — through
/// `pnp_tx::install_index` at `block` rows (0 = the install budget's rule,
/// 256 MiB: `B = n` up to k=20, what `pnp-artefacts` installs at), the head
/// behind the slot's header. Returns the key handle, or a code with the
/// reason in `pnpw_tx_error`.
pub(crate) fn install_deployed(src: u32, index: u32, block: usize) -> i32 {
    begin_call();
    match install_deployed_inner(src, index, block) {
        Ok(h) => h,
        Err(e) => fail(e),
    }
}

fn install_deployed_inner(src: u32, index: u32, block: usize) -> Result<i32, TxError> {
    let (loc, mut attach, ir_bytes) = attached_by_prover(src)?;
    // The IR decodes before the slot is recorded as the location's: an IR
    // that does not leaves the attachment as it was.
    let current = current_line(&loc, &ir_bytes)?;
    let retained = if current {
        None
    } else {
        Some(retained_ir(&loc, &ir_bytes)?)
    };
    attach.index = Some(index);
    attached().keys.insert(loc.clone(), attach);
    let host = host();
    let key = ProverKey::Blob(host_store_blob(src).map_err(|e| {
        TxError::new(
            Kind::Io,
            format!("pnp-wasm: {loc}: .prover blob {src}: {e}"),
        )
    })?);
    if current {
        // A ZKIR 3 (or ZKIR 2 minor version 2) key: the 0.8 line's index,
        // named by its own digest and installed by the functions the proof's
        // context opens it with, so the first proof reopens what is
        // installed here (an install always streams the key).
        let digest = current_digest(&loc, &key)?;
        remember_digest(&loc, digest);
        host.bind_index(digest, Some(index));
        let cfg = crate::tx_v9::index_config();
        let info = match pnp_tx_v9::prepare_index(
            &*host, &loc, &ir_bytes, &key, &digest, &cfg, true, block,
        ) {
            Ok(Some(info)) => info,
            Ok(None) => {
                return Err(TxError::new(
                    Kind::Io,
                    format!("pnp-wasm: {loc}: the install left no index"),
                ))
            }
            Err(e) => {
                host.index_discard(&key, &digest);
                return Err(TxError::new(e.kind, format!("pnp-wasm: {loc}: {}", e.what)));
            }
        };
        return Ok(register_deployed(DeployedKey {
            location: loc,
            k: info.k,
            digest,
            columns: info.columns,
            index_bytes: info.index_bytes,
            installed: true,
            slot: Some(index),
        }));
    }
    let ir = retained.expect("a retained-line IR, decoded above");
    // An install always streams the key: the index it writes is named by
    // the bytes' own digest, never by a hint.
    let digest = match key
        .id()
        .map_err(|e| TxError::new(Kind::Io, format!("pnp-wasm: {loc}: digest: {e}")))?
    {
        pnp_tx::ProverId::Digest(d) => d,
        _ => unreachable!("a blob key digests"),
    };
    remember_digest(&loc, digest);
    host.bind_index(digest, Some(index));
    let block = if block == 0 {
        let (_, k) = pnp_tx::context::key_header(
            &mut key
                .open()
                .map_err(|e| TxError::new(Kind::Io, format!("pnp-wasm: {loc}: open: {e}")))?,
        )
        .map_err(|e| TxError::new(Kind::Format, format!("pnp-wasm: {loc}: prover_key: {e}")))?;
        pnp_store::Budget {
            resident_bytes: 256 << 20,
            threads: 1,
        }
        .block_rows(1usize << k)
    } else {
        block
    };
    let forms = index_forms_v1();
    let (head, store, _) = match pnp_tx::install_index(&*host, &key, &ir, &digest, block, forms) {
        Ok(r) => r,
        Err(e) => {
            host.index_discard(&key, &digest);
            return Err(TxError::new(e.kind, format!("pnp-wasm: {loc}: {}", e.what)));
        }
    };
    let entry = DeployedKey {
        location: loc,
        k: head.k,
        digest,
        columns: head.columns().len(),
        index_bytes: store.reserved(),
        installed: true,
        slot: Some(index),
    };
    drop(store);
    Ok(register_deployed(entry))
}

/// `pnpw_key_open` on a deployed `.prover`: reopen the index in blob
/// `index` (the slot's header names the digest) without installing.
/// `Ok(None)` when there is none for these bytes — an empty slot, or one
/// whose index is another format's or another artefact's. `hint` is
/// `pnpw_key_open_hinted`'s digest for this call (over the location's
/// own), used only when the slot's head names it (`hinted_digest`);
/// otherwise the key is streamed.
pub(crate) fn reopen_deployed(
    src: u32,
    index: u32,
    hint: Option<[u8; 32]>,
) -> Result<Option<i32>, TxError> {
    let (loc, mut attach, ir_bytes) = attached_by_prover(src)?;
    let current = current_line(&loc, &ir_bytes)?;
    let retained = if current {
        None
    } else {
        Some(retained_ir(&loc, &ir_bytes)?)
    };
    attach.index = Some(index);
    if hint.is_some() {
        attach.hint = hint;
    }
    attached().keys.insert(loc.clone(), attach);
    let host = host();
    let key = ProverKey::Blob(host_store_blob(src).map_err(|e| {
        TxError::new(
            Kind::Io,
            format!("pnp-wasm: {loc}: .prover blob {src}: {e}"),
        )
    })?);
    if current {
        // The hint where the slot's head names it (the key is then not
        // streamed), else the key's own digest; a slot these bytes cannot
        // use is none for them, as below.
        let digest = match hint {
            Some(h) if slot_names(index, &h) => h,
            _ => current_digest(&loc, &key)?,
        };
        remember_digest(&loc, digest);
        host.bind_index(digest, Some(index));
        let cfg = crate::tx_v9::index_config();
        let Ok(Some(info)) =
            pnp_tx_v9::prepare_index(&*host, &loc, &ir_bytes, &key, &digest, &cfg, false, 0)
        else {
            return Ok(None);
        };
        return Ok(Some(register_deployed(DeployedKey {
            location: loc,
            k: info.k,
            digest,
            columns: info.columns,
            index_bytes: info.index_bytes,
            installed: false,
            slot: Some(index),
        })));
    }
    let ir = retained.expect("a retained-line IR, decoded above");
    let digest = match hinted_digest(&attach, &key)
        .map_err(|e| TxError::new(Kind::Io, format!("pnp-wasm: {loc}: index slot: {e}")))?
    {
        Some(d) => d,
        None => match key
            .id()
            .map_err(|e| TxError::new(Kind::Io, format!("pnp-wasm: {loc}: digest: {e}")))?
        {
            pnp_tx::ProverId::Digest(d) => d,
            _ => unreachable!("a blob key digests"),
        },
    };
    remember_digest(&loc, digest);
    host.bind_index(digest, Some(index));
    // An index that is in the slot and that these bytes cannot use —
    // another format's (written by another build: the head's magic),
    // another artefact's (the location's key was replaced: the head's
    // digest), a torn head, a store that does not open — is none for these
    // bytes, as the stand's `reopen` answers it and as every other host
    // treats it (`pnp_tx`'s prepare, the FFI, `pnp-artefacts`: discard,
    // install). The host's next move is `pnpw_key_install`, which truncates
    // the slot and says what is wrong if it is the key itself. A store
    // error here would end the loader's `installDeployedKey`, and with it
    // the product's start, for everyone who kept an index.
    let Ok(Some((head, store, _))) = pnp_tx::reopen_index(&*host, &key, &ir, &digest) else {
        return Ok(None);
    };
    let entry = DeployedKey {
        location: loc,
        k: head.k,
        digest,
        columns: head.columns().len(),
        index_bytes: store.reserved(),
        installed: false,
        slot: Some(index),
    };
    drop(store);
    Ok(Some(register_deployed(entry)))
}

// ---------------------------------------------------------------------------
// Exports: the transaction
// ---------------------------------------------------------------------------

/// The input buffer's `[u32 tx_len][tx][keys]` as `(tx, keys)`.
// Spelled out where it is used; an alias would only rename it.
#[allow(clippy::type_complexity)]
pub(crate) fn split_input(
    input_len: u32,
) -> Result<(Vec<u8>, Vec<(String, ProvingKeyMaterial)>), TxError> {
    let input = lock(&INPUT);
    let n = (input_len as usize).min(input.len());
    let buf = &input[..n];
    if buf.len() < 4 {
        return Err(TxError::new(
            Kind::Format,
            "pnp-wasm: the input is shorter than its length prefix",
        ));
    }
    let tx_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if 4 + tx_len > buf.len() {
        return Err(TxError::new(
            Kind::Format,
            format!(
                "pnp-wasm: tx_len {tx_len} past the input's {} bytes",
                buf.len()
            ),
        ));
    }
    let tx = buf[4..4 + tx_len].to_vec();
    let keys = decode_keys(&buf[4 + tx_len..]).map_err(|e| TxError::new(Kind::Format, e.what))?;
    Ok((tx, keys))
}

fn supplied(keys: Vec<(String, ProvingKeyMaterial)>) -> Result<Supplied, TxError> {
    Supplied::from_upstream(keys)
        .map_err(|e| TxError::new(Kind::Io, format!("pnp-wasm: supplied keys: {e}")))
}

/// Where the root of a walk's randomness comes from. A shipped module draws
/// it from the host's CSPRNG. A seed exists only in a `stand` build, because
/// seeded proving is for tests only.
#[derive(Clone, Copy)]
pub(crate) enum Root {
    /// The host's CSPRNG, the only root of a module built without `stand`.
    Host,
    /// `StdRng::seed_from_u64`, the conformance goldens' root.
    #[cfg(feature = "stand")]
    Seeded(u64),
}

impl Root {
    /// The seed the journal's attempt record carries: 0 for a drawn root.
    pub(crate) fn journal_seed(self) -> u64 {
        match self {
            Root::Host => 0,
            #[cfg(feature = "stand")]
            Root::Seeded(seed) => seed,
        }
    }
}

fn prove_with(input_len: u32, root: Root, t_ms: f64) -> i32 {
    crate::cancel::arm();
    crate::progress::arm();
    let (tx, keys) = match split_input(input_len) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let supplied = match supplied(keys) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let prover = prover();
    // One walk, the prove's own: it reports through `on_checked`, before
    // anything is warmed or proved, and the attempt record is written there
    // (a second walk first would cost a whole walk, every proof's witness —
    // about 25 ms of a four-proof transfer in this module — just to have the
    // largest circuit's `k` for the journal and to refuse a bad transaction
    // before the attempt record). A transaction the walk refuses is
    // refused before the attempt record, with the same code.
    let attempted = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (tx_len, journal_seed) = (tx.len() as u32, root.journal_seed());
    let mut opts = Options::default()
        .on_progress(|p: &pnp_tx::Progress| {
            PROOFS_DONE.store(p.proofs_done, Ordering::Relaxed);
            PROOFS_TOTAL.store(p.proofs_total, Ordering::Relaxed);
        })
        .on_checked({
            let attempted = attempted.clone();
            move |check: &pnp_tx::Check| {
                let k_max = check.k_max() as u16;
                PROOFS_TOTAL.store(check.proofs.len() as u64, Ordering::Relaxed);
                PROOFS_DONE.store(0, Ordering::Relaxed);
                crate::journal_attempt(tx_len, journal_seed, 0, 0, k_max, t_ms);
                attempted.store(k_max as u32 + 1, Ordering::Release);
            }
        });
    let total = total_bytes();
    if total != 0 {
        opts = opts.total_bytes(total);
    }
    let limit = scratch_limit();
    if limit != 0 {
        opts = opts.scratch_limit_bytes(limit);
    }
    pnp_accel::progress::begin();
    let r = match root {
        Root::Host => prover.prove_transaction(&tx, supplied, &opts),
        #[cfg(feature = "stand")]
        Root::Seeded(s) => prover.prove_transaction_seeded(&tx, supplied, &opts, s),
    };
    // `k + 1` of the attempt the walk recorded, 0 when it recorded none.
    let recorded = attempted.load(Ordering::Acquire);
    let rc = match r {
        Ok(p) => {
            *lock(&LAST_ERROR) = String::new();
            *lock(&LAST_PROOFS) = p
                .report
                .proofs
                .iter()
                .map(|d| (d.location.clone(), d.k, d.stats))
                .collect();
            if recorded == 0 {
                // A transaction with nothing the hook saw cannot have been
                // proved; the walk reports before any proof.
                crate::journal_attempt(tx_len, journal_seed, 0, 0, 0, t_ms);
            }
            crate::journal_outcome(0, 0, recorded.saturating_sub(1) as u16, t_ms, Some(p.bytes))
        }
        // Refused by the walk (or before it): no attempt was recorded, the
        // code is the error's own — as when the check ran first.
        Err(e) if recorded == 0 => fail(e),
        Err(e) => {
            let own = fail(e);
            let journalled = crate::journal_outcome(0, 0, (recorded - 1) as u16, t_ms, None);
            failed_step(own, journalled)
        }
    };
    pnp_accel::progress::finish();
    crate::progress::finish();
    rc
}

/// Prove the transaction in the input buffer of ledger epoch `ledger` ([`ledger`]:
/// 8 or 9) — `[u32 tx_len][tx bytes][keys blob]`, `input_len` bytes in all, the
/// keys blob as `pnp_tx_host::decode_keys` reads it (empty for none) — over the
/// attached locations and the supplied keys, through `pnp_tx::Prover` on this
/// host. The root RNG is seeded from the host's CSPRNG (`pnpw_entropy`). `t_ms`
/// is the host's clock for the journal, as every proof here takes it.
/// Returns the proven transaction's length (bytes at `pnpw_proof_ptr`,
/// SHA-256 at `pnpw_digest_hex_ptr`), or a negative code with the reason
/// in [`pnpw_tx_error`].
#[no_mangle]
pub extern "C" fn pnpw_prove_tx(ledger: u32, input_len: u32, t_ms: f64) -> i32 {
    begin_call();
    match ledger {
        ledger::V8 => prove_with(input_len, Root::Host, t_ms),
        ledger::V9 => crate::tx_v9::prove_with(input_len, Root::Host, t_ms),
        other => unknown_ledger(other),
    }
}

/// [`pnpw_prove_tx`] with the goldens' root, `StdRng::seed_from_u64(seed)`
/// (`seed` as an f64 that holds a u64 exactly). The conformance fixture's
/// path — `gate.mjs --tx` — never a real witness, and so only a `stand`
/// module has it. Seeded proving is for tests only: a seed is test data, and
/// a module a wallet loads has no export, and no code behind one, that fixes
/// the randomness of a proof.
#[cfg(feature = "stand")]
#[no_mangle]
pub extern "C" fn pnpw_prove_tx_seeded(ledger: u32, input_len: u32, seed: f64, t_ms: f64) -> i32 {
    begin_call();
    match ledger {
        ledger::V8 => prove_with(input_len, Root::Seeded(seed as u64), t_ms),
        ledger::V9 => crate::tx_v9::prove_with(input_len, Root::Seeded(seed as u64), t_ms),
        other => unknown_ledger(other),
    }
}

/// The walk without proving: every preimage of the transaction in the
/// input buffer (as [`pnpw_prove_tx`] takes it) through its circuit's
/// witness check (`pnp_tx::Prover::check_transaction`). JSON in the result
/// buffer: `{"proofs": n, "kMax": k, "kMin": k, "external": n, "bytesIn":
/// n, "walk": [{"location", "k", "external"}, …]}` in walk order. Returns
/// the JSON's length or a negative code with the reason in
/// [`pnpw_tx_error`]. `ledger` is the epoch ([`ledger`]: 8 or 9).
#[no_mangle]
pub extern "C" fn pnpw_check_tx(ledger: u32, input_len: u32) -> i32 {
    begin_call();
    match ledger {
        ledger::V8 => check_v8(input_len),
        ledger::V9 => crate::tx_v9::check(input_len),
        other => unknown_ledger(other),
    }
}

fn check_v8(input_len: u32) -> i32 {
    let (tx, keys) = match split_input(input_len) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let supplied = match supplied(keys) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    match prover().check_transaction(&tx, supplied) {
        Ok(c) => publish_text(check_json(tx.len(), &c)),
        Err(e) => fail(e),
    }
}

pub(crate) fn check_json(bytes_in: usize, c: &pnp_tx::Check) -> String {
    let walk: Vec<String> = c
        .proofs
        .iter()
        .map(|p| {
            format!(
                r#"{{"location":{},"k":{},"external":{}}}"#,
                json_str(&p.location),
                p.k,
                p.external
            )
        })
        .collect();
    format!(
        r#"{{"proofs":{},"kMax":{},"kMin":{},"external":{},"bytesIn":{},"walk":[{}]}}"#,
        c.proofs.len(),
        c.k_max(),
        c.k_min(),
        c.external(),
        bytes_in,
        walk.join(",")
    )
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The estimate for the transaction in the input buffer under
/// `total_bytes` (the module's memory budget, `autoBudget`'s total; 0 = the
/// host's configured one): the prover's own plan
/// (`pnp_tx::Prover::estimate_transaction` — the walk, the contexts
/// warmed, the admission and the split per context on the wasm
/// calibration), so the estimate and the run agree by construction. The
/// backend is the CPU's, as natively; `gpu` is echoed. JSON
/// `TxEstimate` in the result buffer, byte counts as numbers. Returns the
/// JSON's length or a negative code. `ledger` is the epoch ([`ledger`]: 8
/// or 9).
#[no_mangle]
pub extern "C" fn pnpw_estimate_tx(
    ledger: u32,
    input_len: u32,
    total_bytes: f64,
    threads: u32,
    gpu: u32,
) -> i32 {
    begin_call();
    match ledger {
        ledger::V8 => estimate_v8(input_len, total_bytes, threads, gpu),
        ledger::V9 => crate::tx_v9::estimate(input_len, total_bytes, threads, gpu),
        other => unknown_ledger(other),
    }
}

fn estimate_v8(input_len: u32, total_bytes: f64, threads: u32, gpu: u32) -> i32 {
    if !(total_bytes.is_finite() && total_bytes >= 0.0) {
        return fail(TxError::new(Kind::Format, "pnp-wasm: bad total_bytes"));
    }
    let (tx, keys) = match split_input(input_len) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let supplied = match supplied(keys) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let total = if total_bytes == 0.0 {
        total_bytes_or_default()
    } else {
        total_bytes as u64
    };
    let threads = if threads == 0 {
        crate::threads::pnpw_threads() as u64
    } else {
        threads as u64
    };
    let (_, summary) = match prover().estimate_transaction(&tx, supplied, &estimate_options(total))
    {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    publish_text(estimate_json(&summary.estimate, threads, gpu != 0))
}

/// The options an estimate is made under: the memory budget and, when the loader
/// set one, the scratch ceiling ([`pnpw_tx_scratch_limit`]).
pub(crate) fn estimate_options(total: u64) -> Options {
    let options = Options::default().total_bytes(total);
    match scratch_limit() {
        0 => options,
        limit => options.scratch_limit_bytes(limit),
    }
}

/// `TxEstimate` as the loader reads it (`estimateTransaction`), for either
/// ledger epoch.
pub(crate) fn estimate_json(e: &pnp_tx::TxEstimate, threads: u64, gpu: bool) -> String {
    format!(
        r#"{{"proofs":{},"kMax":{},"kMin":{},"threads":{},"gpu":{},"totalBytes":{},"peakBytes":{},"concurrency":{},"ioBytes":{},"diskIoBytes":{},"wallMs":{},"wallMsLo":{},"wallMsHi":{},"bandLo":{},"bandHi":{},"bandAssumed":{},"fits":{},"scratchBytes":{},"scratchLimitBytes":{}}}"#,
        e.proofs,
        e.k_max,
        e.k_min,
        threads,
        gpu,
        e.total_bytes,
        e.peak_bytes,
        e.concurrency,
        e.io_bytes,
        e.disk_io_bytes,
        e.wall_ms,
        e.wall_ms_lo,
        e.wall_ms_hi,
        e.band_lo,
        e.band_hi,
        e.band_assumed,
        e.fits,
        e.scratch_bytes,
        e.scratch_limit_bytes
    )
}

fn total_bytes_or_default() -> u64 {
    match total_bytes() {
        0 => pnp_tx::plan::ASSUMED_TOTAL_BYTES,
        t => t,
    }
}

/// The last proven transaction's proofs, one object each in completion
/// order, as `pnp_tx::ProofStats` reports them — JSON in the result buffer
/// (the length returned): `{"proofs":[{"location","k","prover_kind"
/// ("paged" | "resident"),"prove_ms","ms_paused","scratch_high_water",
/// "scratch_reserved","scratch_read","scratch_written","disk_read",
/// "disk_written","ram_tier_used","key_index_read","srs_read","reused"}]}`.
/// `disk_read`/`disk_written` are the sealed scratch's device halves, as
/// `pnpw_store_stats` names them for a context's store — what
/// `tx-measure.mjs --max-pages` reads to tell an in-core transaction from
/// one that reached OPFS. Empty before the first transaction; a failed one
/// leaves the previous. Additive, ABI 6, detected by name.
#[no_mangle]
pub extern "C" fn pnpw_tx_proof_stats() -> i32 {
    let proofs = lock(&LAST_PROOFS);
    let rows: Vec<String> = proofs
        .iter()
        .map(|(loc, k, s)| {
            format!(
                r#"{{"location":{},"k":{k},"prover_kind":"{}","prove_ms":{},"ms_paused":{},"scratch_high_water":{},"scratch_reserved":{},"scratch_read":{},"scratch_written":{},"disk_read":{},"disk_written":{},"ram_tier_used":{},"key_index_read":{},"srs_read":{},"reused":{}}}"#,
                json_str(loc),
                if s.resident { "resident" } else { "paged" },
                s.prove_ms,
                s.ms_paused,
                s.scratch_high_water,
                s.scratch_reserved,
                s.scratch_read,
                s.scratch_written,
                s.scratch_disk_read,
                s.scratch_disk_written,
                s.ram_tier_used,
                s.key_index_read,
                s.srs_read,
                s.reused,
            )
        })
        .collect();
    publish_text(format!(r#"{{"proofs":[{}]}}"#, rows.join(",")))
}

/// The prover every proof of a transaction runs (`pnp_tx::prover_kind`): 0 the rule
/// — the resident prover where its forecast fits the slot, up to k=15 —, 1
/// the resident prover, 2 the paged one (`pnp_tx::prover_kind::request_prover_kind`). The
/// paged prover is the one a GPU agent's windows, transforms and streams
/// serve. Returns 0, or -1 for an unknown mode. Additive, no import.
#[no_mangle]
pub extern "C" fn pnpw_tx_prover_kind(mode: u32) -> i32 {
    let kind = match mode {
        0 => None,
        1 => Some(pnp_tx::prover_kind::ProverKind::Resident),
        2 => Some(pnp_tx::prover_kind::ProverKind::Paged),
        _ => return -1,
    };
    pnp_tx::prover_kind::request_prover_kind(kind);
    0
}

/// The last transaction failure's text, into the result buffer; returns
/// its length. Empty after a success.
#[no_mangle]
pub extern "C" fn pnpw_tx_error() -> i32 {
    publish_text(lock(&LAST_ERROR).clone())
}

/// The own code of the current (or last) transaction call's or key
/// install's failure ([`codes`]: `FORMAT`, `VERIFY`, `IO`, `WITNESS`, …),
/// also where the call answered `BAD_WITNESS` for a journalled step; 0 when
/// it did not fail through one.
#[no_mangle]
pub extern "C" fn pnpw_tx_error_code() -> i32 {
    LAST_CODE.load(Ordering::Relaxed)
}

/// `(proofs_done, proofs_total)` for the progress snapshot.
pub(crate) fn proofs() -> (u64, u64) {
    (
        PROOFS_DONE.load(Ordering::Relaxed),
        PROOFS_TOTAL.load(Ordering::Relaxed),
    )
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::paged::native as mem;
    #[cfg(feature = "stand")]
    use std::path::Path;
    use std::path::PathBuf;

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        crate::test_lock::serial()
    }

    fn set_input(bytes: &[u8]) {
        let mut input = lock(&INPUT);
        input.clear();
        input.extend_from_slice(bytes);
    }

    fn attach(loc: &str, prover: u32, verifier: u32, ir: u32) -> i32 {
        set_input(loc.as_bytes());
        pnpw_tx_attach(loc.len() as u32, prover, verifier, ir)
    }

    #[test]
    fn the_input_is_split_at_its_prefix_and_a_short_one_is_a_format_error() {
        let _s = serial();
        let keys = pnp_tx_host::encode_keys(&[]);
        let tx = [9u8, 8, 7];
        let mut buf = (tx.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(&tx);
        buf.extend_from_slice(&keys);
        set_input(&buf);
        let (t, k) = split_input(buf.len() as u32).unwrap();
        assert_eq!((t.clone(), k.len()), (tx.to_vec(), 0));
        assert_eq!(split_input(2).err().map(|e| e.kind), Some(Kind::Format));
        // The transaction itself is not one: a format error from the
        // prover's decode, before any key is read.
        assert_eq!(
            prover()
                .check_transaction(&t, Supplied::new())
                .err()
                .map(|e| e.kind),
            Some(Kind::Format)
        );
    }

    /// A hidden location finds no key material and keeps its attachment;
    /// shown again, or attached again, it is found.
    #[test]
    fn a_hidden_location_finds_no_material_and_keeps_its_attachment() {
        let _s = serial();
        mem::reset();
        pnpw_tx_detach();
        assert_eq!(attach("shown", 940, 941, 942), 1);
        set_input(b"nowhere");
        assert_eq!(pnpw_tx_hide(7, 1), codes::ARTEFACTS);
        set_input(b"shown");
        assert_eq!(pnpw_tx_hide(5, 1), 0);
        let keys = OpfsKeys { host: host() };
        assert!(keys.material("shown").unwrap().is_none());
        assert!(
            attached().keys.contains_key("shown"),
            "the attachment stays"
        );
        set_input(b"shown");
        assert_eq!(pnpw_tx_hide(5, 0), 0);
        assert!(!attached().hidden.contains("shown"));
        assert_eq!(pnpw_tx_hide(5, 1), 0);
        assert_eq!(attach("shown", 940, 941, 942), 1);
        assert!(!attached().hidden.contains("shown"), "an attach shows it");
        pnpw_tx_detach();
    }

    /// `pnpw_key_install` / `pnpw_key_open` on a key whose IR does not
    /// decode: refused by name, and the location's attachment is left as it
    /// was — the slot is not recorded as its index.
    #[test]
    fn a_key_whose_ir_does_not_decode_leaves_its_attachment_as_it_was() {
        let _s = serial();
        mem::reset();
        pnpw_tx_detach();
        let mut ir = b"midnight:ir-source[v3-generic]:".to_vec();
        ir.extend_from_slice(&[0xff; 16]);
        mem::put(
            930,
            b"midnight:prover-key[v7](ir-source[v3-generic]):junk".to_vec(),
        );
        mem::put(931, vec![1u8; 8]);
        mem::put(932, ir);
        assert_eq!(attach("broken", 930, 931, 932), 1);
        for rc in [
            crate::paged::pnpw_key_install(930, 933, 0),
            crate::paged::pnpw_key_open(930, 933),
        ] {
            assert_eq!(rc, codes::FORMAT, "{}", lock(&LAST_ERROR));
            assert_eq!(pnpw_tx_error_code(), codes::FORMAT);
            assert!(
                lock(&LAST_ERROR).contains("broken"),
                "{}",
                lock(&LAST_ERROR)
            );
            assert_eq!(
                attached().keys["broken"].index,
                None,
                "the slot is not recorded"
            );
        }
        pnpw_tx_detach();
        mem::reset();
    }

    #[test]
    fn attach_names_locations_and_detach_forgets_them() {
        let _s = serial();
        pnpw_tx_detach();
        assert_eq!(attach("midnight/zswap/spend", 2, 3, 4), 1);
        assert_eq!(pnpw_tx_attach_srs(15, 5), 1);
        assert_eq!(pnpw_tx_attach_srs(0, 5), err::BAD_JSON);
        set_input(b"midnight/zswap/spend");
        assert_eq!(pnpw_tx_attach_index(20, 9), 1);
        {
            let a = attached();
            assert_eq!(
                a.keys.get("midnight/zswap/spend"),
                Some(&Attach {
                    prover: 2,
                    verifier: 3,
                    ir: 4,
                    index: Some(9),
                    hint: None
                })
            );
            assert_eq!(a.srs.get(&15), Some(&5));
        }
        assert_eq!(pnpw_tx_detach(), 0);
        assert!(attached().keys.is_empty());
    }

    #[test]
    fn the_check_json_lists_the_walk_in_order() {
        let p = |loc: &str, k: u32| pnp_tx::plan::Proof {
            location: loc.into(),
            k,
            external: false,
            binding_overwritten: false,
        };
        let c = pnp_tx::Check {
            proofs: vec![p("midnight/dust/spend", 13), p("midnight/zswap/spend", 15)],
            checks: vec![],
            ms: 0,
        };
        let j = check_json(10, &c);
        assert!(j.starts_with(r#"{"proofs":2,"kMax":15,"kMin":13,"external":0,"bytesIn":10,"walk":[{"location":"midnight/dust/spend","k":13"#), "{j}");
    }

    fn cache_dir() -> PathBuf {
        std::env::var_os("MIDNIGHT_PP")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_default();
                home.join(".cache").join("midnight").join("zk-params")
            })
    }

    /// The ledger 8 transaction fixtures: Midnight-derived, so the fixture
    /// cache's (`ci/fetch-fixtures.sh`), never the tree's.
    #[cfg(feature = "stand")]
    fn fixtures() -> PathBuf {
        pnp_fixtures::dir(pnp_fixtures::CONFORMANCE_TX)
    }

    /// The artefacts and the fixture a stand test proves with: `false` (after a
    /// `SKIP` line, or the fixture rule's panic under `PNP_REQUIRE_FIXTURES`)
    /// when either is missing.
    #[cfg(feature = "stand")]
    fn have_artefacts_and_fixture(test: &str, cache: &Path, fixture: &Path) -> bool {
        let dust = cache.join("dust/9");
        let srs13 = cache.join("bls_midnight_2p13");
        if !(dust.join("spend.prover").is_file() && srs13.is_file()) {
            eprintln!(
                "SKIP {test}: no dust/spend + bls_midnight_2p13 in {}",
                cache.display()
            );
            return false;
        }
        if !fixture.is_file() {
            pnp_fixtures::absent(format_args!("{test}: no {}", fixture.display()));
            return false;
        }
        true
    }

    #[cfg(feature = "stand")]
    fn golden(name: &str) -> Option<(u64, String)> {
        let text = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test/pnp-conformance/goldens/tx.txt"),
        )
        .ok()?;
        text.lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .find(|f| f.first() == Some(&name))
            .map(|f| (f[1].parse().unwrap(), f[3].to_string()))
    }

    /// The export chain on this host's double (`paged::native::MemHost`
    /// for the pool): the deployed artefacts as blobs, attached; the
    /// `empty-offer` fixture (one `dust/spend`, k=13) through
    /// `pnpw_check_tx` (the pinned walk), `pnpw_estimate_tx`, and
    /// `pnpw_prove_tx_seeded` at the goldens' seed — the bytes' SHA-256 is
    /// the golden's, the index was installed into its slot with the native
    /// head, a second prove reopens it, and the deployed key goes through
    /// `pnpw_key_install` / `pnpw_key_open` (the header, the digest, the
    /// reopen). Skipped by name without the artefacts or the fixtures.
    #[test]
    fn the_scratch_slot_is_emptied_when_the_proofs_store_drops_and_a_sets_is_not() {
        let _s = serial();
        let host = OpfsHost::new(HostConfig {
            scratch_id: 907,
            journal_id: 908,
            total_bytes: 0,
            scratch_limit: 0,
        });
        mem::put(907, vec![7u8; 64]);
        let scratch = host.scratch().expect("the slot");
        assert_eq!(scratch.len(), 0, "opened truncated");
        scratch.write_at(0, &[1u8; 4096]).unwrap();
        assert_eq!(
            mem::get(907).len(),
            4096,
            "the proof's bytes are in the slot"
        );
        drop(scratch);
        assert!(mem::get(907).is_empty(), "dropped: the slot holds nothing");
        // A resumable set's scratch is `set_open`'s: it stays for the resume.
        let set = host
            .set_open("set", SetPart::Scratch, true)
            .expect("the set's scratch");
        set.write_at(0, &[2u8; 1024]).unwrap();
        drop(set);
        assert_eq!(
            mem::get(907).len(),
            1024,
            "a set's scratch outlives its handle"
        );
        host.set_remove("set", SetPart::Scratch);
        assert!(mem::get(907).is_empty(), "removed with the set");
        mem::reset();
    }

    #[cfg(feature = "stand")]
    #[test]
    fn the_transaction_export_chain_reproduces_the_golden_on_the_host_double() {
        let _s = serial();
        let cache = cache_dir();
        let dust = cache.join("dust/9");
        let srs13 = cache.join("bls_midnight_2p13");
        let fixture = fixtures().join("empty-offer.unproven");
        if !have_artefacts_and_fixture("the_transaction_export_chain", &cache, &fixture) {
            return;
        }
        mem::reset();
        pnpw_tx_detach();
        for (id, path) in [
            (16u32, dust.join("spend.prover")),
            (17, dust.join("spend.verifier")),
            (18, dust.join("spend.bzkir")),
            (19, srs13.clone()),
        ] {
            mem::put(id, std::fs::read(path).unwrap());
        }
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        assert_eq!(pnpw_tx_host(5, 6, (256u64 << 20) as f64), 0);
        assert_eq!(attach("midnight/dust/spend", 16, 17, 18), 1);
        set_input(b"midnight/dust/spend");
        assert_eq!(pnpw_tx_attach_index(19, 20), 1);
        assert_eq!(pnpw_tx_attach_srs(13, 19), 1);

        // The deployed key through the paged exports: installed, then reopened.
        let h = crate::paged::pnpw_key_install(16, 20, 0);
        assert!(
            h >= DEPLOYED_HANDLE_BASE,
            "a deployed key handle: {h} ({})",
            lock(&LAST_ERROR)
        );
        let d = deployed_of(h).unwrap();
        assert_eq!((d.k, d.installed, d.slot), (13, true, Some(20)));
        assert!(d.columns > 0 && d.index_bytes > 0);
        let slot_bytes = mem::get(20);
        assert!(
            slot_bytes.len() as u64 > KEY_INDEX_HEADER_BYTES + d.index_bytes - 65536,
            "the slot holds the header and the index: {}",
            slot_bytes.len()
        );
        assert_eq!(
            slot_bytes[..4],
            [0u8; 4],
            "the zero word a build of the format before reads as no head"
        );
        let head_len = u32::from_le_bytes(slot_bytes[4..8].try_into().unwrap()) as usize;
        assert!(head_len > 44 && head_len < 65528);
        let head = pnp_tx::host::decode_head(&slot_bytes[8..8 + head_len], &d.digest, 13)
            .expect("the native head format");
        assert_eq!(head.layout.len(), d.columns);
        assert_eq!(crate::paged::pnpw_key_release(h), 0);
        let h2 = crate::paged::pnpw_key_open(16, 20);
        assert!(
            h2 >= DEPLOYED_HANDLE_BASE,
            "reopened: {h2} ({})",
            lock(&LAST_ERROR)
        );
        assert!(!deployed_of(h2).unwrap().installed);
        let info = crate::paged::pnpw_key_info(h2);
        assert!(info > 0);
        assert!(
            lock(&crate::RESULT).contains("\"deployed\":true"),
            "{}",
            lock(&crate::RESULT)
        );
        // The digest the host remembers, and the reopen it buys: the slot's
        // head names it, so the key is not streamed (its material is built
        // from the hint — `ProverId::Digest`, the same digest).
        let out = crate::pnpw_input_ptr(32);
        assert_eq!(crate::paged::pnpw_index_digest(h2, out), 0);
        // SAFETY: `out` addresses the 32 bytes `pnpw_input_ptr` reserved.
        let remembered: [u8; 32] = unsafe { std::slice::from_raw_parts(out, 32) }
            .try_into()
            .unwrap();
        assert_eq!(remembered, d.digest);
        assert_eq!(crate::paged::pnpw_key_release(h2), 0);
        let h3 = crate::paged::pnpw_key_open_hinted(16, 20, out, 32);
        assert!(
            h3 >= DEPLOYED_HANDLE_BASE,
            "hinted reopen: {h3} ({})",
            lock(&LAST_ERROR)
        );
        assert_eq!(deployed_of(h3).unwrap().digest, d.digest);
        assert_eq!(crate::paged::pnpw_key_release(h3), 0);
        // The location's own answer, and a fresh attach carrying the hint.
        set_input(b"midnight/dust/spend");
        let out = crate::pnpw_input_ptr(19 + 32);
        // SAFETY: as above, 51 bytes reserved.
        unsafe {
            std::ptr::copy_nonoverlapping(b"midnight/dust/spend".as_ptr(), out, 19);
            std::ptr::copy_nonoverlapping(d.digest.as_ptr(), out.add(19), 32);
        }
        assert_eq!(
            pnpw_tx_attach_hinted(19, 16, 17, 18, unsafe { out.add(19) }, 32),
            1
        );
        let got = crate::pnpw_input_ptr(19 + 32);
        // SAFETY: as above.
        unsafe { std::ptr::copy_nonoverlapping(b"midnight/dust/spend".as_ptr(), got, 19) };
        assert_eq!(pnpw_tx_index_digest(19, unsafe { got.add(19) }), 0);
        let answered: [u8; 32] = unsafe { std::slice::from_raw_parts(got.add(19), 32) }
            .try_into()
            .unwrap();
        assert_eq!(answered, d.digest);
        let m = OpfsKeys { host: host() }
            .material("midnight/dust/spend")
            .unwrap()
            .unwrap();
        assert_eq!(
            m.identity.prover,
            pnp_tx::ProverId::Digest(d.digest),
            "the material took the confirmed hint"
        );
        set_input(b"midnight/dust/spend");
        assert_eq!(pnpw_tx_attach_index(19, 20), 1);

        // The transaction.
        let tx = std::fs::read(&fixture).unwrap();
        let mut buf = (tx.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(&tx);
        buf.extend_from_slice(&pnp_tx_host::encode_keys(&[]));
        set_input(&buf);
        let n = pnpw_check_tx(ledger::V8, buf.len() as u32);
        assert!(n > 0, "check: {}", lock(&LAST_ERROR));
        let check = lock(&crate::RESULT).clone();
        assert!(
            check.contains(r#""proofs":1"#) && check.contains("midnight/dust/spend"),
            "{check}"
        );
        set_input(&buf);
        let n = pnpw_estimate_tx(ledger::V8, buf.len() as u32, 0.0, 1, 0);
        assert!(n > 0, "estimate: {}", lock(&LAST_ERROR));
        assert!(
            lock(&crate::RESULT).contains(r#""concurrency":1"#),
            "{}",
            lock(&crate::RESULT)
        );
        let (seed, want) = golden("empty-offer").expect("goldens/tx.txt has empty-offer");
        // The journal and the one walk: a transaction the prove's own walk
        // refuses leaves no attempt record and answers with the walk's code
        // (as when a check ran first); a proved one leaves two records — the
        // attempt, written from the walk's hook before any proof, and the
        // outcome.
        let records = crate::pnpw_journal_records();
        let mut bad = 3u32.to_le_bytes().to_vec();
        bad.extend_from_slice(&[1, 2, 3]);
        bad.extend_from_slice(&pnp_tx_host::encode_keys(&[]));
        set_input(&bad);
        assert_eq!(
            pnpw_prove_tx_seeded(ledger::V8, bad.len() as u32, seed as f64, 0.0),
            codes::FORMAT,
            "{}",
            lock(&LAST_ERROR)
        );
        assert_eq!(
            crate::pnpw_journal_records(),
            records,
            "a refused transaction is refused before the attempt record"
        );
        let walks = pnp_tx::witness_runs();
        set_input(&buf);
        let len = pnpw_prove_tx_seeded(ledger::V8, buf.len() as u32, seed as f64, 0.0);
        assert!(len > 0, "prove: {}", lock(&LAST_ERROR));
        assert_eq!(
            lock(&crate::DIGEST_HEX).clone(),
            want,
            "the browser host's bytes are the golden's"
        );
        assert_eq!(
            crate::pnpw_journal_records(),
            records + 2,
            "the attempt and the outcome"
        );
        assert_eq!(
            pnp_tx::witness_runs() - walks,
            1,
            "one proof, its circuit's program run once by the export"
        );
        assert_eq!(proofs(), (1, 1));
        // The proof's scratch slot holds nothing once the proof is out
        // (`SlotScratch`): nothing else kept the blob past the store's drop.
        assert!(
            mem::get(DEFAULT_SCRATCH_ID).is_empty(),
            "the scratch slot is emptied after the proof"
        );
        // The index was reopened from the slot, not reinstalled: the
        // context says so.
        let ctx = prover()
            .contexts()
            .cached("midnight/dust/spend")
            .expect("warm");
        assert!(
            ctx.index_reused,
            "the context reopened the loader-installed index"
        );
        // Fresh entropy: the same length, other bytes.
        set_input(&buf);
        let len2 = pnpw_prove_tx(ledger::V8, buf.len() as u32, 0.0);
        assert_eq!(len2, len);
        assert_ne!(lock(&crate::DIGEST_HEX).clone(), want);
        pnpw_tx_detach();
        mem::reset();
    }

    /// The scratch ceiling through the exports (`pnpw_tx_scratch_limit`): the
    /// estimate reports what the proof would put on the pool's scratch slot
    /// and the scratch ceiling it was planned under; a scratch ceiling below it is refused by
    /// both the estimate and the prove with `codes::SCRATCH_LIMIT`, before any
    /// proof, the slot untouched; one that holds proves; a proof that
    /// outgrows its share (a test's hook, on the prover itself) fails with
    /// the same kind and the slot is emptied; 0 clears it. The `empty-offer`
    /// fixture (one `dust/spend`, k=13) at the least memory budget that keeps
    /// part of its scratch off the RAM tier. Skipped by name without the
    /// artefacts or the fixture.
    #[cfg(feature = "stand")]
    #[test]
    fn the_scratch_limit_export_is_planned_and_enforced_on_the_host_double() {
        let _s = serial();
        let cache = cache_dir();
        let dust = cache.join("dust/9");
        let srs13 = cache.join("bls_midnight_2p13");
        let fixture = fixtures().join("empty-offer.unproven");
        if !have_artefacts_and_fixture("the_scratch_limit_export", &cache, &fixture) {
            return;
        }
        mem::reset();
        pnpw_tx_detach();
        for (id, path) in [
            (16u32, dust.join("spend.prover")),
            (17, dust.join("spend.verifier")),
            (18, dust.join("spend.bzkir")),
            (19, srs13.clone()),
        ] {
            mem::put(id, std::fs::read(path).unwrap());
        }
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        assert_eq!(attach("midnight/dust/spend", 16, 17, 18), 1);
        set_input(b"midnight/dust/spend");
        assert_eq!(pnpw_tx_attach_index(19, 20), 1);
        assert_eq!(pnpw_tx_attach_srs(13, 19), 1);
        let tx = std::fs::read(&fixture).unwrap();
        let mut buf = (tx.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(&tx);
        buf.extend_from_slice(&pnp_tx_host::encode_keys(&[]));
        let estimate = |buf: &[u8]| -> Result<serde_json::Value, i32> {
            set_input(buf);
            let n = pnpw_estimate_tx(ledger::V8, buf.len() as u32, 0.0, 1, 0);
            if n < 0 {
                return Err(n);
            }
            Ok(serde_json::from_str(&lock(&crate::RESULT)).unwrap())
        };
        assert_eq!(pnpw_tx_scratch_limit(0.0), 0);
        let mut found = None;
        for mib in [24u64, 32, 40, 48, 64, 96, 128] {
            assert_eq!(pnpw_tx_host(5, 6, (mib << 20) as f64), 0);
            let Ok(e) = estimate(&buf) else { continue };
            assert_eq!(e["scratchLimitBytes"], 0, "no scratch ceiling set: {e}");
            if e["scratchBytes"].as_u64().unwrap() > 0 {
                found = Some((mib, e["scratchBytes"].as_u64().unwrap()));
                break;
            }
        }
        let Some((mib, need)) = found else {
            eprintln!("SKIP the_scratch_limit_export: the k=13 scratch stays in the RAM tier at every memory budget that fits");
            mem::reset();
            return;
        };
        eprintln!(
            "empty-offer at {mib} MiB: {} KiB on the scratch slot",
            need >> 10
        );

        // A value that is not a scratch ceiling.
        assert_eq!(pnpw_tx_scratch_limit(-1.0), crate::err::BAD_JSON);
        assert_eq!(pnpw_tx_scratch_limit(f64::NAN), crate::err::BAD_JSON);

        // Below the prediction: refused by the estimate and the prove, by
        // this code, before any proof, the slot untouched.
        assert_eq!(pnpw_tx_scratch_limit((need / 2) as f64), 0);
        assert_eq!(
            estimate(&buf),
            Err(codes::SCRATCH_LIMIT),
            "{}",
            lock(&LAST_ERROR)
        );
        let text = lock(&LAST_ERROR).clone();
        assert!(
            text.contains("midnight/dust/spend") && text.contains("scratch ceiling"),
            "{text}"
        );
        set_input(&buf);
        assert_eq!(
            pnpw_prove_tx(ledger::V8, buf.len() as u32, 0.0),
            codes::SCRATCH_LIMIT
        );
        assert_eq!(proofs().0, 0, "no proof began");
        assert!(
            mem::get(DEFAULT_SCRATCH_ID).is_empty(),
            "the scratch slot was not written"
        );
        assert_ne!(codes::SCRATCH_LIMIT, codes::BUDGET);

        // A scratch ceiling that holds: the estimate carries it, the proof is made
        // and the slot is emptied after it.
        let limit = need + (4 << 20);
        assert_eq!(pnpw_tx_scratch_limit(limit as f64), 0);
        let e = estimate(&buf).unwrap();
        assert_eq!(e["scratchLimitBytes"].as_u64(), Some(limit), "{e}");
        assert_eq!(e["scratchBytes"].as_u64(), Some(need), "{e}");
        set_input(&buf);
        let len = pnpw_prove_tx(ledger::V8, buf.len() as u32, 0.0);
        assert!(
            len > 0,
            "prove under a scratch ceiling that holds: {}",
            lock(&LAST_ERROR)
        );
        assert!(
            mem::get(DEFAULT_SCRATCH_ID).is_empty(),
            "the slot is emptied after the proof"
        );

        // A proof that outgrows its share (the hook is on the prover: no
        // export lets a caller set it): the same kind, the slot emptied, the
        // prover whole.
        let supplied =
            || Supplied::from_upstream(Vec::<(String, ProvingKeyMaterial)>::new()).unwrap();
        let outgrown = Options {
            scratch_run_limit_bytes: Some(64 << 10),
            ..Options::default()
                .total_bytes(mib << 20)
                .scratch_limit_bytes(limit)
        };
        let err = prover()
            .prove_transaction_seeded(&tx, supplied(), &outgrown, 42)
            .unwrap_err();
        assert_eq!(err.kind, Kind::ScratchLimit, "{err}");
        assert_eq!(fail(err), codes::SCRATCH_LIMIT);
        assert!(
            lock(&LAST_ERROR).contains("scratch ceiling"),
            "{}",
            lock(&LAST_ERROR)
        );
        assert!(
            mem::get(DEFAULT_SCRATCH_ID).is_empty(),
            "the slot is emptied after the failed proof"
        );
        set_input(&buf);
        assert!(
            pnpw_prove_tx(ledger::V8, buf.len() as u32, 0.0) > 0,
            "{}",
            lock(&LAST_ERROR)
        );

        // 0 clears it: the call is what it was.
        assert_eq!(pnpw_tx_scratch_limit(0.0), 0);
        assert_eq!(estimate(&buf).unwrap()["scratchLimitBytes"], 0);
        set_input(&buf);
        assert!(pnpw_prove_tx(ledger::V8, buf.len() as u32, 0.0) > 0);
        pnpw_tx_detach();
        mem::reset();
    }

    /// A slot that holds an index these bytes cannot use — written by a
    /// build of the format before (the head's magic), or for another
    /// artefact (the head's digest: the location's key was replaced) — is
    /// "not installed" to `pnpw_key_open`, hinted or not: the loader's next
    /// move is the install, into the same slot, and the slot then reopens.
    /// A store error here would end `installDeployedKey`, and with it the
    /// product's start, for everyone who had an index before the build.
    #[test]
    fn a_slot_with_an_index_of_another_format_or_another_key_is_reinstalled_not_refused() {
        let _s = serial();
        let cache = cache_dir();
        let dust = cache.join("dust/9");
        let srs13 = cache.join("bls_midnight_2p13");
        if !(dust.join("spend.prover").is_file() && srs13.is_file()) {
            eprintln!("SKIP a_slot_with_an_index_of_another_format: no dust/spend + bls_midnight_2p13 in {}", cache.display());
            return;
        }
        mem::reset();
        pnpw_tx_detach();
        for (id, path) in [
            (16u32, dust.join("spend.prover")),
            (17, dust.join("spend.verifier")),
            (18, dust.join("spend.bzkir")),
            (19, srs13.clone()),
        ] {
            mem::put(id, std::fs::read(path).unwrap());
        }
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        assert_eq!(pnpw_tx_host(5, 6, (256u64 << 20) as f64), 0);
        assert_eq!(attach("midnight/dust/spend", 16, 17, 18), 1);
        set_input(b"midnight/dust/spend");
        assert_eq!(pnpw_tx_attach_index(19, 20), 1);
        assert_eq!(pnpw_tx_attach_srs(13, 19), 1);

        let h = crate::paged::pnpw_key_install(16, 20, 0);
        assert!(
            h >= DEPLOYED_HANDLE_BASE,
            "install: {h} ({})",
            lock(&LAST_ERROR)
        );
        let d = deployed_of(h).unwrap();
        let (digest, index_bytes) = (d.digest, d.index_bytes);
        assert_eq!(crate::paged::pnpw_key_release(h), 0);
        let installed = mem::get(20);
        // The slot: `[u32 0][u32 len][head]`; the head: the magic, then
        // the digest.
        assert_eq!(installed[..4], [0u8; 4]);
        let head_len = u32::from_le_bytes(installed[4..8].try_into().unwrap()) as usize;
        assert_eq!(&installed[8..15], b"PNPKIDX");
        assert_eq!(&installed[16..48], &digest);
        // A slot as a build of the format before left it: the head's length
        // first, the head (its magic's format 1) after it.
        let mut before = installed.clone();
        before[..4].copy_from_slice(&(head_len as u32).to_le_bytes());
        before.copy_within(8..8 + head_len, 4);
        before[4 + 7] = 1;
        // What such a build makes of this build's slot: its reader takes
        // the first word for the head's length, and zero is "no head".
        assert_eq!(u32::from_le_bytes(installed[..4].try_into().unwrap()), 0);
        let hint = crate::pnpw_input_ptr(32);
        // SAFETY: `hint` addresses the 32 bytes `pnpw_input_ptr` reserved.
        unsafe { std::ptr::copy_nonoverlapping(digest.as_ptr(), hint, 32) };

        let with = |at: usize, to: u8| {
            let mut slot = installed.clone();
            slot[at] = to;
            slot
        };
        for (what, slot) in [
            ("a slot of the format before", before),
            ("another format's head", with(15, installed[15] ^ 3)),
            ("another artefact's digest", with(16, installed[16] ^ 0x55)),
        ] {
            mem::put(20, slot);
            assert_eq!(
                crate::paged::pnpw_key_open(16, 20),
                crate::paged::codes::NOT_INSTALLED,
                "{what}: open ({})",
                lock(&LAST_ERROR)
            );
            assert_eq!(
                crate::paged::pnpw_key_open_hinted(16, 20, hint, 32),
                crate::paged::codes::NOT_INSTALLED,
                "{what}: hinted open ({})",
                lock(&LAST_ERROR)
            );
            // The install the loader makes next: over the same slot, the
            // index these bytes' own, and it reopens.
            let h = crate::paged::pnpw_key_install(16, 20, 0);
            assert!(
                h >= DEPLOYED_HANDLE_BASE,
                "{what}: reinstall: {h} ({})",
                lock(&LAST_ERROR)
            );
            let d = deployed_of(h).unwrap();
            assert_eq!(
                (d.installed, d.digest, d.index_bytes),
                (true, digest, index_bytes),
                "{what}"
            );
            assert_eq!(crate::paged::pnpw_key_release(h), 0);
            assert_eq!(
                mem::get(20),
                installed,
                "{what}: the reinstalled slot is the installed one, byte for byte"
            );
            let h = crate::paged::pnpw_key_open_hinted(16, 20, hint, 32);
            assert!(
                h >= DEPLOYED_HANDLE_BASE,
                "{what}: reopen after the reinstall: {h} ({})",
                lock(&LAST_ERROR)
            );
            assert!(!deployed_of(h).unwrap().installed);
            assert_eq!(crate::paged::pnpw_key_release(h), 0);
        }
        pnpw_tx_detach();
        mem::reset();
    }
}
