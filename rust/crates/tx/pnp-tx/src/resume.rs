//! Resume after the process dies, for a whole transaction.
//!
//! A call made after a kill continues the transaction of the killed call:
//! each proof resumes from the journal of its set.
//!
//! # What a transaction needs that a context did not
//!
//! The FFI's resumable context keeps one set for each artefact digest: a
//! scratch, a two-slot checkpoint journal and a lock. The scratch and the
//! journal are under the sealing policy of the context (sealed by default),
//! with a session key that the host keeps in its keystore. The context
//! resumes the proof whose record it finds.
//!
//! A transaction differs in two ways. It has several proofs in flight at
//! once, and two of them are often of one artefact (the two `zswap/output`s).
//! Its RNG tree is drawn from a root that the production path seeds from the
//! OS **for each call**, so a second call could not derive again the leaf a
//! record was written under. Hence:
//!
//! * The **session secret** is 64 bytes: the sealing key, then the root seed.
//!   The host stores it under the name of the transaction (`sha256` of the
//!   unproven bytes) through a [`SessionStore`]. A call that finds the secret
//!   walks the same tree as the killed call. A call that does not find it
//!   draws it from the OS and stores it. The secret is removed when the
//!   transaction is out.
//! * The **set** of each proof is named by its leaf:
//!   `pnp-tx-resume-<16 hex>` of `sha256("pnp-tx-set" ‖ key ‖ leaf seed)`.
//!   Two proofs of one artefact therefore do not share a set. A shared set
//!   would reuse a nonce under one key, which is the rule the FFI's lock
//!   enforces for each context. The name of a set reveals nothing without
//!   the key.
//! * The RNG of a leaf is the `ChaCha12Rng` that its `StdRng` is
//!   (`tests/tx_goldens.rs` pins the equivalence). The record can persist and
//!   restore it (`ResumableRng`).
//!
//! The record binds the artefact digest, a keyed witness digest and the run
//! fingerprint of the prover. A record is therefore resumed only for the same
//! key index, the same witness and the same blocks. When a record is refused,
//! with an error that gives the reason, the proof runs fresh once, as in the
//! FFI.
//!
//! # What is kept, and for how long
//!
//! * For a proof **in flight** when the process dies: its scratch, journal
//!   and lock. The next call resumes the proof from its last record.
//! * For a proof the killed call **finished**: its bytes, sealed under the
//!   session key in the `.proof` record of the set, with the key and witness
//!   digests ([`ProofSet::save_proof`]). The next call verifies them against
//!   the verifier key and reuses them without proving again. A phone that
//!   runs one proof at a time and dies during the fourth therefore keeps the
//!   first three.
//! * The session secret, in the host's store, until the transaction is out
//!   ([`TxSession::finish`]: proven, cancelled, past its deadline or
//!   refused). Every set and the secret are then removed.
//!
//! A transaction that the wallet does not submit again leaves its sets and
//! its secret behind. The host **sweeps** them by age ([`sweep`]). The sweep
//! covers the sets, the secrets that a listing store can enumerate, and the
//! `pnp-store-<pid>-*` temporary scratch that a non-resumable proof left when
//! its process was killed.
//!
//! # The host interface
//!
//! The three running parts of a set and its kept proof are blobs of the host
//! (`Host::set_open` / `set_exists` / `set_remove`; natively
//! `<scratch_dir>/<set>.{scratch,journal,proof}`). The lock comes from the
//! host too (`Host::set_lock`): `flock` natively, and the exclusivity of the
//! sync access handle on OPFS. The journals and the sealed scratch draw their
//! entropy from the host's CSPRNG. [`FileSessionStore`] and [`sweep`] are
//! native only: they need a directory listing, file ages and a pid check.

use std::{
    io,
    sync::{Arc, Mutex},
};

use pnp_prover::v1::resume::{Checkpoint, CheckpointSink, Interrupt, Phase, Session};
use pnp_store::{
    Blob, CheckpointJournal, ColumnLayout, Scratch, SealKey, SealedState, Sealing, Store,
    TieredBlob,
};
use sha2::Digest;

use crate::{
    context::F,
    host::{Host, Lock, SetPart},
    Kind, TxError,
};

#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};

/// The 64-byte session secret: the sealing key, then the root seed.
pub type Secret = [u8; 64];

/// Keeps the session secret of a transaction across a kill of the process.
///
/// It is the host's keystore: `keychainSessionKeys` in React Native, the
/// loader's `sessionKeys` in the browser. The `name` argument is the
/// transaction's name.
pub trait SessionStore: Send + Sync {
    fn load(&self, name: &str) -> io::Result<Option<Secret>>;
    fn save(&self, name: &str, secret: &Secret) -> io::Result<()>;
    fn remove(&self, name: &str) -> io::Result<()>;
    /// Every session name the store holds, with when each was saved, for
    /// [`sweep`]. A store that cannot enumerate (a keystore with opaque
    /// entries) returns an empty list and sweeps its own way.
    fn list(&self) -> io::Result<Vec<(String, Option<std::time::SystemTime>)>> {
        Ok(Vec::new())
    }
}

/// A [`SessionStore`] over files in a directory.
///
/// Each secret is the file `<dir>/<name>.session`, with mode 0600 on Unix.
/// The store is for a desktop and for the tests. A phone uses its keystore.
#[cfg(not(target_arch = "wasm32"))]
pub struct FileSessionStore {
    pub dir: PathBuf,
}

#[cfg(not(target_arch = "wasm32"))]
impl FileSessionStore {
    /// A store over the directory `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FileSessionStore { dir: dir.into() }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.session"))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl SessionStore for FileSessionStore {
    fn load(&self, name: &str) -> io::Result<Option<Secret>> {
        match std::fs::read(self.path(name)) {
            Ok(b) if b.len() == 64 => Ok(Some(b.try_into().expect("64 bytes"))),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a session file that is not 64 bytes",
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn save(&self, name: &str, secret: &Secret) -> io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let path = self.path(name);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        use io::Write;
        let mut f = o.open(&path)?;
        f.write_all(secret)?;
        f.sync_all()
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        match std::fs::remove_file(self.path(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
    fn list(&self) -> io::Result<Vec<(String, Option<std::time::SystemTime>)>> {
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(stem) = name.strip_suffix(".session") {
                out.push((
                    stem.to_string(),
                    e.metadata().and_then(|m| m.modified()).ok(),
                ));
            }
        }
        Ok(out)
    }
}

/// The transaction's name in the store: `sha256` of its unproven bytes.
pub fn session_name(unproven: &[u8]) -> String {
    let d = sha2::Sha256::digest(unproven);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// The session of one call: the secret and the host the sets live on.
pub struct TxSession {
    pub name: String,
    key: [u8; 32],
    root_seed: [u8; 32],
    /// The sets are plain (no cipher on the device).
    plain: bool,
    host: Arc<dyn Host>,
    /// Whether the secret was found in the store (a resumed call).
    pub found: bool,
    store: Arc<dyn SessionStore>,
    /// A test's interruption: `(proofs still to skip, the interrupt)`,
    /// applied to the n-th proof that asks.
    interrupt: Mutex<Option<(usize, Interrupt)>>,
}

impl TxSession {
    /// Loads the session for `unproven` from `store`, or creates it.
    ///
    /// A new session has a fresh sealing key from the host's CSPRNG and
    /// `root_seed`, the root the call would have walked with. It is stored
    /// under the name of the transaction.
    ///
    /// The sets of the session are on `host`, under `sealing`. When the host
    /// gave a key, that key replaces the sealing half of the stored secret:
    /// the store keeps the root seed, which is the half a resume needs. A
    /// plain policy makes the sets plain.
    pub fn open(
        store: Arc<dyn SessionStore>,
        unproven: &[u8],
        host: Arc<dyn Host>,
        root_seed: [u8; 32],
        sealing: &Sealing,
    ) -> Result<TxSession, TxError> {
        let name = session_name(unproven);
        let io = |what: &str, e: io::Error| TxError::new(Kind::Io, format!("session {what}: {e}"));
        let (secret, found) = match store.load(&name).map_err(|e| io("load", e))? {
            Some(s) => (s, true),
            None => {
                let mut s = [0u8; 64];
                host.entropy(&mut s[..32])
                    .map_err(|e| TxError::new(Kind::Random, e.to_string()))?;
                s[32..].copy_from_slice(&root_seed);
                store.save(&name, &s).map_err(|e| io("save", e))?;
                (s, false)
            }
        };
        let mut key = [0u8; 32];
        let mut root_seed = [0u8; 32];
        key.copy_from_slice(&secret[..32]);
        root_seed.copy_from_slice(&secret[32..]);
        if let Some(k) = sealing.key() {
            key = *k.as_bytes();
        }
        Ok(TxSession {
            name,
            key,
            root_seed,
            plain: sealing.is_plain(),
            host,
            found,
            store,
            interrupt: Mutex::new(None),
        })
    }

    /// The root seed the walk's `StdRng` is built from.
    pub fn root_seed(&self) -> [u8; 32] {
        self.root_seed
    }

    /// End a test's proof at `at`, once (the first proof to take it).
    #[doc(hidden)]
    pub fn interrupt_once(&self, at: Interrupt) {
        self.interrupt_nth(0, at);
    }

    /// End the `n`-th proof (0-based, in the order the walk submits them)
    /// at `at`, once.
    #[doc(hidden)]
    pub fn interrupt_nth(&self, n: usize, at: Interrupt) {
        *self.interrupt.lock().unwrap_or_else(|p| p.into_inner()) = Some((n, at));
    }

    pub(crate) fn take_interrupt(&self) -> Option<Interrupt> {
        let mut slot = self.interrupt.lock().unwrap_or_else(|p| p.into_inner());
        match slot.take() {
            Some((0, at)) => Some(at),
            Some((n, at)) => {
                *slot = Some((n - 1, at));
                None
            }
            None => None,
        }
    }

    /// The set of the proof whose leaf seed is `leaf`.
    pub fn set_for(&self, leaf: &[u8; 32]) -> ProofSet {
        let mut h = sha2::Sha256::new();
        h.update(b"pnp-tx-set\x01");
        h.update(self.key);
        h.update(leaf);
        let d = h.finalize();
        let hex: String = d[..8].iter().map(|b| format!("{b:02x}")).collect();
        ProofSet {
            host: self.host.clone(),
            name: format!("{SET_PREFIX}{hex}"),
            key: self.key,
            plain: self.plain,
        }
    }

    /// Removes the secret and every set of `leaves`, the kept proofs
    /// included.
    ///
    /// It is called when the transaction is out: proven, or given up.
    pub fn finish(&self, leaves: &[[u8; 32]]) {
        for l in leaves {
            self.set_for(l).remove();
        }
        let _ = self.store.remove(&self.name);
    }

    /// Whether the killed call finished the proof of `leaf` (a `.proof`
    /// record is there; whether it is this key pair's is checked when it is
    /// loaded).
    pub fn has_proof(&self, leaf: &[u8; 32]) -> bool {
        self.set_for(leaf).has_proof()
    }

    /// Whether a record is waiting for the proof of `leaf` (reads the
    /// journal under the key; a record another key wrote reads as `false`).
    pub fn has_checkpoint(&self, leaf: &[u8; 32]) -> bool {
        let set = self.set_for(leaf);
        if !self.host.set_exists(&set.name, SetPart::Journal) {
            return false;
        }
        let Ok(blob) = self.host.set_open(&set.name, SetPart::Journal, false) else {
            return false;
        };
        let Ok(journal) = CheckpointJournal::open_with_key(blob, set.key_opt(), set.entropy())
        else {
            return false;
        };
        journal.read_latest().map(|r| r.is_some()).unwrap_or(false)
    }
}

impl Drop for TxSession {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
        self.root_seed.zeroize();
    }
}

/// The set of one proof, on the host.
///
/// It is `<name>.{scratch,journal,lock}` while the proof runs, and
/// `<name>.proof` once the proof is done. All parts are under the session
/// key, or plain under a plain policy.
pub struct ProofSet {
    host: Arc<dyn Host>,
    /// `pnp-tx-resume-<16 hex>`: the name every part is opened under.
    pub name: String,
    /// The session key: what seals the set, and what keys the witness
    /// digest and the set's name even when the set is plain.
    key: [u8; 32],
    plain: bool,
}

/// The prefix of every set's files under the scratch directory.
pub const SET_PREFIX: &str = "pnp-tx-resume-";

impl ProofSet {
    /// The host's CSPRNG as the journals and the sealed scratch take it.
    fn entropy(&self) -> impl FnMut(&mut [u8]) -> io::Result<()> + Send + 'static {
        let host = self.host.clone();
        move |b: &mut [u8]| host.entropy(b)
    }

    /// The policy the set's parts are opened under: plain, or sealed under
    /// the session key.
    pub fn sealing(&self) -> Sealing {
        if self.plain {
            Sealing::Plain
        } else {
            Sealing::Key(SealKey::new(self.key))
        }
    }

    /// The key the set's journal and kept proof are sealed under; `None`
    /// for a plain set.
    pub fn key_opt(&self) -> Option<&[u8; 32]> {
        if self.plain {
            None
        } else {
            Some(&self.key)
        }
    }

    /// Whether the finished proof's record is there.
    pub fn has_proof(&self) -> bool {
        self.host.set_exists(&self.name, SetPart::Proof)
    }

    /// Keep the finished proof: `key_digest ‖ witness_digest ‖ bytes`,
    /// sealed under the session key (a two-slot journal record, so a torn
    /// write is no record).
    pub fn save_proof(
        &self,
        key_digest: &[u8; 32],
        witness_digest: &[u8; 32],
        bytes: &[u8],
    ) -> io::Result<()> {
        let blob = self
            .host
            .set_open(&self.name, SetPart::Proof, true)
            .map_err(|e| io::Error::other(e.what))?;
        let mut journal = CheckpointJournal::open_with_key(blob, self.key_opt(), self.entropy())?;
        let mut payload = Vec::with_capacity(64 + bytes.len());
        payload.extend_from_slice(key_digest);
        payload.extend_from_slice(witness_digest);
        payload.extend_from_slice(bytes);
        journal.write(&payload)
    }

    /// The kept proof for exactly this key index and witness, if the set
    /// holds one under this key; anything else (no record, another key's,
    /// another witness's, a torn write) is `None`.
    pub fn load_proof(&self, key_digest: &[u8; 32], witness_digest: &[u8; 32]) -> Option<Vec<u8>> {
        if !self.has_proof() {
            return None;
        }
        let blob = self.host.set_open(&self.name, SetPart::Proof, false).ok()?;
        let journal =
            CheckpointJournal::open_with_key(blob, self.key_opt(), self.entropy()).ok()?;
        let payload = journal.read_latest().ok()??;
        if payload.len() < 64 || &payload[..32] != key_digest || &payload[32..64] != witness_digest
        {
            return None;
        }
        Some(payload[64..].to_vec())
    }

    /// Drop the kept proof (another key pair's since).
    pub fn remove_proof(&self) {
        self.host.set_remove(&self.name, SetPart::Proof);
    }

    /// The keyed witness digest a record carries: `SHA-256("pnp-resume-
    /// witness\x01" ‖ key ‖ witness)` — the FFI's, so the record commits
    /// to the witness without being an offline-guessable hash of it.
    pub fn witness_digest(&self, witness: &[u8]) -> [u8; 32] {
        let mut h = sha2::Sha256::new();
        h.update(b"pnp-resume-witness\x01");
        h.update(self.key);
        h.update(witness);
        h.finalize().into()
    }

    /// Take the set's lock (the host's: `flock` natively, exclusive): a
    /// second proof on the same set — which the naming rules out within a
    /// call, and a concurrent call of the same transaction would attempt —
    /// is refused.
    fn lock(&self) -> Result<Lock, TxError> {
        self.host.set_lock(&self.name)
    }

    /// Remove the running proof's parts (the kept proof stays).
    pub fn remove_scratch(&self) {
        self.host.set_remove(&self.name, SetPart::Scratch);
        self.host.set_remove(&self.name, SetPart::Journal);
        self.host.set_remove(&self.name, SetPart::Lock);
    }

    /// Remove the set's parts, the kept proof included.
    pub fn remove(&self) {
        self.remove_scratch();
        self.host.set_remove(&self.name, SetPart::Proof);
    }
}

/// What [`sweep`] removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Set files (`pnp-tx-resume-*`) older than the age.
    pub set_files: usize,
    /// Temp scratch files (`pnp-store-<pid>-*.scratch`) of processes that
    /// are gone.
    pub temp_files: usize,
    /// Session secrets older than the age (a listing store).
    pub secrets: usize,
}

/// Removes what abandoned transactions left under `scratch_dir`, and in
/// `store` when it lists its entries.
///
/// It removes:
///
/// * every set file whose mtime is older than `max_age`;
/// * every session secret saved longer ago than `max_age`;
/// * every `pnp-store-<pid>-*.scratch` temporary file whose process is not
///   alive. The scratch of a non-resumable proof is unlinked when its store
///   drops, and a SIGKILL skips that.
///
/// A host calls it at start-up, with an age longer than any transaction it
/// would still resume. Files that a running call holds are younger than any
/// sensible age, and the temporary files of the current process are not
/// touched. The function is native only: it needs a directory, file ages and
/// a pid.
#[cfg(not(target_arch = "wasm32"))]
pub fn sweep(
    scratch_dir: &Path,
    store: Option<&dyn SessionStore>,
    max_age: std::time::Duration,
) -> io::Result<Swept> {
    let mut out = Swept::default();
    let now = std::time::SystemTime::now();
    let old = |m: &std::fs::Metadata| {
        m.modified()
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age > max_age)
    };
    let rd = match std::fs::read_dir(scratch_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    let me = std::process::id();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Ok(md) = e.metadata() else { continue };
        if !md.is_file() {
            continue;
        }
        if name.starts_with(SET_PREFIX) {
            if old(&md) && std::fs::remove_file(e.path()).is_ok() {
                out.set_files += 1;
            }
        } else if temp_of_a_gone_process(&name, me, old(&md))
            && std::fs::remove_file(e.path()).is_ok()
        {
            out.temp_files += 1;
        }
    }
    if let Some(store) = store {
        for (name, saved) in store.list()? {
            let stale = saved
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age > max_age);
            if stale && store.remove(&name).is_ok() {
                out.secrets += 1;
            }
        }
    }
    Ok(out)
}

/// Whether `name` is a temp scratch file (`pnp-store-<pid>-*.scratch`)
/// whose process is gone: never one of this process (`me`); one with no pid
/// in its name only when `old`.
#[cfg(not(target_arch = "wasm32"))]
fn temp_of_a_gone_process(name: &str, me: u32, old: bool) -> bool {
    let Some(rest) = name.strip_prefix("pnp-store-") else {
        return false;
    };
    if !name.ends_with(".scratch") {
        return false;
    }
    match rest.split('-').next().and_then(|p| p.parse::<u32>().ok()) {
        Some(p) if p == me => false,
        Some(p) => !process_alive(p),
        None => old,
    }
}

/// Remove the temp scratch files of processes that are gone from
/// `scratch_dir` (a proof's scratch is unlinked when it ends; a kill — iOS's
/// jetsam, an Android low-memory kill — leaves it, gigabytes at large `k`).
/// The part of [`sweep`] every host runs ([`sweep_scratch_due`]). Returns
/// (files, bytes).
#[cfg(not(target_arch = "wasm32"))]
pub fn sweep_dead_temp_files(scratch_dir: &Path) -> (usize, u64) {
    let Ok(rd) = std::fs::read_dir(scratch_dir) else {
        return (0, 0);
    };
    let me = std::process::id();
    let (mut files, mut bytes) = (0, 0);
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Ok(md) = e.metadata() else { continue };
        if md.is_file()
            && temp_of_a_gone_process(&name, me, false)
            && std::fs::remove_file(e.path()).is_ok()
        {
            files += 1;
            bytes += md.len();
        }
    }
    (files, bytes)
}

/// What [`sweep_scratch_due`] removed.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScratchSwept {
    /// From `pnp-key-index/`: the indexes and records of keys no longer there.
    pub indexes: pnp_keygen::index_sweep::Swept,
    /// Temp scratch files of processes that are gone.
    pub temp_files: usize,
    /// Their bytes.
    pub temp_bytes: u64,
}

/// What every native host sweeps from its scratch directory, at most once a
/// day (the stamp `pnp-key-index/.pnp-sweep`, [`pnp_keygen::index_sweep::claim`]),
/// as a call opens a key's context or a context is prepared: the key indexes
/// and records of keys no longer there (never those of `opening`, the keys
/// being opened), and the temp scratch files of processes that are gone.
/// `None` when the directory was swept within the day.
#[cfg(not(target_arch = "wasm32"))]
pub fn sweep_scratch_due(scratch_dir: &Path, opening: &[[u8; 32]]) -> Option<ScratchSwept> {
    use pnp_keygen::index_sweep;
    let idx = scratch_dir.join("pnp-key-index");
    if !index_sweep::claim(&idx) {
        return None;
    }
    let indexes = index_sweep::sweep_except(
        &idx,
        index_sweep::UNUSED_FOR,
        std::time::SystemTime::now(),
        opening,
    )
    .unwrap_or_default();
    let (temp_files, temp_bytes) = sweep_dead_temp_files(scratch_dir);
    Some(ScratchSwept {
        indexes,
        temp_files,
        temp_bytes,
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: signal 0 checks for existence and permission, delivers nothing.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// The scratch store's blob: a write-through RAM tier over the host blob
/// under the set's policy (sealed, or plain).
pub type Tier = TieredBlob<Scratch<Box<dyn Blob>>>;

/// The set opened: the record to resume from, if one, the store at its
/// state, the journal.
pub struct Opened {
    pub record: Option<Checkpoint>,
    pub discarded: Option<String>,
    pub tier: Arc<Tier>,
    pub store: Store<F>,
    pub journal: CheckpointJournal<Box<dyn Blob>>,
    pub lock: Lock,
}

/// Opens the set.
///
/// When the newest record of the journal is for `key_digest` and
/// `witness_digest`, the sealed scratch is reopened at the state of that
/// record. In every other case the set starts fresh, with the journal and
/// the scratch truncated, and `Opened::discarded` gives the reason.
pub fn open_scratch(
    set: &ProofSet,
    key_digest: &[u8; 32],
    witness_digest: &[u8; 32],
    ram_cap: u64,
) -> Result<Opened, TxError> {
    let lock = set.lock()?;
    let io = |what: &str, e: io::Error| {
        TxError::new(Kind::Io, format!("resumable set {}: {what}: {e}", set.name))
    };
    let journal_blob = set.host.set_open(&set.name, SetPart::Journal, false)?;
    let mut journal = CheckpointJournal::open_with_key(journal_blob, set.key_opt(), set.entropy())
        .map_err(|e| io("journal", e))?;
    let mut discarded = None;
    if let Some(env) = journal.read_latest().map_err(|e| io("journal", e))? {
        match resume_from(&env, set, key_digest, witness_digest, ram_cap) {
            Ok((cp, tier, store)) => {
                return Ok(Opened {
                    record: Some(cp),
                    discarded: None,
                    tier,
                    store,
                    journal,
                    lock,
                })
            }
            Err(why) => discarded = Some(why),
        }
    }
    journal.clear().map_err(|e| io("journal", e))?;
    let blob = set.host.set_open(&set.name, SetPart::Scratch, true)?;
    let sealed = Scratch::open(blob, &set.sealing(), set.entropy()).map_err(|e| io("seal", e))?;
    let tier = Arc::new(TieredBlob::write_through(sealed, ram_cap).map_err(|e| io("tier", e))?);
    let store = Store::<F>::new(Box::new(tier.clone()));
    Ok(Opened {
        record: None,
        discarded,
        tier,
        store,
        journal,
        lock,
    })
}

fn resume_from(
    env: &[u8],
    set: &ProofSet,
    key_digest: &[u8; 32],
    witness_digest: &[u8; 32],
    ram_cap: u64,
) -> Result<(Checkpoint, Arc<Tier>, Store<F>), String> {
    let (state, used) = SealedState::decode(env).map_err(|e| format!("sealed state: {e}"))?;
    let cp = Checkpoint::decode(&env[used..]).map_err(|e| e.to_string())?;
    if &cp.key_digest != key_digest {
        return Err("another key index".into());
    }
    if &cp.witness_digest != witness_digest {
        return Err("another witness".into());
    }
    let blob = set
        .host
        .set_open(&set.name, SetPart::Scratch, false)
        .map_err(|e| format!("scratch: {}", e.what))?;
    let sealed = Scratch::reopen(blob, &set.sealing(), &state, set.entropy())
        .map_err(|e| format!("scratch: {e}"))?;
    let tier =
        Arc::new(TieredBlob::write_through(sealed, ram_cap).map_err(|e| format!("tier: {e}"))?);
    let store = Store::<F>::open(Box::new(tier.clone()), &cp.layout())
        .map_err(|e| format!("store: {e}"))?;
    Ok((cp, tier, store))
}

/// The sink: the tier's dirty units under the record's columns down, the
/// sealed blob settled and the device flushed, the sealed state for
/// exactly the record's columns, and both into the journal (the FFI's).
pub struct Sink<'a> {
    pub tier: &'a Tier,
    pub journal: &'a mut CheckpointJournal<Box<dyn Blob>>,
}

impl CheckpointSink for Sink<'_> {
    fn checkpoint(
        &mut self,
        _phase: Phase,
        _step: u32,
        record: &[u8],
        layout: &[ColumnLayout],
    ) -> io::Result<()> {
        use pnp_store::Blob;
        let live: Vec<(u64, u64)> = layout
            .iter()
            .map(|l| (l.off, l.len as u64 * pnp_store::FIELD_BYTES))
            .collect();
        // The record vouches for `live` and nothing else, so
        // only the dirty units under those ranges go to the device before
        // it; a unit of a column the record does not name stays dirty in
        // the tier, to go down with the record that names its column or
        // never. The whole tier per record was +14 % at k=18 and +43 % at
        // k=20. Then the device's own flush: the sealed blob's
        // open and pending chunks, and the file's fsync — once per record.
        self.tier.flush_tier_for(&live)?;
        self.tier.inner().flush()?;
        let state = self.tier.inner().state_for(&live)?;
        let mut env = state.encode();
        env.extend_from_slice(record);
        self.journal.write(&env)
    }
}

/// What a resumable proof did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Resumed {
    /// The record it resumed from: `(phase id + 1, step)`; `(0, 0)` when it
    /// started fresh.
    pub from_phase: u64,
    pub from_step: u64,
    /// Checkpoints written by this run.
    pub checkpoints: u64,
}

/// Build a fresh session for `attempt`.
pub fn session<'a>(
    sink: &'a mut (dyn CheckpointSink + Send),
    seed: [u8; 32],
    key_digest: [u8; 32],
    witness_digest: [u8; 32],
    record: Option<Checkpoint>,
    interrupt: Option<Interrupt>,
) -> Session<'a> {
    let mut s = Session::new(sink, seed, key_digest, witness_digest);
    if let Some(cp) = record {
        s = s.resuming(cp);
    }
    if let Some(at) = interrupt {
        s = s.interrupt(at);
    }
    s
}

#[cfg(all(test, unix))]
mod scratch_sweep_tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn days_old(path: &Path, days: u64) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(days * 86_400))
            .unwrap();
    }

    /// A pid no process has: a child that has exited and been reaped.
    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    #[test]
    fn a_kill_s_scratch_goes_at_the_next_daily_sweep_and_a_live_process_s_stays() {
        let dir = std::env::temp_dir().join(format!("pnp-scratch-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dead = dir.join(format!("pnp-store-{}-0-0badc0de.scratch", dead_pid()));
        let live = dir.join(format!(
            "pnp-store-{}-0-00c0ffee.scratch",
            std::os::unix::process::parent_id()
        ));
        let mine = dir.join(format!(
            "pnp-store-{}-7-12345678.scratch",
            std::process::id()
        ));
        let other = dir.join("pnp-context.journal");
        for p in [&dead, &live, &mine, &other] {
            std::fs::write(p, [1u8; 4096]).unwrap();
        }
        // The key being opened: its index unused for a month, no record vouching for it (a key passed as bytes).
        let idx = dir.join("pnp-key-index");
        std::fs::create_dir_all(&idx).unwrap();
        let (opening, orphan) = ([0x11u8; 32], [0x22u8; 32]);
        let hex = |d: &[u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        for d in [&opening, &orphan] {
            for ext in ["index", "head"] {
                let p = idx.join(format!("{}.{ext}", hex(d)));
                std::fs::write(&p, b"x").unwrap();
                days_old(&p, 30);
            }
        }
        let swept = sweep_scratch_due(&dir, &[opening]).expect("due: never swept");
        assert_eq!(
            (swept.temp_files, swept.temp_bytes, swept.indexes.indexes),
            (1, 4096, 1),
            "{swept:?}"
        );
        assert!(!dead.exists(), "the gone process's scratch");
        assert!(
            live.exists() && mine.exists() && other.exists(),
            "a live process's, this one's, and other files stay"
        );
        assert!(
            idx.join(format!("{}.head", hex(&opening))).exists(),
            "never the index being opened"
        );
        assert!(!idx.join(format!("{}.head", hex(&orphan))).exists());
        // Swept today: the next call does not sweep again, even with a new orphan.
        let dead2 = dir.join(format!("pnp-store-{}-0-0badc0de.scratch", dead_pid()));
        std::fs::write(&dead2, b"x").unwrap();
        assert_eq!(sweep_scratch_due(&dir, &[]), None);
        assert!(dead2.exists());
        // A day later it does.
        days_old(&idx.join(pnp_keygen::index_sweep::STAMP), 2);
        assert_eq!(sweep_scratch_due(&dir, &[]).map(|s| s.temp_files), Some(1));
        assert!(!dead2.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
