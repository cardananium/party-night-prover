//! The resumable paged context: a proof that continues after the process
//! was killed.
//!
//! A context prepared with `PNP_CONTEXT_FLAG_RESUMABLE` keeps the scratch of
//! its proof where a later process can find it. The scratch is sealed under
//! a **session key that the application keeps in the platform keystore**.
//! The paged prover writes a checkpoint record at every phase boundary and
//! sub-step (`pnp_prover::v1::resume`).
//!
//! `pnp_context_prove` resumes when the journal of the context holds a
//! record for the same key index, the same witness (a keyed digest) and the
//! same run fingerprint. It replays the transcript, restores the RNG,
//! reopens the sealed scratch at the state of the record and continues. The
//! proof is byte-identical to the uninterrupted one.
//! `pnp-prover/tests/resume.rs` checks that at every checkpoint, and an
//! out-of-process kill test checks it with a real `SIGKILL`.
//!
//! # Files, by artefact digest
//!
//! The set is three files: `<scratch_dir>/pnp-resume-<digest16>.scratch`
//! (the sealed scratch, with a write-through RAM tier in front of it),
//! `.journal` (the sealed two-slot checkpoint journal) and `.lock`. The
//! names do not start with `pnp-store-`, so the orphan sweep of a prepare
//! (`paged::sweep_orphans`) does not remove them. They are removed when the
//! proof completes, is cancelled or passes its deadline, when the context is
//! released, or when a prepare of the same artefact finds a record that does
//! not match. They are not removed for the digest of another artefact.
//!
//! # One context per set
//!
//! The `.lock` file is locked exclusively with `flock` for the life of the
//! context. A second context on the same artefact in the same scratch
//! directory (a retried app flow, or a second process) fails its prepare
//! with `PNP_ERR_BUSY`. Otherwise two contexts would seal under one key with
//! two generation tables, which reuses a nonce. The OS releases the lock
//! when the process dies, and a resume can then take it.
//!
//! # The key
//!
//! The key is 32 bytes. The application gives it through
//! `pnp_context_set_session_key` before the first prove (the copy from the
//! keystore). Otherwise it is drawn from the OS CSPRNG at the first
//! `pnp_context_session_key` or prove, and read back through
//! `pnp_context_session_key` for the application to store.
//!
//! The key is kept in the
//! [`ContextSealing`](crate::sealing::ContextSealing) of the context: the
//! same key seals every scratch of the context, resumable or not. It seals
//! the scratch of the set (`Scratch::open` / `reopen`) and its journal
//! (`CheckpointJournal::open_with_key`), and it keys the witness digest. It
//! is held only in the memory of this context and zeroised on release. The
//! application deletes it from the keystore when the context is released.
//! The FFI does not use a keystore.
//!
//! A context prepared with `PNP_CONTEXT_FLAG_PLAIN_SCRATCH` has no key. Its
//! set is plain: the records of the journal and the scratch are in the
//! clear, and the witness digest is unkeyed.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use midnight_proofs_v1::transcript::Transcript as _;
use pnp_keygen::v1::KeyHead;
use pnp_prover::v1::resume::{Checkpoint, CheckpointSink, Phase, Session};
use pnp_store::{
    Blob, Budget, CheckpointJournal, ColumnLayout, FileBlob, Scratch, SealedState, Sealing, Store,
    TieredBlob,
};
use rand_chacha::{rand_core::RngCore, ChaCha20Rng};

use crate::paged::F;
use crate::{PNP_ERR_BUSY, PNP_ERR_HANDLE, PNP_ERR_IO, PNP_ERR_NULL_ARG, PNP_OK};

/// Bit 1 of `PnpContextConfig.reserved`: the context is resumable.
pub const FLAG_RESUMABLE: u32 = 2;

/// The OS CSPRNG as the store takes it: keys, session ids, nonces.
pub(crate) fn entropy(buf: &mut [u8]) -> io::Result<()> {
    rand_chacha::rand_core::OsRng
        .try_fill_bytes(buf)
        .map_err(|e| io::Error::other(format!("pnp-ffi: csprng: {e}")))
}

/// The keyed witness digest that a record carries:
/// `SHA-256("pnp-resume-witness" ‖ key ‖ witness)`.
///
/// The record commits to the witness, but a reader of the record cannot
/// check guesses of the witness against it offline. A plain set has no key,
/// and its record hides nothing from a reader, so its digest is the unkeyed
/// `SHA-256("pnp-resume-witness-plain" ‖ witness)`.
pub(crate) fn witness_digest(key: Option<&[u8; 32]>, witness: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    match key {
        Some(key) => {
            h.update(b"pnp-resume-witness\x01");
            h.update(key);
        }
        None => h.update(b"pnp-resume-witness-plain\x01"),
    }
    h.update(witness);
    h.finalize().into()
}

/// What the last resumable proof did, for `PnpPagedStats` and the journal.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Report {
    /// The record it resumed from, if any.
    pub resumed_from: Option<(Phase, u32)>,
    /// Checkpoints written.
    pub checkpoints: u32,
}

/// The set of a resumable context: the paths and the lock. The key is held
/// by the context (`sealing.rs`).
pub(crate) struct Resumable {
    digest: [u8; 32],
    dir: PathBuf,
    /// Held (`flock`ed) for the context's life.
    _lock: File,
    pub report: Mutex<Report>,
}

impl Resumable {
    /// Takes the set of the artefact in `dir`: creates the directory and
    /// takes the lock (`PNP_ERR_BUSY` when another context holds it).
    pub(crate) fn open(dir: &Path, digest: &[u8; 32]) -> Result<Self, i32> {
        std::fs::create_dir_all(dir).map_err(|_| PNP_ERR_IO)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(Self::path_of(dir, digest, "lock"))
            .map_err(|_| PNP_ERR_IO)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: a valid descriptor; flock has no memory effects.
            let rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let e = io::Error::last_os_error();
                return Err(if e.kind() == io::ErrorKind::WouldBlock {
                    PNP_ERR_BUSY
                } else {
                    PNP_ERR_IO
                });
            }
        }
        Ok(Resumable {
            digest: *digest,
            dir: dir.to_path_buf(),
            _lock: lock,
            report: Mutex::new(Report::default()),
        })
    }

    fn path_of(dir: &Path, digest: &[u8; 32], ext: &str) -> PathBuf {
        let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        dir.join(format!("pnp-resume-{hex}.{ext}"))
    }

    pub(crate) fn scratch_path(&self) -> PathBuf {
        Self::path_of(&self.dir, &self.digest, "scratch")
    }

    pub(crate) fn journal_path(&self) -> PathBuf {
        Self::path_of(&self.dir, &self.digest, "journal")
    }

    /// Discards the set: truncates the journal and removes the scratch and
    /// journal files. The lock stays with the context.
    pub(crate) fn discard(&self) {
        let _ = std::fs::remove_file(self.journal_path());
        let _ = std::fs::remove_file(self.scratch_path());
    }
}

impl Drop for Resumable {
    /// Removes the files: a released context leaves nothing to resume.
    ///
    /// A killed process runs no `Drop`, so its set stays for a resume. The
    /// key belongs to the context and is wiped with it.
    fn drop(&mut self) {
        self.discard();
        let _ = std::fs::remove_file(Self::path_of(&self.dir, &self.digest, "lock"));
    }
}

/// The scratch of the set: a write-through RAM tier over the file, under
/// the policy of the context (sealed under its key, or plain).
type Tier = TieredBlob<Scratch<FileBlob>>;

/// The scratch and journal of a resumable proof, opened: fresh, or at the
/// record's state.
pub(crate) struct Opened {
    /// The record to resume from.
    pub record: Option<Checkpoint>,
    /// Why a record found was not resumed (for the journal).
    pub discarded: Option<String>,
    pub tier: Arc<Tier>,
    pub store: Store<F>,
    pub journal: CheckpointJournal<FileBlob>,
}

fn open_rw(path: &Path, truncate: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(truncate)
        .open(path)
}

/// Opens the set under `sealing` (the key of the context, or plain).
///
/// If the newest record of the journal is for `key_digest` and
/// `witness_digest`, the scratch is reopened at the state of that record,
/// under a write-through tier of `ram_cap`, and the store is opened with
/// its layout. In every other case the set starts fresh: no record, another
/// witness, a state that the files do not match, or a set written under the
/// other policy. The journal and the scratch are then truncated, the
/// scratch is opened anew, and the reason is returned.
pub(crate) fn open_scratch(
    r: &Resumable,
    sealing: &Sealing,
    ram_cap: u64,
    witness_digest: &[u8; 32],
) -> io::Result<Opened> {
    let key = sealing.key().map(|k| k.as_bytes());
    let mut journal = CheckpointJournal::open_with_key(
        FileBlob::from_file(open_rw(&r.journal_path(), false)?)?,
        key,
        entropy,
    )?;
    let mut discarded = None;
    if let Some(env) = journal.read_latest()? {
        match resume_from(&env, r, sealing, ram_cap, witness_digest) {
            Ok((cp, tier, store)) => {
                return Ok(Opened {
                    record: Some(cp),
                    discarded: None,
                    tier,
                    store,
                    journal,
                })
            }
            Err(why) => discarded = Some(why),
        }
    }
    journal.clear()?;
    let file = FileBlob::from_file(open_rw(&r.scratch_path(), true)?)?;
    let scratch = Scratch::open(file, sealing, entropy)?;
    let tier = Arc::new(TieredBlob::write_through(scratch, ram_cap)?);
    let store = Store::<F>::new(Box::new(tier.clone()));
    Ok(Opened {
        record: None,
        discarded,
        tier,
        store,
        journal,
    })
}

fn resume_from(
    env: &[u8],
    r: &Resumable,
    sealing: &Sealing,
    ram_cap: u64,
    witness_digest: &[u8; 32],
) -> Result<(Checkpoint, Arc<Tier>, Store<F>), String> {
    let (state, used) = SealedState::decode(env).map_err(|e| format!("sealed state: {e}"))?;
    let cp = Checkpoint::decode(&env[used..]).map_err(|e| e.to_string())?;
    if cp.key_digest != r.digest {
        return Err("another key index".into());
    }
    if &cp.witness_digest != witness_digest {
        return Err("another witness".into());
    }
    let file = FileBlob::from_file(
        open_rw(&r.scratch_path(), false).map_err(|e| format!("scratch: {e}"))?,
    )
    .map_err(|e| format!("scratch: {e}"))?;
    let scratch =
        Scratch::reopen(file, sealing, &state, entropy).map_err(|e| format!("scratch: {e}"))?;
    let tier =
        Arc::new(TieredBlob::write_through(scratch, ram_cap).map_err(|e| format!("tier: {e}"))?);
    let store = Store::<F>::open(Box::new(tier.clone()), &cp.layout())
        .map_err(|e| format!("store: {e}"))?;
    Ok((cp, tier, store))
}

/// The checkpoint sink.
///
/// At a checkpoint it writes the dirty chunks of the tier down, settles the
/// sealed blob and flushes the storage. It then takes the sealed state for
/// exactly the columns of the record, and writes that state and the record
/// into the journal.
pub(crate) struct Sink<'a> {
    pub tier: &'a Tier,
    pub journal: &'a mut CheckpointJournal<FileBlob>,
    /// The record's arrival, for a rig that kills the process at a phase.
    pub on_record: Option<&'a mut (dyn FnMut(Phase, u32) + Send)>,
}

impl CheckpointSink for Sink<'_> {
    fn checkpoint(
        &mut self,
        phase: Phase,
        step: u32,
        record: &[u8],
        layout: &[ColumnLayout],
    ) -> io::Result<()> {
        let live: Vec<(u64, u64)> = layout
            .iter()
            .map(|l| (l.off, l.len as u64 * pnp_store::FIELD_BYTES))
            .collect();
        // The record vouches for `live` and nothing else: only
        // the dirty units under those ranges go down before it, then the
        // device's own flush (open and pending sealed chunks, one fsync).
        // The whole tier per record was +14 % at k=18 and +43 % at k=20;
        // same rule as `pnp-tx/src/resume.rs`.
        self.tier.flush_tier_for(&live)?;
        self.tier.inner().flush()?;
        let state = self.tier.inner().state_for(&live)?;
        let mut env = state.encode();
        env.extend_from_slice(record);
        self.journal.write(&env)?;
        if let Some(f) = self.on_record.as_mut() {
            f(phase, step);
        }
        Ok(())
    }
}

/// Runs one resumable proof: opens or resumes the set under `sealing`, and
/// proves under the session.
///
/// On success or on a refusal the set is left as the calling code asked.
/// Returns the store and the tier, for the counters of the calling code,
/// and the result of the prover. A record that the prover refuses with
/// `Error::Resume` is discarded, and the proof runs fresh, once.
#[allow(clippy::too_many_arguments)]
// Spelled out where it is used; an alias would only rename it.
#[allow(clippy::type_complexity)]
pub(crate) fn prove<C>(
    r: &Resumable,
    sealing: &Sealing,
    ram_cap: u64,
    seed: [u8; 32],
    witness_digest: [u8; 32],
    srs: &pnp_keygen::v1::SrsSource,
    head: &KeyHead,
    index: &Store<F>,
    budget: &Budget,
    circuit: &C,
    instances: &[&[F]],
    transcript: &mut midnight_proofs_v1::transcript::CircuitTranscript<blake2b_simd::State>,
    rng: &mut ChaCha20Rng,
    journal_line: &dyn Fn(&str, &str),
) -> Result<(Store<F>, Arc<Tier>, Result<(), pnp_prover::Error>), i32>
where
    C: midnight_proofs_v1::plonk::Circuit<F>,
{
    let mut attempt = 0;
    loop {
        attempt += 1;
        let opened = open_scratch(r, sealing, ram_cap, &witness_digest).map_err(|e| {
            journal_line(
                "error",
                &format!(
                    r#""where":"resume_open","what":"{}""#,
                    e.to_string().replace('"', "'")
                ),
            );
            PNP_ERR_IO
        })?;
        let Opened {
            record,
            discarded,
            tier,
            store,
            mut journal,
        } = opened;
        if let Some(why) = discarded {
            journal_line(
                "resume_discarded",
                &format!(r#""why":"{}""#, why.replace('"', "'")),
            );
        }
        let resumed_from = record.as_ref().map(|cp| (cp.phase, cp.step));
        if let Some((p, s)) = resumed_from {
            journal_line(
                "resume",
                &format!(
                    r#""phase":"{}","phase_id":{},"step":{}"#,
                    p.name(),
                    p.id(),
                    s
                ),
            );
        }
        let result = {
            let mut sink = Sink {
                tier: &tier,
                journal: &mut journal,
                on_record: None,
            };
            let mut session = Session::new(&mut sink, seed, r.digest, witness_digest);
            if let Some(cp) = record {
                session = session.resuming(cp);
            }
            let result = pnp_prover::v1::prove_paged_resumable(
                srs,
                head,
                index,
                &store,
                budget,
                circuit,
                1,
                instances,
                transcript,
                rng,
                &mut session,
            );
            *r.report.lock().expect("pnp-ffi: resume report lock") = Report {
                resumed_from: session.stats.resumed_from,
                checkpoints: session.stats.checkpoints,
            };
            result
        };
        match result {
            // A resumed attempt the store refused (a set the files no longer
            // bear out): the set goes and the proof runs fresh, once — a
            // stuck set must never be a stuck application.
            Err(pnp_prover::Error::Store(e)) if attempt == 1 && resumed_from.is_some() => {
                journal_line(
                    "resume_failed",
                    &format!(r#""what":"{}""#, e.to_string().replace('"', "'")),
                );
                let _ = journal.clear();
                drop(store);
                drop(tier);
                *transcript = midnight_proofs_v1::transcript::CircuitTranscript::<
                    blake2b_simd::State,
                >::init();
                *rng = <ChaCha20Rng as rand_chacha::rand_core::SeedableRng>::from_seed(seed);
                continue;
            }
            Err(pnp_prover::Error::Resume(e)) if attempt == 1 => {
                journal_line(
                    "resume_refused",
                    &format!(r#""what":"{}""#, e.to_string().replace('"', "'")),
                );
                let _ = journal.clear();
                drop(store);
                drop(tier);
                *transcript = midnight_proofs_v1::transcript::CircuitTranscript::<
                    blake2b_simd::State,
                >::init();
                *rng = <ChaCha20Rng as rand_chacha::rand_core::SeedableRng>::from_seed(seed);
                continue;
            }
            other => {
                if other.is_ok() {
                    let _ = journal.clear();
                }
                return Ok((store, tier, other));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The C ABI

/// Sets the 32-byte session key of a context, before its first proof.
///
/// The key is the application's, or the keystore copy of a resumable
/// context. From then on every scratch of a paged context is sealed under
/// it. A resident context has no scratch to seal, but the call succeeds on
/// it: the context keeps the key, and nothing is sealed under it. Returns
/// `PNP_ERR_FORMAT` for a plain context.
///
/// # Safety
/// `key` points to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn pnp_context_set_session_key(handle: u64, key: *const u8) -> i32 {
    if key.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    let bytes: [u8; 32] = std::slice::from_raw_parts(key, 32)
        .try_into()
        .expect("32 bytes");
    crate::runtime::boundary(|| {
        let r = crate::runtime::lock()?;
        let c = r
            .context
            .as_ref()
            .filter(|c| c.handle == handle)
            .ok_or(PNP_ERR_HANDLE)?;
        c.sealing().ok_or(PNP_ERR_HANDLE)?.set_key(bytes)?;
        Ok(PNP_OK)
    })
}

/// Reads the session key of a context into `out` (32 bytes).
///
/// If the application set no key, one is drawn from the OS CSPRNG and kept
/// for the proofs of the context. The application of a resumable context
/// puts the key in the platform keystore before the proof, and deletes it
/// when the context is released. The call succeeds on a resident context
/// too, which keeps the key and seals nothing under it. Returns
/// `PNP_ERR_FORMAT` for a plain context.
///
/// # Safety
/// `out` points to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn pnp_context_session_key(handle: u64, out: *mut u8) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    crate::runtime::boundary(|| {
        let r = crate::runtime::lock()?;
        let c = r
            .context
            .as_ref()
            .filter(|c| c.handle == handle)
            .ok_or(PNP_ERR_HANDLE)?;
        let key = c.sealing().ok_or(PNP_ERR_HANDLE)?.key()?;
        std::ptr::copy_nonoverlapping(key.as_ptr(), out, 32);
        Ok(PNP_OK)
    })
}

/// Reports whether a record of a killed proof of the artefact of this
/// context is waiting in its scratch directory: 1, 0 or an error code.
///
/// The journal is read under the session key, or in the clear for a plain
/// context. A record that another key wrote reads as 0.
#[no_mangle]
pub extern "C" fn pnp_context_has_checkpoint(handle: u64) -> i32 {
    crate::runtime::boundary(|| {
        let r = crate::runtime::lock()?;
        let c = r
            .context
            .as_ref()
            .filter(|c| c.handle == handle)
            .ok_or(PNP_ERR_HANDLE)?;
        let res = c.resumable().ok_or(PNP_ERR_HANDLE)?;
        let sealing = c.sealing().ok_or(PNP_ERR_HANDLE)?.session()?;
        let path = res.journal_path();
        if !path.is_file() {
            return Ok(0);
        }
        let journal = CheckpointJournal::open_with_key(
            FileBlob::from_file(open_rw(&path, false).map_err(|_| PNP_ERR_IO)?)
                .map_err(|_| PNP_ERR_IO)?,
            sealing.key().map(|k| k.as_bytes()),
            entropy,
        )
        .map_err(|_| PNP_ERR_IO)?;
        Ok(journal.read_latest().map_err(|_| PNP_ERR_IO)?.is_some() as i32)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_refuses_a_second_context_on_the_same_set() {
        let dir = std::env::temp_dir().join(format!("pnp-ffi-resume-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let digest = [7u8; 32];
        let first = Resumable::open(&dir, &digest).expect("the first context");
        // Another descriptor on the same file in the same process: flock
        // locks are per open-file description, so this is a second holder.
        assert_eq!(Resumable::open(&dir, &digest).err(), Some(PNP_ERR_BUSY));
        // Another artefact's set is not in the way.
        assert!(Resumable::open(&dir, &[8u8; 32]).is_ok());
        drop(first);
        assert!(
            Resumable::open(&dir, &digest).is_ok(),
            "released: the set can be taken again"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_released_set_leaves_no_files() {
        let dir = std::env::temp_dir().join(format!("pnp-ffi-resume-drop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let digest = [9u8; 32];
        let r = Resumable::open(&dir, &digest).unwrap();
        std::fs::write(r.scratch_path(), b"ciphertext").unwrap();
        std::fs::write(r.journal_path(), b"ciphertext").unwrap();
        drop(r);
        assert!(!Resumable::path_of(&dir, &digest, "scratch").exists());
        assert!(!Resumable::path_of(&dir, &digest, "journal").exists());
        assert!(!Resumable::path_of(&dir, &digest, "lock").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_witness_digest_is_keyed() {
        let a = witness_digest(Some(&[1u8; 32]), b"witness");
        let b = witness_digest(Some(&[2u8; 32]), b"witness");
        assert_ne!(a, b, "the same witness under two keys digests differently");
        assert_eq!(a, witness_digest(Some(&[1u8; 32]), b"witness"));
        let plain = witness_digest(None, b"witness");
        assert_ne!(plain, a);
        assert_eq!(
            plain,
            witness_digest(None, b"witness"),
            "a plain set's digest is unkeyed and stable"
        );
    }

    #[test]
    fn a_plain_set_round_trips_its_journal_in_the_clear_and_refuses_a_sealed_one() {
        use pnp_store::MemBlob;
        // The plain policy: a record readable without a key, and a sealed
        // state in it refused by name.
        let blob = Arc::new(MemBlob::new());
        let mut j = CheckpointJournal::open_with_key(blob.clone(), None, entropy).unwrap();
        assert!(!j.is_sealed());
        let mut env = SealedState::plain().encode();
        env.extend_from_slice(b"record");
        j.write(&env).unwrap();
        let back = CheckpointJournal::open_with_key(blob, None, entropy)
            .unwrap()
            .read_latest()
            .unwrap()
            .unwrap();
        let (state, used) = SealedState::decode(&back).unwrap();
        assert!(state.is_plain() && &back[used..] == b"record");
        // A sealed state under the plain policy does not reopen.
        let sealed = Scratch::open(
            MemBlob::new(),
            &Sealing::Key(pnp_store::SealKey::new([5u8; 32])),
            entropy,
        )
        .unwrap();
        sealed.write_at(0, &[1u8; 32]).unwrap();
        sealed.flush().unwrap();
        let state = sealed.state_for(&[(0, 32)]).unwrap();
        assert!(Scratch::reopen(MemBlob::new(), &Sealing::Plain, &state, entropy).is_err());
    }
}
