//! Installs the key index beside the artefact.
//!
//! The paged install runs right after the fetch. The first proof then reopens
//! the key index in milliseconds and does not install it. An install is quick
//! for the built-in circuits and takes long for a large circuit on a phone.
//!
//! The index is **the** index `pnp_context_prepare` keeps:
//!
//! * the same directory: `pnp-key-index/` beside the `.prover`, or a fallback
//!   when that directory is not writable;
//! * the same names: `<digest>.index` and `<digest>.head`, where the digest
//!   is `pnp_keygen::v1::index_digest` over the artefact;
//! * the same head file, byte for byte: `pnp_keygen::index::KEY_INDEX_MAGIC`,
//!   the digest, `k`, the layout of the store and the four id vectors of the
//!   head. The Lagrange id of a fixed column is `pnp_keygen::index::ABSENT`
//!   where the index holds none.
//!
//! `tests/fetch.rs` pins this: an index installed here is reopened by the FFI
//! (`index_reused = 1`), and the proof through it is the golden.
//!
//! The FFI keeps a separate copy of the format (`write_index_head` and
//! `read_index_head` in `pnp-ffi/src/paged.rs`, `install_index` and
//! `reopen_index` in `context.rs`). The two copies must stay byte-identical.

use std::{
    fs,
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use midnight_proofs_v1::utils::SerdeFormat;
use midnight_serialize::{Deserializable, Tagged};
use midnight_transient_crypto::proofs::ProverKey;
use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
use midnight_zkir::IrSource;
use pnp_keygen::v1::{index_digest_of_file, install_pk, read_head, KeyHead};
use pnp_store::{Budget, ColId, ColumnLayout, FileBlob, Store};

use crate::{cache::hex, Error};

type F = midnight_curves_v1::Fq;

/// The head's magic and format: a head of another format (one written
/// before an index could leave a Lagrange column out) is "not a head file",
/// and [`install`] reinstalls.
const HEAD_MAGIC: &[u8; 8] = pnp_keygen::index::KEY_INDEX_MAGIC;

/// Where an artefact's index lives: `pnp-key-index/` beside the `.prover`.
pub fn index_dir_beside(prover_path: &Path) -> PathBuf {
    prover_path
        .parent()
        .unwrap_or(Path::new("."))
        .join("pnp-key-index")
}

/// `<dir>/<digest hex>.index` and `<dir>/<digest hex>.head`.
pub fn index_paths(dir: &Path, digest: &[u8; 32]) -> (PathBuf, PathBuf) {
    let h = hex(digest);
    (
        dir.join(format!("{h}.index")),
        dir.join(format!("{h}.head")),
    )
}

/// The digest an artefact's index is keyed by: read from the sidecar
/// `pnp_keygen` keeps beside the file against its length and mtime
/// (`<file>.pnp-index-digest`, `pnp_keygen::digest_cache`), streamed over
/// the file and recorded when there is none.
pub fn digest_of(prover_path: &Path) -> Result<[u8; 32], Error> {
    let io = |e: io::Error| Error::Io {
        path: prover_path.display().to_string(),
        source: e,
    };
    index_digest_of_file(prover_path, None).map_err(io)
}

/// What an install or a reopen reports.
#[derive(Clone, Debug)]
pub struct KeyIndex {
    pub prover_path: PathBuf,
    pub digest: [u8; 32],
    pub index_path: PathBuf,
    pub head_path: PathBuf,
    /// `true` when an index an earlier install left was reopened and checked
    /// rather than written.
    pub reused: bool,
    pub k: u32,
    /// The key's `max_bit_len` (the first byte of its payload).
    pub max_bit_len: u8,
    /// Columns in the index (both forms).
    pub columns: usize,
    /// The index file's length.
    pub bytes: u64,
    pub ms: u128,
}

/// Past the framing of a `.prover` file to the key's bytes: the tag, the
/// SCALE length of the gzip blob, then the blob inflated as it is read.
fn open_prover_stream<R: Read>(
    r: &mut R,
) -> Result<flate2::read::GzDecoder<io::Take<&mut R>>, Error> {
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
    // ZKIR2.2 introduces ir-source[v2-generic] while retaining the deployed
    // ir-source[v2] keys. Read the bounded header, not a fixed-length tag.
    for _ in 0..256 {
        let mut byte = [0];
        r.read_exact(&mut byte)
            .map_err(|_| Error::Index("not a midnight prover key (short tag)".into()))?;
        got.push(byte[0]);
        if got.len() > midnight_serialize::GLOBAL_TAG.len() && byte[0] == b':' {
            break;
        }
    }
    if got != current.as_bytes() && got != legacy.as_bytes() {
        return Err(Error::Index(
            "not a midnight prover key (tag mismatch)".into(),
        ));
    }
    let len = <u64 as Deserializable>::deserialize(r, 0)
        .map_err(|e| Error::Index(format!("key length: {e}")))?;
    Ok(flate2::read::GzDecoder::new(r.take(len)))
}

/// The inflated stream's prefix — `[max_bit_len][k]`, then the relation,
/// which must be `ir` byte for byte (compared as it streams, 64 KiB at a
/// time; a second relation is never decoded). Returns `(max_bit_len, k)`;
/// the reader is left at the first byte of the proving key.
fn check_ir_prefix<R: Read>(gz: &mut R, ir: &IrSource) -> Result<(u8, u32), Error> {
    let mut hdr = [0u8; 2];
    gz.read_exact(&mut hdr)
        .map_err(|e| Error::Index(format!("key header: {e}")))?;
    let mut canonical = Vec::new();
    ir.serialize_to_tagged(&mut canonical)
        .map_err(|e| Error::Index(format!("serialise ir: {e}")))?;
    let global = midnight_serialize::GLOBAL_TAG.len();
    let start = canonical[global..]
        .iter()
        .position(|b| *b == b':')
        .map(|n| global + n + 1)
        .ok_or_else(|| Error::Index("invalid canonical IR tag".into()))?;
    let canonical = &canonical[start..];
    let mut buf = vec![0u8; 64 * 1024];
    let mut at = 0;
    while at < canonical.len() {
        let take = buf.len().min(canonical.len() - at);
        gz.read_exact(&mut buf[..take])
            .map_err(|e| Error::Index(format!("key relation: {e}")))?;
        if buf[..take] != canonical[at..at + take] {
            return Err(Error::Index(
                "the relation inside the key is not the IR".into(),
            ));
        }
        at += take;
    }
    Ok((hdr[0], hdr[1] as u32))
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_ids(out: &mut Vec<u8>, ids: &[ColId]) {
    put_raws(out, &ids.iter().map(|c| c.raw()).collect::<Vec<_>>());
}
fn put_raws(out: &mut Vec<u8>, raws: &[u32]) {
    put_u32(out, raws.len() as u32);
    for &r in raws {
        put_u32(out, r);
    }
}

/// The head file, encoded as `pnp-ffi` writes it.
pub fn encode_head(digest: &[u8; 32], k: u32, layout: &[ColumnLayout], head: &KeyHead) -> Vec<u8> {
    let mut out = Vec::with_capacity(4096);
    out.extend_from_slice(HEAD_MAGIC);
    out.extend_from_slice(digest);
    put_u32(&mut out, k);
    put_u32(&mut out, layout.len() as u32);
    for l in layout {
        let (id, off, len, extent) = l.to_raw();
        put_u32(&mut out, id);
        put_u64(&mut out, off);
        put_u64(&mut out, len as u64);
        put_u64(&mut out, extent as u64);
    }
    put_raws(
        &mut out,
        &pnp_keygen::index::raw_lagrange_ids(&head.fixed_lagrange),
    );
    put_ids(&mut out, &head.fixed_coeff);
    put_ids(&mut out, &head.perm_lagrange);
    put_ids(&mut out, &head.perm_coeff);
    // The class forms, when there are any: a count, then each vector.
    if !head.fixed_class.is_empty() || !head.perm_class.is_empty() {
        put_u32(
            &mut out,
            (head.fixed_class.len() + head.perm_class.len()) as u32,
        );
        for ids in head.fixed_class.iter().chain(head.perm_class.iter()) {
            put_ids(&mut out, ids);
        }
    }
    out
}

/// Write the head atomically: `.head.tmp` then rename, so a death
/// mid-install leaves an index without a head (reinstalled next time) and
/// never a head naming a half-written index.
fn write_head(path: &Path, digest: &[u8; 32], store: &Store<F>, head: &KeyHead) -> io::Result<()> {
    let out = encode_head(digest, head.k, &store.layout(), head);
    let tmp = path.with_extension("head.tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&out)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// What a head file holds beside the index.
pub struct HeadFile {
    pub layout: Vec<ColumnLayout>,
    /// `None` where the index holds no Lagrange form of the column.
    pub fixed_lagrange: Vec<Option<ColId>>,
    pub fixed_coeff: Vec<ColId>,
    pub perm_lagrange: Vec<ColId>,
    pub perm_coeff: Vec<ColId>,
    /// The class forms' ids (`Forms::WithClasses`): the fixed columns'
    /// `c` vectors, then the permutation columns'; empty otherwise, and
    /// absent from a head written before them.
    pub class_ids: Vec<Vec<ColId>>,
}

struct Cursor<'a>(&'a [u8]);
impl Cursor<'_> {
    fn bad(what: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("key index head: {what}"),
        )
    }
    fn take(&mut self, n: usize) -> io::Result<&[u8]> {
        if self.0.len() < n {
            return Err(Self::bad("truncated"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    fn raws(&mut self) -> io::Result<Vec<u32>> {
        let n = self.u32()? as usize;
        if n > 1 << 16 {
            return Err(Self::bad("absurd column count"));
        }
        (0..n).map(|_| self.u32()).collect()
    }
    fn ids(&mut self) -> io::Result<Vec<ColId>> {
        Ok(self.raws()?.into_iter().map(ColId::from_raw).collect())
    }
}

/// Decode a head file written for `digest` and `k`; any mismatch is
/// `InvalidData` (the caller reinstalls).
pub fn decode_head(bytes: &[u8], digest: &[u8; 32], k: u32) -> io::Result<HeadFile> {
    let mut c = Cursor(bytes);
    if c.take(8)? != HEAD_MAGIC {
        return Err(Cursor::bad("not a head file"));
    }
    if c.take(32)? != digest {
        return Err(Cursor::bad("another artefact's index"));
    }
    if c.u32()? != k {
        return Err(Cursor::bad("another k"));
    }
    let count = c.u32()? as usize;
    if count > 1 << 16 {
        return Err(Cursor::bad("absurd column count"));
    }
    let mut layout = Vec::with_capacity(count);
    for _ in 0..count {
        let id = c.u32()?;
        let off = c.u64()?;
        let len = usize::try_from(c.u64()?).map_err(|_| Cursor::bad("column length"))?;
        let extent = usize::try_from(c.u64()?).map_err(|_| Cursor::bad("column extent"))?;
        layout.push(ColumnLayout::from_raw(id, off, len, extent));
    }
    let fixed_lagrange = pnp_keygen::index::lagrange_ids_from_raw(&c.raws()?);
    let fixed_coeff = c.ids()?;
    let perm_lagrange = c.ids()?;
    let perm_coeff = c.ids()?;
    let mut class_ids = Vec::new();
    if !c.0.is_empty() {
        let m = c.u32()? as usize;
        if m > 64 {
            return Err(Cursor::bad("absurd class count"));
        }
        for _ in 0..m {
            class_ids.push(c.ids()?);
        }
    }
    if !c.0.is_empty() {
        return Err(Cursor::bad("trailing bytes"));
    }
    Ok(HeadFile {
        layout,
        fixed_lagrange,
        fixed_coeff,
        perm_lagrange,
        perm_coeff,
        class_ids,
    })
}

/// The IR of an artefact, from its `.bzkir` bytes.
pub fn ir_from_bytes(bzkir: &[u8]) -> Result<IrSource, Error> {
    IrSource::load_from_tagged(io::Cursor::new(bzkir)).map_err(|e| Error::Index(format!("ir: {e}")))
}

/// `[max_bit_len][k]` of the key without installing anything.
pub fn key_header(prover_path: &Path) -> Result<(u8, u32), Error> {
    let io = |e: io::Error| Error::Io {
        path: prover_path.display().to_string(),
        source: e,
    };
    let mut r = BufReader::new(fs::File::open(prover_path).map_err(io)?);
    let mut gz = open_prover_stream(&mut r)?;
    let mut hdr = [0u8; 2];
    gz.read_exact(&mut hdr)
        .map_err(|e| Error::Index(format!("key header: {e}")))?;
    Ok((hdr[0], hdr[1] as u32))
}

/// The install's block rows for a resident budget of `budget_bytes` at
/// `k`: `Budget::block_rows` (the largest power of two with `80·B ≤
/// budget/2`, at most `2^k`). 256 MiB — the C ABI's admitted budget for
/// the deployed keys — buys `B = n` up to k=20 and 2^21 above.
pub fn block_rows_for(budget_bytes: u64, k: u32) -> usize {
    Budget {
        resident_bytes: budget_bytes,
        threads: 1,
    }
    .block_rows(1usize << k)
}

/// The default install budget: 256 MiB resident.
pub const DEFAULT_INSTALL_BUDGET: u64 = 256 << 20;

/// Reopens a key index that an earlier install left.
///
/// Three checks must pass: the head names this digest and `k`, the store
/// opens over the layout, and the head rebuilt from the first kilobytes of
/// the artefact checks against the store.
///
/// The result is `Ok(None)` when there is no index. It is `Err` when there is
/// one and it is unusable. The calling code then removes the index and
/// installs it again.
pub fn reopen(
    prover_path: &Path,
    ir: &IrSource,
    index_path: &Path,
    head_path: &Path,
    digest: &[u8; 32],
) -> Result<Option<(KeyHead, Store<F>, u8)>, Error> {
    if !(index_path.is_file() && head_path.is_file()) {
        return Ok(None);
    }
    let bad = |what: String| Error::Index(format!("{}: {what}", index_path.display()));
    let mut bytes = Vec::new();
    fs::File::open(head_path)
        .and_then(|f| f.take(1 << 24).read_to_end(&mut bytes))
        .map_err(|e| bad(format!("read head: {e}")))?;
    let mut file = BufReader::new(fs::File::open(prover_path).map_err(|e| Error::Io {
        path: prover_path.display().to_string(),
        source: e,
    })?);
    let mut gz = open_prover_stream(&mut file)?;
    let (max_bit_len, k) = check_ir_prefix(&mut gz, ir)?;
    let kept = decode_head(&bytes, digest, k).map_err(|e| bad(e.to_string()))?;
    let blob = FileBlob::open(index_path).map_err(|e| bad(format!("open index: {e}")))?;
    let store = Store::<F>::open(Box::new(blob), &kept.layout)
        .map_err(|e| bad(format!("open store: {e}")))?;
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
    // Used now: the sweep of a scratch index directory keeps an index by its last use.
    pnp_keygen::index_sweep::touch(head_path);
    Ok(Some((head, store, max_bit_len)))
}

/// Install the key as an index at `index_path`: the artefact streamed
/// through its framing into `install_pk` at `block` rows, nothing after the
/// last column, the store flushed, then the head written beside it.
pub fn install_at(
    prover_path: &Path,
    ir: &IrSource,
    index_path: &Path,
    head_path: &Path,
    digest: &[u8; 32],
    block: usize,
) -> Result<(KeyHead, Store<F>, u8), Error> {
    let io_at = |p: &Path| {
        let p = p.display().to_string();
        move |e: io::Error| Error::Io {
            path: p.clone(),
            source: e,
        }
    };
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(index_path)
        .map_err(io_at(index_path))?;
    let store = Store::<F>::new(Box::new(
        FileBlob::from_file(file).map_err(io_at(index_path))?,
    ));
    let mut key_file = BufReader::with_capacity(
        1 << 20,
        fs::File::open(prover_path).map_err(io_at(prover_path))?,
    );
    let mut gz = open_prover_stream(&mut key_file)?;
    let (max_bit_len, k) = check_ir_prefix(&mut gz, ir)?;
    let head = install_pk::<_, MidnightCircuit<'static, IrSource>>(
        &mut gz,
        SerdeFormat::RawBytes,
        ir.used_chips(),
        &store,
        block,
    )
    .map_err(|e| Error::Index(format!("install_pk: {e}")))?;
    let mut rest = [0u8; 1];
    if gz
        .read(&mut rest)
        .map_err(|e| Error::Index(format!("key tail: {e}")))?
        != 0
    {
        return Err(Error::Index("bytes after the key".into()));
    }
    drop(gz);
    if head.k != k {
        return Err(Error::Index(format!(
            "the key says k={k} and its columns k={}",
            head.k
        )));
    }
    store.flush().map_err(io_at(index_path))?;
    write_head(head_path, digest, &store, &head).map_err(io_at(head_path))?;
    Ok((head, store, max_bit_len))
}

/// Reopens or installs the key index of `prover_path`, whose relation is
/// `ir`.
///
/// A usable index is reopened. Otherwise the index is installed at `block`
/// rows, and an unusable one (a stale head, a torn index) is removed first.
/// The index goes beside the artefact, or under `fallback_dir/pnp-key-index`
/// when that directory cannot be created. The store is closed on return, and
/// the result is the report.
pub fn install(
    prover_path: &Path,
    ir: &IrSource,
    block: usize,
    fallback_dir: Option<&Path>,
) -> Result<KeyIndex, Error> {
    let t0 = Instant::now();
    let digest = digest_of(prover_path)?;
    let mut dir = index_dir_beside(prover_path);
    if fs::create_dir_all(&dir).is_err() {
        let fb = fallback_dir.ok_or_else(|| {
            Error::Index(format!(
                "{}: not writable and no fallback directory",
                dir.display()
            ))
        })?;
        dir = fb.join("pnp-key-index");
        fs::create_dir_all(&dir).map_err(|e| Error::Io {
            path: dir.display().to_string(),
            source: e,
        })?;
    }
    let (index_path, head_path) = index_paths(&dir, &digest);
    // From the first look at the files to the head's commit, no other
    // prover reopens, installs or discards this index.
    let index_lock = pnp_keygen::index_sweep::lock(&dir, &digest).map_err(|e| Error::Io {
        path: dir.display().to_string(),
        source: e,
    })?;
    let reopened = match reopen(prover_path, ir, &index_path, &head_path, &digest) {
        Ok(r) => r,
        Err(_) => {
            let _ = fs::remove_file(&head_path);
            let _ = fs::remove_file(&index_path);
            None
        }
    };
    let reused = reopened.is_some();
    let (head, store, max_bit_len) = match reopened {
        Some(r) => r,
        None => match install_at(prover_path, ir, &index_path, &head_path, &digest, block) {
            Ok(r) => r,
            Err(e) => {
                let _ = fs::remove_file(&head_path);
                let _ = fs::remove_file(&index_path);
                return Err(e);
            }
        },
    };
    drop(index_lock);
    let bytes = store.reserved();
    let columns = head.columns().len();
    let k = head.k;
    drop(store);
    Ok(KeyIndex {
        prover_path: prover_path.to_path_buf(),
        digest,
        index_path,
        head_path,
        reused,
        k,
        max_bit_len,
        columns,
        bytes,
        ms: t0.elapsed().as_millis(),
    })
}

impl crate::Artefacts {
    /// Installs the key index of a built-in `location` from the cache.
    ///
    /// The `.prover` and the `.bzkir` are verified against their pins first.
    /// Then [`install`] runs at `block_rows_for(budget_bytes, k)` rows.
    /// `budget_bytes` `None` is [`DEFAULT_INSTALL_BUDGET`].
    ///
    /// The fallback directory for an unwritable cache is
    /// `std::env::temp_dir()`. A host whose cache is read-only (a bundle)
    /// passes the paged context's `scratch_dir` to
    /// [`install_key_with`](Self::install_key_with) instead. That is where
    /// `pnp_context_prepare` looks second (`<scratch_dir>/pnp-key-index`).
    pub fn install_key(
        &self,
        location: &str,
        budget_bytes: Option<u64>,
    ) -> Result<KeyIndex, Error> {
        let tmp = std::env::temp_dir();
        self.install_key_with(location, budget_bytes, Some(&tmp))
    }

    /// [`install_key`](Self::install_key) with the fallback directory for
    /// an unwritable cache given (`None`: no fallback, an error instead).
    pub fn install_key_with(
        &self,
        location: &str,
        budget_bytes: Option<u64>,
        fallback_dir: Option<&Path>,
    ) -> Result<KeyIndex, Error> {
        let key = self
            .builtin(location)
            .ok_or_else(|| Error::UnknownLocation(location.to_string()))?;
        let pk_path = self.verified_prover_path(location)?;
        let ir_entry = key.ir();
        let ir_path = self.cache.path(ir_entry);
        let ir_bytes = fs::read(&ir_path).map_err(|e| Error::Io {
            path: ir_path.display().to_string(),
            source: e,
        })?;
        let expected = ir_entry
            .digest()
            .ok_or_else(|| Error::Unpinned(ir_entry.path.clone()))?;
        let actual: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&ir_bytes).into();
        if actual != expected {
            return Err(Error::Mismatch {
                path: ir_entry.path.clone(),
                file: ir_path.display().to_string(),
                expected: hex(&expected),
                actual: hex(&actual),
                bytes: ir_bytes.len() as u64,
            });
        }
        let ir = ir_from_bytes(&ir_bytes)?;
        let (_, k) = key_header(&pk_path)?;
        let block = block_rows_for(budget_bytes.unwrap_or(DEFAULT_INSTALL_BUDGET), k);
        install(&pk_path, &ir, block, fallback_dir)
    }

    /// Installs the key index of every proving location of the manifest, in
    /// manifest order.
    ///
    /// Each one is installed by [`install_key`](Self::install_key).
    /// `budget_bytes` `None` is [`DEFAULT_INSTALL_BUDGET`].
    pub fn install_keys(&self, budget_bytes: Option<u64>) -> Result<Vec<KeyIndex>, Error> {
        self.manifest
            .proving_locations()
            .map(|k| self.install_key(&k.location, budget_bytes))
            .collect()
    }
}
