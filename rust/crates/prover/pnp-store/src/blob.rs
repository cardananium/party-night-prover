//! The byte device under a store.
//!
//! Positional, `&self`, `Send + Sync`: a read carries its offset in the call,
//! so rayon can read from many threads with no cursor and no lock. The store
//! above decides *what* the bytes are; a blob only moves them.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::Mutex;

/// A positional byte device.
///
/// Reads and writes take `&self`; the store is `Sync`, and rayon reads it from
/// many threads natively. On the wasm threads build only the entering instance
/// may touch the host blob, which the prover's streams respect by construction:
/// I/O on the issuing thread, rayon inside the block.
///
/// Semantics every implementation keeps, and the store relies on:
///
/// * `write_at` past the end extends the device, as a file does; an empty
///   write changes nothing, wherever it lands.
/// * `read_at` past the end is `UnexpectedEof`, never short: a read either
///   fills `into` or fails.
/// * Distinct byte ranges may be read and written concurrently. The same
///   range read while it is being written is the caller's race, as it would
///   be on a file.
pub trait Blob: Send + Sync {
    /// Current length in bytes.
    fn len(&self) -> u64;
    /// Truncate or extend to `len`. Extended bytes read as zero.
    fn set_len(&self, len: u64) -> io::Result<()>;
    /// Fill `into` from `off`.
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()>;
    /// Fill each `(off, into)` of `segs` from its offset, in order: what
    /// a `read_at` of each does — the default, and the bytes every blob
    /// returns — in one call, so a blob that pipelines the spans of a
    /// read ([`SealedBlob`](crate::SealedBlob) on the calling thread)
    /// pipelines across the segments too. An error leaves the segments
    /// partly filled, as a failed `read_at` does.
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> io::Result<()> {
        for (off, into) in segs.iter_mut() {
            self.read_at(*off, into)?;
        }
        Ok(())
    }
    /// Write `from` at `off`, extending the device if it ends past the end.
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()>;
    /// Push written bytes to the device. Nothing to do for memory.
    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
    /// What the caller reads next, as `(offset, bytes)` ranges in the order
    /// it will read them: a hint. A blob that reads ahead takes it — a
    /// [`SealedBlob`](crate::SealedBlob) opens exactly those spans on tasks
    /// instead of guessing the next block, a [`FileBlob`] tells the kernel
    /// (`WILLNEED`, or `F_RDADVISE` on Apple when asked) — and any other
    /// ignores it. Never a promise and never an error: a read after a hint
    /// is the same read, bytes for bytes.
    fn advise(&self, ranges: &[(u64, u64)]) {
        let _ = ranges;
    }
    /// The caller is about to read at `off` and has read what precedes it
    /// before: a hint, like [`advise`](Self::advise). A blob over a file
    /// whose kernel reads ahead only for a read that continues the file's
    /// previous one (macOS keeps one such state a file) reads a little of
    /// what precedes `off` and throws it away, so the read at `off`
    /// continues a read; any other ignores it. Never an error, and it
    /// changes no byte anyone reads.
    fn prime(&self, off: u64) {
        let _ = off;
    }
    /// Turn this blob's own primer on or off: `true` from a blob that maps
    /// its offsets onto the device beneath (a
    /// [`SealedBlob`](crate::SealedBlob)) and therefore primes that device
    /// itself, before each of its reads there that does not continue the
    /// previous one; `false`, the default, from one that leaves it to the
    /// caller, who then calls [`prime`](Self::prime) at its own offsets
    /// ([`Store::set_prime`](crate::Store::set_prime)).
    fn set_priming(&self, on: bool) -> bool {
        let _ = on;
        false
    }
    /// Whether a prime can reach a device at all — the blob primes, or
    /// passes a prime down to one that does — so a caller deciding whether
    /// priming pays (the window loop's trial) leaves alone a blob where it
    /// would time nothing. `false`, the default, for a blob whose
    /// [`prime`](Self::prime) does nothing; a wrapper forwards what it wraps.
    fn has_primer(&self) -> bool {
        false
    }
    /// Whether the blob is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// How the bytes moved through this blob split between RAM and the
    /// device beneath it — what a [`TieredBlob`](crate::TieredBlob) keeps
    /// count of so a measurement can show a proof did **no** disk I/O.
    /// `None` for a blob that does not say (a host's own blob); the blobs
    /// of this crate all answer: [`MemBlob`] is all RAM, [`FileBlob`] all
    /// device, a wrapper forwards what it wraps.
    fn io_split(&self) -> Option<IoSplit> {
        None
    }
    /// The unit this blob reads whole: a read whose offset and end are
    /// multiples of it takes the blob's fast path, any other pays a part
    /// of a unit on a slower one — a [`SealedBlob`](crate::SealedBlob)'s
    /// chunk, opened whole on the pool, against a part through its table
    /// on the calling thread. 1, the default, for a blob with no such unit.
    /// A hint for the passes ([`Store::whole_rows`](crate::Store::whole_rows)):
    /// the bytes a read returns are the same either way.
    fn whole_bytes(&self) -> usize {
        1
    }
    /// Whether this blob takes reads from threads other than the one a
    /// pass runs on, several at once — what a window pass asks before it
    /// reads a window's bands side by side on the pool
    /// ([`Store::reads_anywhere`](crate::Store::reads_anywhere)). `false`,
    /// the default, is how every blob was once read and still is on wasm32: a
    /// pass's reads one after another on its own thread. A blob says `true`
    /// when its device takes positional reads from any thread — a file, memory;
    /// a wrapper passes its inner blob's answer on; a
    /// [`SealedBlob`](crate::SealedBlob) bound to its calling thread says
    /// `false`. A hint: the bytes a read returns are the same either way.
    fn any_thread(&self) -> bool {
        false
    }
}

/// Bytes moved per tier: the RAM side and the device side of a blob, read
/// and written, since it was made. What [`Blob::io_split`] reports.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct IoSplit {
    /// Bytes read from the RAM tier.
    pub ram_read: u64,
    /// Bytes written to the RAM tier.
    pub ram_written: u64,
    /// Bytes read from the device (the disk, or whatever sits under the
    /// RAM tier).
    pub disk_read: u64,
    /// Bytes written to the device.
    pub disk_written: u64,
}

impl IoSplit {
    /// `(read, written)` on the device.
    pub const fn disk(&self) -> (u64, u64) {
        (self.disk_read, self.disk_written)
    }

    /// `(read, written)` in RAM.
    pub const fn ram(&self) -> (u64, u64) {
        (self.ram_read, self.ram_written)
    }
}

/// A shared blob is a blob: one file under two stores (the key index and a
/// scratch), or a test that keeps a handle to tamper with what a
/// [`SealedBlob`](crate::SealedBlob) wrote.
impl<B: Blob + ?Sized> Blob for Arc<B> {
    fn len(&self) -> u64 {
        (**self).len()
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        (**self).set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        (**self).read_at(off, into)
    }
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> io::Result<()> {
        (**self).read_segments(segs)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        (**self).write_at(off, from)
    }
    fn flush(&self) -> io::Result<()> {
        (**self).flush()
    }
    fn advise(&self, ranges: &[(u64, u64)]) {
        (**self).advise(ranges)
    }
    fn prime(&self, off: u64) {
        (**self).prime(off)
    }
    fn set_priming(&self, on: bool) -> bool {
        (**self).set_priming(on)
    }
    fn has_primer(&self) -> bool {
        (**self).has_primer()
    }
    fn io_split(&self) -> Option<IoSplit> {
        (**self).io_split()
    }
    fn whole_bytes(&self) -> usize {
        (**self).whole_bytes()
    }
    fn any_thread(&self) -> bool {
        (**self).any_thread()
    }
}

impl<B: Blob + ?Sized> Blob for Box<B> {
    fn len(&self) -> u64 {
        (**self).len()
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        (**self).set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        (**self).read_at(off, into)
    }
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> io::Result<()> {
        (**self).read_segments(segs)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        (**self).write_at(off, from)
    }
    fn flush(&self) -> io::Result<()> {
        (**self).flush()
    }
    fn advise(&self, ranges: &[(u64, u64)]) {
        (**self).advise(ranges)
    }
    fn prime(&self, off: u64) {
        (**self).prime(off)
    }
    fn set_priming(&self, on: bool) -> bool {
        (**self).set_priming(on)
    }
    fn has_primer(&self) -> bool {
        (**self).has_primer()
    }
    fn io_split(&self) -> Option<IoSplit> {
        (**self).io_split()
    }
    fn whole_bytes(&self) -> usize {
        (**self).whole_bytes()
    }
    fn any_thread(&self) -> bool {
        (**self).any_thread()
    }
}

fn eof(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        format!("pnp-store: {what} past the end of the blob"),
    )
}

fn end_of(off: u64, len: usize) -> io::Result<u64> {
    off.checked_add(len as u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pnp-store: offset overflow"))
}

// ------------------------------------------------------------------- memory

/// A `Vec<u8>` behind a mutex: tests, and the small-`k` path where the whole
/// store fits the budget and the prover still runs the one paged code.
///
/// The lock is held only for the copy; nothing here is on a hot path that
/// the file blob is not also on.
#[derive(Default)]
pub struct MemBlob {
    bytes: Mutex<Vec<u8>>,
    read: AtomicU64,
    written: AtomicU64,
}

impl MemBlob {
    /// An empty blob.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Blob for MemBlob {
    fn len(&self) -> u64 {
        self.bytes.lock().expect("pnp-store: blob lock").len() as u64
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        let len = usize::try_from(len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "pnp-store: length exceeds usize",
            )
        })?;
        let mut b = self.bytes.lock().expect("pnp-store: blob lock");
        // An error, not an abort, when the memory is not there: on wasm32 an
        // allocation past the instance's ceiling would be a trap (the key
        // index's copy, `pnpw_key_to_ram`). `try_reserve` grows as `resize`
        // does, so a blob that can grow gets the same capacity.
        if let Some(more) = len.checked_sub(b.len()) {
            b.try_reserve(more).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("pnp-store: {len} bytes in memory"),
                )
            })?;
        }
        b.resize(len, 0);
        Ok(())
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        let end = end_of(off, into.len())?;
        let b = self.bytes.lock().expect("pnp-store: blob lock");
        if end > b.len() as u64 {
            return Err(eof("read"));
        }
        into.copy_from_slice(&b[off as usize..end as usize]);
        self.read.fetch_add(into.len() as u64, Ordering::Relaxed);
        Ok(())
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        if from.is_empty() {
            return Ok(());
        }
        let end = end_of(off, from.len())?;
        let end = usize::try_from(end).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "pnp-store: length exceeds usize",
            )
        })?;
        let mut b = self.bytes.lock().expect("pnp-store: blob lock");
        if end > b.len() {
            b.resize(end, 0);
        }
        b[off as usize..end].copy_from_slice(from);
        self.written.fetch_add(from.len() as u64, Ordering::Relaxed);
        Ok(())
    }
    fn io_split(&self) -> Option<IoSplit> {
        Some(IoSplit {
            ram_read: self.read.load(Ordering::Relaxed),
            ram_written: self.written.load(Ordering::Relaxed),
            disk_read: 0,
            disk_written: 0,
        })
    }
    // Memory: any thread.
    fn any_thread(&self) -> bool {
        true
    }
}

// --------------------------------------------------------------------- file

#[cfg(not(target_arch = "wasm32"))]
pub use file::FileBlob;

#[cfg(not(target_arch = "wasm32"))]
mod file {
    use super::{end_of, Blob, IoSplit};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::num::NonZeroU64;
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// A file as a blob, through `FileExt::read_exact_at` / `write_all_at`.
    ///
    /// # Why the length is a counter and not a `metadata()` call
    ///
    /// [`Blob::len`] is infallible, and the store asks it under its own lock.
    /// This process is the file's only writer, so the length it knows is the
    /// length there is: set at open, raised by `set_len` and by any write that
    /// ends past it.
    ///
    /// # Temp files
    ///
    /// [`FileBlob::temp_in`] creates `pnp-store-<pid>-<seq>-<rand>.scratch`
    /// in the directory the host names and unlinks it on drop — visible while
    /// the proof runs, so the host can account for it, gone afterwards. A
    /// process that dies leaves it behind: the name is the contract, and a
    /// host sweeps `pnp-store-*.scratch` at start to remove orphaned
    /// ciphertext. The file is named so it can be found.
    ///
    /// # The page cache
    ///
    /// On Linux and Android the blob can tell the kernel what it knows
    /// (`posix_fadvise`): `WILLNEED` for the ranges a pass announced
    /// ([`Blob::advise`]), always; and, when the host asks
    /// ([`set_drop_cache`](Self::set_drop_cache)), `DONTNEED` behind every read and write, so a
    /// scratch that is streamed once and is larger than memory does not
    /// fill the page cache that a cgroup or the low-memory killer counts
    /// against the process beside the RAM tier it was budgeted for. Off by
    /// default: a box with RAM to spare re-reads a column from the cache
    /// for free, and a measurement decides which the ladder wants.
    ///
    /// On macOS and iOS the kernel reads ahead for one sequential stream a
    /// file, and a window's bands interleave dozens of them; when the host
    /// asks ([`set_read_advice`](Self::set_read_advice)) the blob asks for the
    /// announced ranges instead (`fcntl(F_RDADVISE)`: it queues a read into
    /// the cache, and the announcing thread pays part of that read in the
    /// call), the same ranges Linux gets `WILLNEED` for. Off by default
    /// until a measurement decides it; there is no `DONTNEED` there.
    /// Elsewhere both are no-ops. Hints, never errors.
    pub struct FileBlob {
        file: File,
        len: AtomicU64,
        writable: bool,
        unlink: Option<PathBuf>,
        read: AtomicU64,
        written: AtomicU64,
        /// `DONTNEED` behind every read and write (the struct doc).
        drop_cache: AtomicBool,
        /// `F_RDADVISE` for the announced ranges on Apple (the struct doc).
        #[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
        read_advice: AtomicBool,
    }

    /// What the blob tells the kernel about a range.
    #[derive(Copy, Clone)]
    enum Hint {
        WillNeed,
        DontNeed,
    }

    impl FileBlob {
        /// A fresh, named temp file in `dir`, unlinked when the blob is dropped.
        pub fn temp_in(dir: impl AsRef<Path>) -> io::Result<Self> {
            use std::sync::atomic::AtomicU32;
            static SEQ: AtomicU32 = AtomicU32::new(0);
            let mut salt = [0u8; 4];
            rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut salt)
                .map_err(|e| io::Error::other(format!("pnp-store: csprng: {e}")))?;
            let path = dir.as_ref().join(format!(
                "pnp-store-{}-{}-{:08x}.scratch",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed),
                u32::from_le_bytes(salt)
            ));
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)?;
            Ok(FileBlob {
                file,
                len: AtomicU64::new(0),
                writable: true,
                unlink: Some(path),
                read: AtomicU64::new(0),
                written: AtomicU64::new(0),
                drop_cache: AtomicBool::new(false),
                read_advice: AtomicBool::new(false),
            })
        }

        /// An existing file, read and write — the key index, a scratch the
        /// host manages itself.
        pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
            let file = OpenOptions::new().read(true).write(true).open(path)?;
            Self::from_file(file)
        }

        /// An existing file, read only — the published SRS, which may sit on a
        /// read-only volume. Writes fail with `PermissionDenied`.
        pub fn open_read_only(path: impl AsRef<Path>) -> io::Result<Self> {
            let file = File::open(path)?;
            let len = file.metadata()?.len();
            Ok(FileBlob {
                file,
                len: AtomicU64::new(len),
                writable: false,
                unlink: None,
                read: AtomicU64::new(0),
                written: AtomicU64::new(0),
                drop_cache: AtomicBool::new(false),
                read_advice: AtomicBool::new(false),
            })
        }

        /// A file the host already opened read/write. Its current length is
        /// the blob's.
        pub fn from_file(file: File) -> io::Result<Self> {
            let len = file.metadata()?.len();
            Ok(FileBlob {
                file,
                len: AtomicU64::new(len),
                writable: true,
                unlink: None,
                read: AtomicU64::new(0),
                written: AtomicU64::new(0),
                drop_cache: AtomicBool::new(false),
                read_advice: AtomicBool::new(false),
            })
        }

        /// The path this blob will unlink on drop, if it made one.
        pub fn path(&self) -> Option<&Path> {
            self.unlink.as_deref()
        }

        /// Drop the page cache behind every read and write of this file
        /// (`POSIX_FADV_DONTNEED`; the struct doc says when a host wants
        /// that). A no-op off Linux and Android.
        pub fn set_drop_cache(&self, on: bool) {
            self.drop_cache.store(on, Ordering::Relaxed);
        }

        /// Whether [`set_drop_cache`](Self::set_drop_cache) is on.
        pub fn drops_cache(&self) -> bool {
            self.drop_cache.load(Ordering::Relaxed)
        }

        /// Ask for every announced range with `F_RDADVISE` (the struct doc
        /// says why). A no-op off macOS and iOS.
        pub fn set_read_advice(&self, on: bool) {
            self.read_advice.store(on, Ordering::Relaxed);
        }

        fn denied() -> io::Error {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pnp-store: blob opened read-only",
            )
        }

        /// Tell the kernel about `[off, off + len)`. A hint: a filesystem
        /// with no opinion is not an error.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        fn hint(&self, off: u64, len: NonZeroU64, hint: Hint) {
            use rustix::fs::{fadvise, Advice};
            let advice = match hint {
                Hint::WillNeed => Advice::WillNeed,
                Hint::DontNeed => Advice::DontNeed,
            };
            let _ = fadvise(&self.file, off, Some(len), advice);
        }

        /// `WILLNEED` as `F_RDADVISE` when the host asked for it (the struct
        /// doc); nothing else.
        #[cfg(target_vendor = "apple")]
        fn hint(&self, off: u64, len: NonZeroU64, hint: Hint) {
            if matches!(hint, Hint::WillNeed) && self.read_advice.load(Ordering::Relaxed) {
                read_advice(&self.file, off, len);
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        fn hint(&self, _off: u64, _len: NonZeroU64, _hint: Hint) {}

        fn drop_behind(&self, off: u64, len: usize) {
            if self.drop_cache.load(Ordering::Relaxed) {
                if let Some(n) = NonZeroU64::new(len as u64) {
                    self.hint(off, n, Hint::DontNeed);
                }
            }
        }
    }

    /// The ranges of an [`advise`](Blob::advise) that reach the kernel, in
    /// order: all but the empty ones and those whose length does not fit a
    /// `usize`.
    fn announced(ranges: &[(u64, u64)]) -> impl Iterator<Item = (u64, NonZeroU64)> + '_ {
        ranges.iter().filter_map(|&(off, bytes)| {
            let len = usize::try_from(bytes).ok()?;
            Some((off, NonZeroU64::new(len as u64)?))
        })
    }

    /// The longest range one `F_RDADVISE` asks for: its count is an `int`.
    #[cfg(any(target_vendor = "apple", test))]
    const READ_ADVICE_MAX: u64 = 1 << 30;

    /// `[off, off + len)` as the `(offset, bytes)` pieces `F_RDADVISE`
    /// takes, in order: [`READ_ADVICE_MAX`] bytes each but the last, none
    /// past the end of the offsets.
    #[cfg(any(target_vendor = "apple", test))]
    fn read_advice_pieces(off: u64, len: NonZeroU64) -> impl Iterator<Item = (u64, u64)> {
        let len = len.get();
        (0..len.div_ceil(READ_ADVICE_MAX)).map_while(move |i| {
            let at = i * READ_ADVICE_MAX;
            Some((off.checked_add(at)?, (len - at).min(READ_ADVICE_MAX)))
        })
    }

    /// `F_RDADVISE` for `[off, off + len)`, piece by piece. A refusal (a
    /// filesystem without it, a range past the end of the file) is ignored,
    /// as `fadvise`'s is.
    #[cfg(target_vendor = "apple")]
    fn read_advice(file: &File, off: u64, len: NonZeroU64) {
        for (at, bytes) in read_advice_pieces(off, len) {
            #[cfg(test)]
            tests::ASKED.with(|asked| asked.borrow_mut().push((at, bytes)));
            let _ = rustix::fs::fcntl_rdadvise(file, at, bytes);
        }
    }

    impl Blob for FileBlob {
        fn len(&self) -> u64 {
            self.len.load(Ordering::Acquire)
        }
        fn set_len(&self, len: u64) -> io::Result<()> {
            if !self.writable {
                return Err(Self::denied());
            }
            self.file.set_len(len)?;
            self.len.store(len, Ordering::Release);
            Ok(())
        }
        fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
            self.file.read_exact_at(into, off)?;
            self.read.fetch_add(into.len() as u64, Ordering::Relaxed);
            self.drop_behind(off, into.len());
            Ok(())
        }
        fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
            if !self.writable {
                return Err(Self::denied());
            }
            if from.is_empty() {
                return Ok(());
            }
            let end = end_of(off, from.len())?;
            self.file.write_all_at(from, off)?;
            self.len.fetch_max(end, Ordering::AcqRel);
            self.written.fetch_add(from.len() as u64, Ordering::Relaxed);
            // Dirty pages are written back first and dropped once clean;
            // the kernel starts that on the hint and owes nothing.
            self.drop_behind(off, from.len());
            Ok(())
        }
        fn flush(&self) -> io::Result<()> {
            self.file.sync_data()
        }
        /// `WILLNEED` for every announced range (the struct doc).
        fn advise(&self, ranges: &[(u64, u64)]) {
            for (off, len) in announced(ranges) {
                self.hint(off, len, Hint::WillNeed);
            }
        }
        fn io_split(&self) -> Option<IoSplit> {
            Some(IoSplit {
                ram_read: 0,
                ram_written: 0,
                disk_read: self.read.load(Ordering::Relaxed),
                disk_written: self.written.load(Ordering::Relaxed),
            })
        }
        /// `pread`: any thread.
        fn any_thread(&self) -> bool {
            true
        }
    }

    impl Drop for FileBlob {
        fn drop(&mut self) {
            if let Some(p) = self.unlink.take() {
                // Best effort: a failed unlink is a leftover the host sweeps.
                let _ = std::fs::remove_file(p);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[cfg(target_vendor = "apple")]
        thread_local! {
            /// The `(offset, bytes)` pieces `read_advice` asked the kernel
            /// for on this thread, in order.
            pub(super) static ASKED: std::cell::RefCell<Vec<(u64, u64)>> = const { std::cell::RefCell::new(Vec::new()) };
        }

        /// Ranges as a pass announces them, and the edges: empty, exactly
        /// one piece, one byte past it, several pieces, and an offset whose
        /// end does not fit the offsets.
        const RANGES: &[(u64, u64)] = &[
            (0, 0),
            (4096, 1 << 20),
            (7, 3),
            (1 << 40, READ_ADVICE_MAX),
            (1 << 33, READ_ADVICE_MAX + 1),
            (5, 5 * READ_ADVICE_MAX + 12_345),
            (12, 0),
            (u64::MAX - 10, 2 * READ_ADVICE_MAX),
        ];

        /// Apple's pieces are the ranges Linux's `fadvise` gets, cut where
        /// an `int` count needs it, and nothing else: in order, end to end.
        #[test]
        fn read_advice_pieces_are_the_announced_ranges() {
            let whole: Vec<(u64, u64)> = announced(RANGES).map(|(o, n)| (o, n.get())).collect();
            assert!(whole.iter().all(|&(_, n)| n > 0));
            assert_eq!(whole.len(), RANGES.iter().filter(|r| r.1 > 0).count());
            for (off, n) in announced(RANGES) {
                let pieces: Vec<(u64, u64)> = read_advice_pieces(off, n).collect();
                assert!(pieces
                    .iter()
                    .all(|&(_, b)| b > 0 && b <= READ_ADVICE_MAX && b <= i32::MAX as u64));
                let mut at = off;
                for &(o, b) in &pieces {
                    assert_eq!(o, at, "pieces of ({off}, {n}) are end to end");
                    at = at.saturating_add(b);
                }
                match off.checked_add(n.get()) {
                    Some(end) => assert_eq!(at, end, "pieces of ({off}, {n}) cover it"),
                    // Past the offsets: the pieces stop where they would wrap.
                    None => assert_eq!(pieces, vec![(off, READ_ADVICE_MAX)]),
                }
            }
            assert_eq!(
                read_advice_pieces(9, NonZeroU64::new(READ_ADVICE_MAX).unwrap()).count(),
                1
            );
            assert_eq!(
                read_advice_pieces(9, NonZeroU64::new(READ_ADVICE_MAX + 1).unwrap())
                    .collect::<Vec<_>>(),
                vec![(9, READ_ADVICE_MAX), (9 + READ_ADVICE_MAX, 1)]
            );
        }

        fn filled(len: usize) -> (FileBlob, Vec<u8>) {
            let blob = FileBlob::temp_in(std::env::temp_dir()).unwrap();
            let bytes: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
                .collect();
            blob.write_at(0, &bytes).unwrap();
            (blob, bytes)
        }

        fn read_back(blob: &FileBlob, len: usize) -> Vec<u8> {
            let mut got = vec![0u8; len];
            blob.read_at(0, &mut got).unwrap();
            got
        }

        /// A hint over any range — inside, past the end, empty, longer
        /// than one piece — changes no byte a read returns, with the read
        /// advice off and on.
        #[test]
        fn advise_changes_no_read() {
            let len = 3 << 20;
            let (blob, bytes) = filled(len);
            for on in [false, true] {
                blob.set_read_advice(on);
                blob.advise(RANGES);
                blob.advise(&[(0, len as u64), (len as u64, 1 << 20), (1 << 20, 4096)]);
                assert_eq!(read_back(&blob, len), bytes);
                let mut tail = vec![0u8; 4096];
                blob.read_at(len as u64 - 4096, &mut tail).unwrap();
                assert_eq!(tail, bytes[len - 4096..]);
            }
        }

        /// What `advise` asks `F_RDADVISE` for: nothing with the switch
        /// off, and with it on exactly the pieces of the ranges Linux's
        /// `fadvise` gets, in order; reads and writes, even with the cache
        /// dropped behind them, ask for nothing.
        #[cfg(target_vendor = "apple")]
        #[test]
        fn advise_asks_for_the_announced_pieces() {
            let take = || ASKED.with(|asked| std::mem::take(&mut *asked.borrow_mut()));
            let len = 1 << 20;
            let (blob, bytes) = filled(len);
            take();
            blob.set_read_advice(false);
            blob.advise(RANGES);
            assert_eq!(take(), vec![], "off: no advice");
            blob.set_read_advice(true);
            blob.advise(RANGES);
            let want: Vec<(u64, u64)> = announced(RANGES)
                .flat_map(|(off, n)| read_advice_pieces(off, n))
                .collect();
            assert!(want.len() > RANGES.len() / 2);
            assert_eq!(take(), want);
            blob.set_drop_cache(true);
            blob.write_at(0, &bytes).unwrap();
            assert_eq!(read_back(&blob, len), bytes);
            assert_eq!(take(), vec![], "DONTNEED is not advice");
        }

        /// Ranges the kernel may refuse the advice for (past the end of
        /// the file): whatever it answers, the blob reads as before.
        #[cfg(target_vendor = "apple")]
        #[test]
        fn refused_read_advice_changes_no_read() {
            let len = 1 << 20;
            let (blob, bytes) = filled(len);
            blob.set_read_advice(true);
            blob.advise(&[(1u64 << 40, 4096), (len as u64, 1 << 20)]);
            assert_eq!(read_back(&blob, len), bytes);
        }
    }
}
