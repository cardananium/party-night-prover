//! The one thing a browser gives us that a filesystem gives the native layer:
//! a byte range we can write and read back **synchronously**.
//!
//! Why synchronous is not a nicety. A wasm call is a synchronous call. Once the
//! prover is inside `create_proof` there is no `await` available — the stack is
//! wasm frames all the way down, and the JavaScript event loop is not running.
//! An asynchronous store (IndexedDB, `chrome.storage.local`, the OPFS
//! *writable stream*) therefore cannot be reached from inside the computation
//! at all, no matter how the glue is written, unless the whole module is built
//! with JSPI and every call site becomes suspendable.
//!
//! `FileSystemSyncAccessHandle` — OPFS's synchronous access handle, available
//! only inside a Worker — is the only store in the platform that a synchronous
//! wasm frame can call. That single fact decides the design: the spill target
//! is OPFS-in-a-Worker, and everything else in this file exists so the same
//! Rust can be tested against a real file off-browser.
//!
//! [`Blob`] is deliberately tiny and positional (`read_at`/`write_at`) because
//! that is precisely the shape of the sync access handle's
//! `read(buf, {at})` / `write(buf, {at})` / `flush()` / `truncate()`.

use core::fmt;

/// Errors a host store can return. Deliberately few: the caller's only real
/// decisions are "retry", "this host cannot do it", and "the data is gone".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    /// The host rejected the call. `code` is the host's own error number; the
    /// JS side maps `NotAllowedError`, `NoModificationAllowedError` etc. onto
    /// distinct values so a failure is attributable rather than generic.
    Host(i32),
    /// A short read: fewer bytes were available than asked for.
    Short { wanted: usize, got: usize },
    /// The store is not present on this host at all. Returned rather than
    /// papered over, for the same reason `pnp-metrics` returns `None`: a policy
    /// fed a fabricated success is worse than one that knows it is blind.
    Unavailable,
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostError::Host(c) => write!(f, "host store error {c}"),
            HostError::Short { wanted, got } => write!(f, "short read: wanted {wanted}, got {got}"),
            HostError::Unavailable => write!(f, "no durable store on this host"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for HostError {}

pub type Result<T> = core::result::Result<T, HostError>;

/// A random-access byte store with an explicit durability barrier.
///
/// `flush` is the whole contract. Everything in this crate that claims to
/// survive a kill claims it because `flush` returned before the claim was made.
/// What `flush` actually guarantees is a property of the host, not of this
/// trait — see `js/durability.mjs`, which measures it by killing the context.
pub trait Blob {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()>;
    fn write_at(&mut self, off: u64, buf: &[u8]) -> Result<()>;
    /// Push everything written so far to the underlying store and do not
    /// return until it is there.
    fn flush(&mut self) -> Result<()>;
    fn size(&mut self) -> Result<u64>;
    fn truncate(&mut self, len: u64) -> Result<()>;
}

// ---------------------------------------------------------------------------
// wasm32: the OPFS synchronous access handle, reached through raw imports
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod wasm_host {
    use super::{Blob, HostError, Result};

    // No wasm-bindgen: MV3 forbids remote code and the fewer moving parts in
    // the glue, the fewer things a review can object to. These cross the
    // boundary as i32/i64 and linear-memory offsets, exactly like the rest of
    // the existing pnp-wasm harness.
    #[link(wasm_import_module = "pnpw_host")]
    extern "C" {
        /// Returns bytes read, or a negative host error code.
        fn pnpw_blob_read(id: u32, off: u64, ptr: *mut u8, len: u32) -> i32;
        /// Returns bytes written, or a negative host error code.
        fn pnpw_blob_write(id: u32, off: u64, ptr: *const u8, len: u32) -> i32;
        /// 0 on success, negative host error code otherwise.
        fn pnpw_blob_flush(id: u32) -> i32;
        /// Size in bytes, or negative host error code.
        fn pnpw_blob_size(id: u32) -> i64;
        fn pnpw_blob_truncate(id: u32, len: u64) -> i32;
    }

    /// A handle to one OPFS file the host has already opened for us.
    ///
    /// The host owns the open/close lifecycle because
    /// `createSyncAccessHandle()` is itself asynchronous — only the *use* of
    /// the handle is synchronous. So JS opens the handles up front, hands the
    /// module small integer ids, and the module then works entirely
    /// synchronously. This split is forced by the platform and is worth
    /// stating: a proof cannot open its own spill file mid-run.
    pub struct OpfsBlob {
        id: u32,
    }

    impl OpfsBlob {
        /// # Safety contract (enforced by convention, not by the type system)
        /// `id` must be a handle the host has opened and not yet closed.
        pub fn new(id: u32) -> Self {
            OpfsBlob { id }
        }
        pub fn id(&self) -> u32 {
            self.id
        }
    }

    impl Blob for OpfsBlob {
        fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
            let n = unsafe { pnpw_blob_read(self.id, off, buf.as_mut_ptr(), buf.len() as u32) };
            if n < 0 {
                return Err(HostError::Host(n));
            }
            if n as usize != buf.len() {
                return Err(HostError::Short {
                    wanted: buf.len(),
                    got: n as usize,
                });
            }
            Ok(())
        }

        fn write_at(&mut self, off: u64, buf: &[u8]) -> Result<()> {
            let n = unsafe { pnpw_blob_write(self.id, off, buf.as_ptr(), buf.len() as u32) };
            if n < 0 {
                return Err(HostError::Host(n));
            }
            if n as usize != buf.len() {
                return Err(HostError::Short {
                    wanted: buf.len(),
                    got: n as usize,
                });
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<()> {
            let r = unsafe { pnpw_blob_flush(self.id) };
            if r < 0 {
                Err(HostError::Host(r))
            } else {
                Ok(())
            }
        }

        fn size(&mut self) -> Result<u64> {
            let n = unsafe { pnpw_blob_size(self.id) };
            if n < 0 {
                Err(HostError::Host(n as i32))
            } else {
                Ok(n as u64)
            }
        }

        fn truncate(&mut self, len: u64) -> Result<()> {
            let r = unsafe { pnpw_blob_truncate(self.id, len) };
            if r < 0 {
                Err(HostError::Host(r))
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm_host::OpfsBlob;

// ---------------------------------------------------------------------------
// native: a real file, so every test in this crate runs off-browser too
// ---------------------------------------------------------------------------

#[cfg(feature = "std")]
mod file_host {
    use super::{Blob, HostError, Result};
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom, Write};

    /// The same `Blob` over a real file. This is not a simulation of OPFS — it
    /// is the mechanism the native spill layer already uses — but it lets the
    /// journal and the pager be unit-tested without a browser, which is how the
    /// two-bugs-the-real-workload-found problem gets caught early.
    pub struct FileBlob {
        f: File,
    }

    impl FileBlob {
        pub fn create(path: &std::path::Path) -> std::io::Result<Self> {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)?;
            Ok(FileBlob { f })
        }
        pub fn from_file(f: File) -> Self {
            FileBlob { f }
        }
    }

    fn io(e: std::io::Error) -> HostError {
        HostError::Host(e.raw_os_error().unwrap_or(-1))
    }

    impl Blob for FileBlob {
        fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
            self.f.seek(SeekFrom::Start(off)).map_err(io)?;
            let mut got = 0;
            while got < buf.len() {
                match self.f.read(&mut buf[got..]) {
                    Ok(0) => {
                        return Err(HostError::Short {
                            wanted: buf.len(),
                            got,
                        })
                    }
                    Ok(n) => got += n,
                    Err(e) => return Err(io(e)),
                }
            }
            Ok(())
        }
        fn write_at(&mut self, off: u64, buf: &[u8]) -> Result<()> {
            self.f.seek(SeekFrom::Start(off)).map_err(io)?;
            self.f.write_all(buf).map_err(io)
        }
        fn flush(&mut self) -> Result<()> {
            self.f.flush().map_err(io)?;
            self.f.sync_all().map_err(io)
        }
        fn size(&mut self) -> Result<u64> {
            self.f.metadata().map(|m| m.len()).map_err(io)
        }
        fn truncate(&mut self, len: u64) -> Result<()> {
            self.f.set_len(len).map_err(io)
        }
    }

    /// An in-memory `Blob` whose `flush` is a no-op, for tests that want to
    /// assert the *format* rather than the durability.
    #[derive(Default)]
    pub struct MemBlob {
        pub bytes: Vec<u8>,
        pub flushes: usize,
    }

    impl Blob for MemBlob {
        fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
            let off = off as usize;
            let avail = self.bytes.len().saturating_sub(off);
            if avail < buf.len() {
                return Err(HostError::Short {
                    wanted: buf.len(),
                    got: avail,
                });
            }
            buf.copy_from_slice(&self.bytes[off..off + buf.len()]);
            Ok(())
        }
        fn write_at(&mut self, off: u64, buf: &[u8]) -> Result<()> {
            let off = off as usize;
            if self.bytes.len() < off + buf.len() {
                self.bytes.resize(off + buf.len(), 0);
            }
            self.bytes[off..off + buf.len()].copy_from_slice(buf);
            Ok(())
        }
        fn flush(&mut self) -> Result<()> {
            self.flushes += 1;
            Ok(())
        }
        fn size(&mut self) -> Result<u64> {
            Ok(self.bytes.len() as u64)
        }
        fn truncate(&mut self, len: u64) -> Result<()> {
            self.bytes.truncate(len as usize);
            Ok(())
        }
    }
}

#[cfg(feature = "std")]
pub use file_host::{FileBlob, MemBlob};
