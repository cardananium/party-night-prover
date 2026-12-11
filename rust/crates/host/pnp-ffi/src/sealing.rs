//! The sealing policy of a context. The application chooses how the scratch
//! is sealed: sealed by default, sealed under the application's key when it
//! gives one, and plain only when it asks for that.
//!
//! Every paged context carries one [`ContextSealing`]. It records whether
//! the scratch is plain (`PNP_CONTEXT_FLAG_PLAIN_SCRATCH`), and it holds the
//! 32-byte key. The application sets the key through
//! `pnp_context_set_session_key`, or the context draws it at the first
//! `pnp_context_session_key` or resumable proof. The two [`Sealing`] values
//! that the proofs use come from it:
//!
//! * [`scratch`](ContextSealing::scratch) is the policy of the scratch file
//!   of one proof: `Plain` under the flag, `Key` when a key is held, else
//!   `Fresh` (a key per proof, forgotten with the proof).
//! * [`session`](ContextSealing::session) is the policy of a resumable set:
//!   `Plain` under the flag, else `Key` with the key of the context. The key
//!   is drawn at that moment if the application set none, so that the set a
//!   later process reopens has a key the application could have stored.
//!
//! The key is held here and nowhere else in the FFI, and it is wiped when
//! the context drops. A plain context has no key. Setting or reading one is
//! `PNP_ERR_FORMAT`, because the two requests contradict each other.

use std::sync::Mutex;

use pnp_store::{SealKey, Sealing};
use zeroize::Zeroize;

use crate::{PNP_ERR_FORMAT, PNP_ERR_RANDOM};

/// Bit 2 of `PnpContextConfig.reserved`: the scratch is plain.
pub const FLAG_PLAIN_SCRATCH: u32 = 4;

/// A paged context's policy and key.
pub(crate) struct ContextSealing {
    plain: bool,
    key: Mutex<Option<[u8; 32]>>,
}

impl ContextSealing {
    pub(crate) fn new(plain: bool) -> Self {
        ContextSealing {
            plain,
            key: Mutex::new(None),
        }
    }

    /// Whether the storage holds the rows in the clear.
    pub(crate) fn is_plain(&self) -> bool {
        self.plain
    }

    /// Whether the host set, or the context drew, a key.
    #[cfg(test)]
    pub(crate) fn has_key(&self) -> bool {
        self.key
            .lock()
            .expect("pnp-ffi: session key lock")
            .is_some()
    }

    /// Sets the application's key. It replaces a key drawn or set before.
    pub(crate) fn set_key(&self, key: [u8; 32]) -> Result<(), i32> {
        if self.plain {
            return Err(PNP_ERR_FORMAT);
        }
        let mut k = self.key.lock().expect("pnp-ffi: session key lock");
        if let Some(old) = k.as_mut() {
            old.zeroize();
        }
        *k = Some(key);
        Ok(())
    }

    /// The key. It is drawn from the OS CSPRNG and kept if the application
    /// set none.
    pub(crate) fn key(&self) -> Result<[u8; 32], i32> {
        if self.plain {
            return Err(PNP_ERR_FORMAT);
        }
        let mut k = self.key.lock().expect("pnp-ffi: session key lock");
        if let Some(key) = *k {
            return Ok(key);
        }
        let mut fresh = [0u8; 32];
        crate::resume::entropy(&mut fresh).map_err(|_| PNP_ERR_RANDOM)?;
        *k = Some(fresh);
        Ok(fresh)
    }

    /// The policy of the scratch file of one proof.
    pub(crate) fn scratch(&self) -> Sealing {
        if self.plain {
            return Sealing::Plain;
        }
        match *self.key.lock().expect("pnp-ffi: session key lock") {
            Some(k) => Sealing::Key(SealKey::new(k)),
            None => Sealing::Fresh,
        }
    }

    /// The policy of a resumable set. It is never `Fresh`, because a set
    /// must be reopenable under a key the application can hold.
    pub(crate) fn session(&self) -> Result<Sealing, i32> {
        if self.plain {
            return Ok(Sealing::Plain);
        }
        Ok(Sealing::Key(SealKey::new(self.key()?)))
    }
}

impl Drop for ContextSealing {
    fn drop(&mut self) {
        if let Ok(mut k) = self.key.lock() {
            if let Some(key) = k.as_mut() {
                key.zeroize();
            }
            *k = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_a_fresh_key_per_proof_and_a_kept_key_for_a_session() {
        let s = ContextSealing::new(false);
        assert!(!s.is_plain() && !s.has_key());
        assert_eq!(
            s.scratch(),
            Sealing::Fresh,
            "by default no key is held: one per proof"
        );
        let session = s.session().unwrap();
        assert!(s.has_key(), "a session draws and keeps one");
        assert_eq!(session, Sealing::Key(SealKey::new(s.key().unwrap())));
        assert_eq!(
            s.scratch(),
            session,
            "once drawn, every scratch of the context seals under it"
        );
    }

    #[test]
    fn the_host_key_wins_and_a_plain_context_has_none() {
        let s = ContextSealing::new(false);
        s.set_key([3u8; 32]).unwrap();
        assert_eq!(s.key().unwrap(), [3u8; 32]);
        assert_eq!(s.scratch(), Sealing::Key(SealKey::new([3u8; 32])));
        s.set_key([4u8; 32]).unwrap();
        assert_eq!(s.key().unwrap(), [4u8; 32], "replaced");

        let p = ContextSealing::new(true);
        assert!(p.is_plain());
        assert_eq!(p.scratch(), Sealing::Plain);
        assert_eq!(p.session().unwrap(), Sealing::Plain);
        assert_eq!(p.set_key([1u8; 32]).err(), Some(PNP_ERR_FORMAT));
        assert_eq!(p.key().err(), Some(PNP_ERR_FORMAT));
        assert!(!p.has_key());
    }
}
