// Included per curve/prover line. No pointer, k-only key, or caller-supplied
// identity is trusted: every request hashes its complete serialized input.

/// Identity of exact source bytes, encoding, curve/prover line and target k.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrsIdentity([u8; 32]);

impl SrsIdentity {
    /// Domain-separated BLAKE2b-256 digest for external lifetime records.
    pub fn digest(self) -> [u8; 32] { self.0 }
}

/// One bounded SRS slot. Clones returned by [`SrsCache::prepare`] share its
/// immutable tables. A different identity is refused while a previous lease
/// remains live, including after [`SrsCache::trim`]. This bounds outstanding
/// SRS residency instead of merely bounding the cache's own strong references.
///
/// `byte_limit` bounds retained table storage (plus Arc bookkeeping), not the
/// caller's serialized bytes or downsize scratch. The source table is checked
/// against the same limit before decoding, so a tiny output cannot smuggle in
/// an arbitrarily large temporary source. Downsize additionally holds at most
/// O(2^target_k) projective/FFT scratch while rebuilding its Lagrange basis.
pub struct SrsCache {
    byte_limit: u64,
    identity: Option<SrsIdentity>,
    retained: Option<std::sync::Arc<Srs>>,
    lease: std::sync::Weak<Srs>,
    hits: u64,
    misses: u64,
}

impl SrsCache {
    /// Create an empty cache with an explicit byte budget; zero disables it.
    pub fn new(byte_limit: u64) -> Self {
        Self { byte_limit, identity: None, retained: None,
            lease: std::sync::Weak::new(), hits: 0, misses: 0 }
    }

    fn bytes_for(k: u32) -> io::Result<u64> {
        if k > F::S || 1usize.checked_shl(k).is_none() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "SRS k exceeds field or address space"));
        }
        let n = 1u64.checked_shl(k).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "SRS size overflow"))?;
        let point_size = if accel::srs_cache_enabled() {
            std::mem::size_of::<G1Affine>()
        } else { std::mem::size_of::<G1Projective>() } as u64;
        n.checked_mul(2 * point_size).and_then(|b| b.checked_add(Self::overhead()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "SRS byte size overflow"))
    }

    fn overhead() -> u64 {
        (std::mem::size_of::<Srs>() + 2 * std::mem::size_of::<usize>()) as u64
    }

    fn actual_bytes(srs: &Srs) -> u64 {
        srs.resident_bytes() + (2 * std::mem::size_of::<usize>()) as u64
    }

    /// Retained decoded table bytes held by the cache itself.
    pub fn retained_bytes(&self) -> u64 {
        self.retained.as_ref().map_or(0, |s| Self::actual_bytes(s))
    }

    /// Decoded storage still live through either the cache or an issued lease.
    pub fn live_bytes(&self) -> u64 {
        self.lease.upgrade().map_or(0, |s| Self::actual_bytes(&s))
    }

    /// Exact identity of the current slot; absent once unused storage is trimmed.
    pub fn identity(&self) -> Option<SrsIdentity> {
        self.lease.upgrade().and(self.identity)
    }

    /// Successful cache hits and materializations, for host diagnostics.
    pub fn counts(&self) -> (u64, u64) { (self.hits, self.misses) }

    /// Release the cache's strong reference. Outstanding prepared contexts keep
    /// their lease and continue to count against this slot until they release it.
    pub fn trim(&mut self) {
        self.retained = None;
        if self.lease.strong_count() == 0 {
            self.identity = None;
            self.lease = std::sync::Weak::new();
        }
    }

    /// Decode and correctly downsize, or reuse an identical live SRS. A cache
    /// hit still hashes all source bytes but does no point decoding or FFT.
    /// Trailing bytes and larger-than-budget sources fail before publication.
    pub fn prepare(&mut self, bytes: &[u8], format: SerdeFormat, target_k: u32) -> io::Result<std::sync::Arc<Srs>> {
        let header: [u8; 4] = bytes.get(..4).and_then(|b| b.try_into().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "SRS header"))?;
        let source_k = u32::from_le_bytes(header);
        if target_k > source_k {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "SRS smaller than target circuit"));
        }
        if Self::bytes_for(source_k)? > self.byte_limit || Self::bytes_for(target_k)? > self.byte_limit {
            return Err(io::Error::new(io::ErrorKind::OutOfMemory, "SRS exceeds cache byte budget"));
        }
        let (point_pair, trailer) = match format {
            SerdeFormat::Processed => (96usize, 196usize),
            SerdeFormat::RawBytes | SerdeFormat::RawBytesUnchecked => (192, 388),
        };
        let expected = (1usize << source_k).checked_mul(point_pair).and_then(|n| n.checked_add(trailer));
        if expected != Some(bytes.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "serialized SRS length mismatch"));
        }
        let encoding = match format {
            SerdeFormat::Processed => 0u8,
            SerdeFormat::RawBytes => 1,
            SerdeFormat::RawBytesUnchecked => 2,
        };
        let mut hash = blake2b_simd::Params::new().hash_length(32).to_state();
        hash.update(b"pnp-downsized-srs-cache-v1\0");
        hash.update(dep::SRS_CACHE_LINE);
        hash.update(&[encoding]);
        hash.update(&target_k.to_le_bytes());
        hash.update(bytes);
        let id = SrsIdentity(hash.finalize().as_bytes().try_into().expect("32 byte digest"));
        if let Some(live) = self.lease.upgrade() {
            if self.identity == Some(id) {
                self.hits = self.hits.saturating_add(1);
                self.retained = Some(live.clone());
                return Ok(live);
            }
        }
        // Count observations can race an external Weak::upgrade. Atomically
        // exclude every surviving/upgrading lease before replacing the slot;
        // after success weak handles cannot resurrect the old tables.
        if let Some(retained) = self.retained.take() {
            match std::sync::Arc::try_unwrap(retained) {
                Ok(old) => drop(old),
                Err(retained) => {
                    self.retained = Some(retained);
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "release previous SRS lease before replacing cache identity"));
                }
            }
        } else if self.lease.upgrade().is_some() {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "release previous SRS lease before replacing cache identity"));
        }
        // No two cached source tables coexist during a miss. A failed decode
        // leaves the cache empty instead of keeping an older source resident.
        self.trim();
        let mut reader = bytes;
        let mut srs = Srs::read(&mut reader, format)?;
        if !reader.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "trailing SRS bytes"));
        }
        srs.downsize(target_k);
        srs.compact();
        srs.g.shrink_to_fit();
        srs.g_lagrange.shrink_to_fit();
        srs.g_affine.shrink_to_fit();
        srs.g_lagrange_affine.shrink_to_fit();
        if Self::actual_bytes(&srs) > self.byte_limit {
            return Err(io::Error::new(io::ErrorKind::OutOfMemory, "decoded SRS capacity exceeds cache budget"));
        }
        let srs = std::sync::Arc::new(srs);
        self.lease = std::sync::Arc::downgrade(&srs);
        self.retained = Some(srs.clone());
        self.identity = Some(id);
        self.misses = self.misses.saturating_add(1);
        Ok(srs)
    }
}
