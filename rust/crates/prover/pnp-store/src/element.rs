//! What a column holds.
//!
//! An element is fixed-size and encodes itself with the curve's own raw form:
//! `SerdeObject::write_raw` / `from_raw_bytes_unchecked`, which for `Fq` is
//! the four Montgomery limbs little-endian — no conversion, and
//! `decode(encode(x)) == x` bit for bit because nothing is normalised on the
//! way. The store is scratch, not a wire format: bytes written by one build
//! are read back by the same build.
//!
//! For `Fq` that raw form is also the element's memory (`repr(transparent)`
//! over blst's `repr(C)` `[u64; 4]`, little-endian limbs on every target the
//! prover runs on), so a slice of elements *is* its encoding:
//! [`Element::as_raw_bytes`] lends it and the store reads and writes the
//! slice itself instead of staging every byte through a buffer and an
//! element loop (at k=22 in Chrome the stage copied 124 GiB a proof, a third of
//! the numerator's window loop outside the I/O calls). The one `unsafe` in this
//! crate is that view; it is taken only after [`memory_is_raw`] has compared
//! `encode` with the memory bytes of sample elements once per process, and
//! never for a type whose raw form is a conversion (`G1Affine`).

/// An element the store can hold.
///
/// # `zero`
///
/// What an unwritten row reads as (`Store::create` fills lazily). It is a
/// method and not "decode all-zero bytes" because the group's raw form does
/// not encode the identity as zeros — blst refuses `(0, 0)` as a point — and
/// the store must not rely on an accident of one encoding.
pub trait Element: Copy + Send + Sync + 'static {
    /// Encoded size, fixed.
    const BYTES: usize;
    /// Encode into `out`, which is exactly `BYTES` long.
    fn encode(&self, out: &mut [u8]);
    /// Decode from `from`, which is exactly `BYTES` long.
    fn decode(from: &[u8]) -> Self;
    /// The value of a row that was never written.
    fn zero() -> Self;
    /// The elements' encoding **as their memory**, for a type whose `encode`
    /// is a copy of its in-memory bytes (`Fq`): the store then reads and
    /// writes the slice itself, no stage in between. `None` — the default,
    /// and what a type whose raw form is a conversion says — keeps the
    /// staged path; the bytes on the blob are the same either way.
    fn as_raw_bytes(xs: &[Self]) -> Option<&[u8]> {
        let _ = xs;
        None
    }
    /// [`Element::as_raw_bytes`], mutable: what a read fills. A read that
    /// fails midway leaves the slice partly overwritten (the staged path
    /// left it as it was); the store's caller treats either as a failed
    /// proof.
    fn as_raw_bytes_mut(xs: &mut [Self]) -> Option<&mut [u8]> {
        let _ = xs;
        None
    }
}

/// Whether `F`'s memory is its raw form: `size_of::<F>() == BYTES` and
/// `encode` of a handful of elements with non-trivial limbs — one, minus
/// one, a constant and its square — equals their bytes in memory. Decided
/// once per process per type (`ONCE`); `false` keeps the staged path.
#[allow(unsafe_code)]
pub fn memory_is_raw<F: Element + ff::PrimeField>(once: &std::sync::OnceLock<bool>) -> bool {
    *once.get_or_init(|| {
        if std::mem::size_of::<F>() != F::BYTES {
            return false;
        }
        let c = F::from(0x0123_4567_89ab_cdefu64);
        let samples = [F::ONE, -F::ONE, c, c.square(), F::ZERO];
        samples.iter().all(|x| {
            let mut enc = vec![0u8; F::BYTES];
            x.encode(&mut enc);
            // SAFETY: a byte view of one initialised `F`, `size_of::<F>()` bytes long, read only.
            let mem = unsafe {
                std::slice::from_raw_parts(x as *const F as *const u8, std::mem::size_of::<F>())
            };
            enc == mem
        })
    })
}

/// Each line's verdict, once per process.
static RAW_V2: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static RAW_V1: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// A slice's bytes. SAFETY for the caller: [`memory_is_raw`] holds for `F`,
/// so the bytes are the elements' encoding.
#[allow(unsafe_code)]
unsafe fn bytes_of<F>(xs: &[F]) -> &[u8] {
    std::slice::from_raw_parts(xs.as_ptr() as *const u8, std::mem::size_of_val(xs))
}

/// [`bytes_of`], mutable. SAFETY for the caller: [`memory_is_raw`] holds for
/// `F`, whose `decode` takes every byte pattern, so any bytes a blob fills
/// in make elements the staged path would have made too.
#[allow(unsafe_code)]
unsafe fn bytes_of_mut<F>(xs: &mut [F]) -> &mut [u8] {
    std::slice::from_raw_parts_mut(xs.as_mut_ptr() as *mut u8, std::mem::size_of_val(xs))
}

/// `write_raw` into a fixed slice: the trait writes through `io::Write`, and a
/// `&mut [u8]` is one, so the bytes land without a `Vec` in between.
fn write_raw_into<T: midnight_curves::serde_traits::SerdeObject>(x: &T, out: &mut [u8]) {
    let mut cursor: &mut [u8] = out;
    x.write_raw(&mut cursor)
        .expect("pnp-store: raw form is BYTES long");
    debug_assert!(cursor.is_empty(), "pnp-store: raw form shorter than BYTES");
}

fn write_raw_into_v1<T: midnight_curves_v1::serde_traits::SerdeObject>(x: &T, out: &mut [u8]) {
    let mut cursor: &mut [u8] = out;
    x.write_raw(&mut cursor)
        .expect("pnp-store: raw form is BYTES long");
    debug_assert!(cursor.is_empty(), "pnp-store: raw form shorter than BYTES");
}

// The 0.8 line.

impl Element for midnight_curves::Fq {
    const BYTES: usize = 32;
    fn encode(&self, out: &mut [u8]) {
        write_raw_into(self, out)
    }
    fn decode(from: &[u8]) -> Self {
        <Self as midnight_curves::serde_traits::SerdeObject>::from_raw_bytes_unchecked(from)
    }
    fn zero() -> Self {
        <Self as ff::Field>::ZERO
    }
    #[allow(unsafe_code)]
    fn as_raw_bytes(xs: &[Self]) -> Option<&[u8]> {
        // SAFETY: `memory_is_raw` — the memory is the encoding.
        memory_is_raw::<Self>(&RAW_V2).then(|| unsafe { bytes_of(xs) })
    }
    #[allow(unsafe_code)]
    fn as_raw_bytes_mut(xs: &mut [Self]) -> Option<&mut [u8]> {
        // SAFETY: `memory_is_raw`, and `decode` takes every byte pattern.
        memory_is_raw::<Self>(&RAW_V2).then(|| unsafe { bytes_of_mut(xs) })
    }
}

/// Uncompressed affine, 96 bytes, as the SRS file holds them. Decoding is
/// `blst_p1_deserialize` — a conversion, unlike `Fq`'s, and a curve check the
/// identity passes through its infinity flag.
impl Element for midnight_curves::G1Affine {
    const BYTES: usize = 96;
    fn encode(&self, out: &mut [u8]) {
        write_raw_into(self, out)
    }
    fn decode(from: &[u8]) -> Self {
        <Self as midnight_curves::serde_traits::SerdeObject>::from_raw_bytes_unchecked(from)
    }
    fn zero() -> Self {
        <Self as group::prime::PrimeCurveAffine>::identity()
    }
}

// The 0.7 line.

impl Element for midnight_curves_v1::Fq {
    const BYTES: usize = 32;
    fn encode(&self, out: &mut [u8]) {
        write_raw_into_v1(self, out)
    }
    fn decode(from: &[u8]) -> Self {
        <Self as midnight_curves_v1::serde_traits::SerdeObject>::from_raw_bytes_unchecked(from)
    }
    fn zero() -> Self {
        <Self as ff::Field>::ZERO
    }
    #[allow(unsafe_code)]
    fn as_raw_bytes(xs: &[Self]) -> Option<&[u8]> {
        // SAFETY: `memory_is_raw` — the memory is the encoding.
        memory_is_raw::<Self>(&RAW_V1).then(|| unsafe { bytes_of(xs) })
    }
    #[allow(unsafe_code)]
    fn as_raw_bytes_mut(xs: &mut [Self]) -> Option<&mut [u8]> {
        // SAFETY: `memory_is_raw`, and `decode` takes every byte pattern.
        memory_is_raw::<Self>(&RAW_V1).then(|| unsafe { bytes_of_mut(xs) })
    }
}

impl Element for midnight_curves_v1::G1Affine {
    const BYTES: usize = 96;
    fn encode(&self, out: &mut [u8]) {
        write_raw_into_v1(self, out)
    }
    fn decode(from: &[u8]) -> Self {
        <Self as midnight_curves_v1::serde_traits::SerdeObject>::from_raw_bytes_unchecked(from)
    }
    fn zero() -> Self {
        <Self as group::prime::PrimeCurveAffine>::identity()
    }
}

/// Bytes as elements: what a test of the store itself uses when the field is
/// beside the point, and what a host uses to page raw payloads.
impl Element for u8 {
    const BYTES: usize = 1;
    fn encode(&self, out: &mut [u8]) {
        out[0] = *self;
    }
    fn decode(from: &[u8]) -> Self {
        from[0]
    }
    fn zero() -> Self {
        0
    }
}

impl Element for u64 {
    const BYTES: usize = 8;
    fn encode(&self, out: &mut [u8]) {
        out.copy_from_slice(&self.to_le_bytes());
    }
    fn decode(from: &[u8]) -> Self {
        u64::from_le_bytes(from.try_into().expect("pnp-store: u64 is 8 bytes"))
    }
    fn zero() -> Self {
        0
    }
}
