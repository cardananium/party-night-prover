//! The streamed installer lands the same key as the resident reader.
//!
//! * `install_pk` on a shipped `.prover` payload, read back through
//!   `KeyHead::to_key`, equals `read_pk` on the same bytes field by field —
//!   every Lagrange column, every coefficient column, every commitment, the
//!   transcript representative — on dust/spend, zswap/output and zswap/spend,
//!   at block sizes `2^8`, `2^10` and `n`, both forms and Lagrange only.
//! * `Deployed::install` streams the file itself (tag, SCALE length, gzip)
//!   and lands the key `prepare` holds resident; `index_digest` is a function
//!   of the artefact.
//! * `KeyHead::from_key` / `to_key` round-trip a resident key on both lines,
//!   and `install_pk` from `write_pk`'s bytes agrees at every power-of-two
//!   block from 1 to `n`.
//! * The installer's peak allocation is a function of the block, not of the
//!   key: measured with a counting allocator on the three deployed keys, and
//!   reported.
//! * A fixed column nothing reads in Lagrange form (`lagrange_readers`: 5,
//!   19 and 19 of the deployed keys' columns, 21 of the proxy's 32) has no
//!   Lagrange column in an index with the coefficient forms — `Both` and
//!   `WithClasses` hold exactly that many columns fewer, `LagrangeOnly` all
//!   of them — and `to_key` derives it back to the byte.
//!
//! Byte identity is the criterion, so every comparison is `==` on the field
//! elements (Montgomery limbs) and the points.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex, MutexGuard,
    },
};

// ---------------------------------------------------------------- allocator

/// Live bytes and their high-water mark, over `System`: what the installer
/// holds, as the allocator sees it — the page cache a `FileBlob` fills is
/// not counted, which is the point of a file.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static HIGH: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc(layout);
        if !p.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            HIGH.fetch_max(live, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        System.dealloc(p, layout)
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let q = System.realloc(p, layout, new_size);
        if !q.is_null() {
            if new_size >= layout.size() {
                let live = LIVE.fetch_add(new_size - layout.size(), Ordering::Relaxed)
                    + (new_size - layout.size());
                HIGH.fetch_max(live, Ordering::Relaxed);
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// The counters are global, so the tests in this binary run one at a time:
/// each takes this before it allocates anything it would rather not share.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Run `f` and return the most bytes it held above what was live at entry.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(Ordering::Relaxed);
    HIGH.store(base, Ordering::Relaxed);
    let out = f();
    (out, HIGH.load(Ordering::Relaxed).saturating_sub(base))
}

fn mib(b: usize) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

// ------------------------------------------------------------ the artefacts

mod shipped {
    use std::{borrow::Cow, io::Read};

    use midnight_serialize::{Deserializable, Serializable};
    use midnight_transient_crypto::proofs::{KeyLocation, ProverKey, Resolver, Zkir};
    use midnight_zkir::IrSource;

    pub const LOCS: [&str; 3] = [
        "midnight/dust/spend",
        "midnight/zswap/output",
        "midnight/zswap/spend",
    ];

    /// Fixed columns only gates read, per key of [`LOCS`], as
    /// `pnp-workload`'s `key_census` example counted them.
    pub const GATES_ONLY: [usize; 3] = [5, 19, 19];

    /// The shipped IR and the proving-key bytes inside a deployed `.prover`
    /// file — `MidnightPK` without its `[max_bit_len][k][IrSource]` prefix —
    /// as `tests/keys.rs` unpacks them. `None` when the artefacts are not
    /// cached and `PNP_ALLOW_NO_ARTEFACTS` is set; a panic when they are not
    /// cached and it is not.
    pub fn key(loc: &'static str) -> Option<(IrSource, u32, Vec<u8>)> {
        let r = pnp_zk_params::CacheResolver::default();
        let Some(m) =
            pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc)))).expect("io")
        else {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                return None;
            }
            panic!("{loc}: not in {}", pnp_zk_params::cache_dir().display());
        };
        let ir: IrSource =
            IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source)).expect("IR");
        let pk_wrapper: ProverKey<IrSource> =
            IrSource::load_prover_key_from_tagged(std::io::Cursor::new(&m.prover_key))
                .expect("prover key");
        let mut framed = Vec::new();
        Serializable::serialize(&pk_wrapper, &mut framed).unwrap();
        let gz = <Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0).unwrap();
        let mut payload = Vec::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_end(&mut payload)
            .expect("gzip");
        let k = payload[1] as u32;
        let mut cursor = &payload[2..];
        let _rel =
            <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();
        Some((ir, k, cursor.to_vec()))
    }
}

// ------------------------------------------------------------- comparisons

/// Every field of two keys, by `==`; the domain by its pinned form, which is
/// what the transcript hashes of it.
macro_rules! assert_keys_equal {
    ($line:path, $what:expr, $a:expr, $b:expr) => {{
        use $line as line;
        let (a, b): (&line::Key, &line::Key) = (&$a, &$b);
        let what: &str = &$what;
        assert_eq!(a.k, b.k, "{what}: k");
        assert_eq!(
            a.domain.pinned_debug(),
            b.domain.pinned_debug(),
            "{what}: domain"
        );
        assert_eq!(
            a.domain.extended_k(),
            b.domain.extended_k(),
            "{what}: extended_k"
        );
        assert!(a.circuit == b.circuit, "{what}: lowered circuit");
        assert_eq!(
            a.transcript_repr, b.transcript_repr,
            "{what}: transcript_repr"
        );
        assert_eq!(
            a.fixed_commitments.len(),
            b.fixed_commitments.len(),
            "{what}: fixed commitment count"
        );
        assert!(
            a.fixed_commitments == b.fixed_commitments,
            "{what}: fixed commitments"
        );
        assert!(
            a.permutation_commitments == b.permutation_commitments,
            "{what}: permutation commitments"
        );
        for (name, x, y) in [
            ("fixed_values", &a.fixed_values, &b.fixed_values),
            ("permutations", &a.permutations, &b.permutations),
            ("fixed_polys", &a.fixed_polys, &b.fixed_polys),
            (
                "permutation_polys",
                &a.permutation_polys,
                &b.permutation_polys,
            ),
        ] {
            assert_eq!(x.len(), y.len(), "{what}: {name} column count");
            for (i, (p, q)) in x.iter().zip(y).enumerate() {
                assert_eq!(p.len(), q.len(), "{what}: {name}[{i}] length");
                if let Some(row) = p.iter().zip(q).position(|(u, v)| u != v) {
                    panic!(
                        "{what}: {name}[{i}] differs at row {row}: {:?} vs {:?}",
                        p[row], q[row]
                    );
                }
            }
        }
    }};
}

// ------------------------------------------------------------------- tests

/// `install_pk` on the shipped payload, read back, equals `read_pk` — at
/// three block sizes, both forms; and Lagrange only at one.
#[test]
// The index is used as a value as well, so the loop stays an index loop.
#[allow(clippy::needless_range_loop)]
fn deployed_install_equals_read_pk_at_every_block_size() {
    let _serial = serial();
    use midnight_proofs_v1::utils::SerdeFormat;
    use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
    use midnight_zkir::IrSource;
    use pnp_keygen::v1::{install_pk, install_pk_as, read_pk, Forms, KeyHead};
    use pnp_store::{MemBlob, Store, COLUMN_ALIGN};

    let format = SerdeFormat::RawBytesUnchecked;
    let mut seen = 0;
    for (loc, gates_only) in shipped::LOCS.into_iter().zip(shipped::GATES_ONLY) {
        let Some((ir, k, pk_bytes)) = shipped::key(loc) else {
            continue;
        };
        let n = 1usize << k;
        let reference = read_pk::<_, MidnightCircuit<'static, IrSource>>(
            &mut &pk_bytes[..],
            format,
            ir.used_chips(),
        )
        .unwrap_or_else(|e| panic!("{loc}: read_pk: {e}"));
        assert_eq!(reference.k, k);
        let columns = reference.fixed_values.len() + reference.permutations.len();
        let readers = pnp_keygen::lagrange_readers(&reference.circuit);
        assert_eq!(
            readers.len(),
            reference.fixed_values.len(),
            "{loc}: one entry per fixed column"
        );
        assert_eq!(
            readers.iter().filter(|&&r| !r).count(),
            gates_only,
            "{loc}: fixed columns only gates read"
        );

        for block in [1usize << 8, 1 << 10, n] {
            let store = Store::<midnight_curves_v1::Fq>::new(Box::new(MemBlob::new()));
            let head = install_pk::<_, MidnightCircuit<'static, IrSource>>(
                &mut &pk_bytes[..],
                format,
                ir.used_chips(),
                &store,
                block,
            )
            .unwrap_or_else(|e| panic!("{loc}: install_pk at block {block}: {e}"));
            assert_eq!(
                head.forms(),
                Forms::default_for(k),
                "{loc}: install_pk follows the rule by k"
            );
            assert_eq!(head.k, k);
            assert_eq!(
                head.fixed_lagrange.len(),
                reference.fixed_values.len(),
                "{loc}: fixed ids"
            );
            assert_eq!(
                head.fixed_coeff.len(),
                reference.fixed_polys.len(),
                "{loc}: fixed coeff ids"
            );
            assert_eq!(
                head.perm_lagrange.len(),
                reference.permutations.len(),
                "{loc}: perm ids"
            );
            assert_eq!(
                head.perm_coeff.len(),
                reference.permutation_polys.len(),
                "{loc}: perm coeff ids"
            );
            // The forms the rule chose: two per column, plus the `c` class
            // forms of every column up to CLASS_FORMS_MAX_K — less the
            // Lagrange forms of the fixed columns only gates read.
            let forms_per_column = 2 + head.fixed_class.len();
            let held = forms_per_column * columns - gates_only;
            assert_eq!(head.columns().len(), held);
            assert_eq!(
                head.fixed_lagrange
                    .iter()
                    .map(Option::is_some)
                    .collect::<Vec<_>>(),
                readers,
                "{loc}: a Lagrange column exactly where a reader is"
            );
            head.check(&store)
                .unwrap_or_else(|e| panic!("{loc}: check: {e}"));
            // The store holds exactly the key: every form of every column
            // but those, each rounded to the store's alignment, nothing else.
            let per_column = (n as u64 * 32).div_ceil(COLUMN_ALIGN) * COLUMN_ALIGN;
            assert_eq!(
                store.bytes(),
                held as u64 * per_column,
                "{loc}: store footprint"
            );
            assert_eq!(store.layout().len(), held);
            let back = head
                .to_key(&store)
                .unwrap_or_else(|e| panic!("{loc}: to_key: {e}"));
            assert_keys_equal!(
                pnp_keygen::v1,
                format!("{loc} block={block}"),
                back,
                reference
            );
            // The head alone reproduces itself from the first bytes: what a
            // host does over an index it kept.
            let again = pnp_keygen::v1::read_head::<_, MidnightCircuit<'static, IrSource>>(
                &mut &pk_bytes[..],
                format,
                ir.used_chips(),
            )
            .unwrap_or_else(|e| panic!("{loc}: read_head: {e}"));
            assert_eq!(again.transcript_repr, head.transcript_repr);
            assert!(again.fixed_commitments == head.fixed_commitments);
            assert!(again.fixed_lagrange.is_empty() && again.columns().is_empty());
            let rebuilt = KeyHead {
                fixed_lagrange: head.fixed_lagrange.clone(),
                fixed_coeff: head.fixed_coeff.clone(),
                perm_lagrange: head.perm_lagrange.clone(),
                perm_coeff: head.perm_coeff.clone(),
                ..again
            };
            rebuilt.check(&store).unwrap();
            // And a wrong id table is refused, not trusted.
            let mut wrong = rebuilt.clone();
            wrong.fixed_coeff.pop();
            assert!(
                wrong.check(&store).is_err(),
                "{loc}: some-but-not-all coefficient ids accepted"
            );
            // An absent Lagrange id where a reader needs one is refused, and
            // so is one without the coefficient form beside it.
            let read = readers.iter().position(|&r| r).unwrap();
            let mut wrong = rebuilt.clone();
            wrong.fixed_lagrange[read] = None;
            assert!(
                wrong.check(&store).is_err(),
                "{loc}: an absent Lagrange column with a reader accepted"
            );
            let mut wrong = rebuilt.clone();
            wrong.fixed_coeff.clear();
            wrong.perm_coeff.clear();
            assert!(
                wrong.check(&store).is_err(),
                "{loc}: an absent Lagrange column without its coefficient form accepted"
            );
            // A reader asking for an absent one gets an error naming it.
            let unread = readers.iter().position(|&r| !r).unwrap();
            let e = head.fixed_lagrange_col(unread).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
            assert!(
                e.to_string().contains(&format!("fixed column {unread} ")),
                "{e}"
            );
            assert_eq!(
                head.fixed_lagrange_col(read).unwrap(),
                head.fixed_lagrange[read].unwrap()
            );
            eprintln!("{loc}: k={k} block={block}: {columns} columns × {forms_per_column} forms less {gates_only} Lagrange == read_pk");
        }

        // Lagrange only: half the store, and the coefficient forms `to_key`
        // derives are the ones `read_pk` derived.
        let store = Store::<midnight_curves_v1::Fq>::new(Box::new(MemBlob::new()));
        let head = install_pk_as::<_, MidnightCircuit<'static, IrSource>>(
            &mut &pk_bytes[..],
            format,
            ir.used_chips(),
            &store,
            1 << 10,
            Forms::LagrangeOnly,
        )
        .unwrap_or_else(|e| panic!("{loc}: install_pk lagrange only: {e}"));
        assert_eq!(head.forms(), Forms::LagrangeOnly);
        assert!(head.fixed_coeff.is_empty() && head.perm_coeff.is_empty());
        assert_eq!(head.columns().len(), columns);
        let per_column = (n as u64 * 32).div_ceil(COLUMN_ALIGN) * COLUMN_ALIGN;
        assert_eq!(
            store.bytes(),
            columns as u64 * per_column,
            "{loc}: lagrange-only footprint"
        );
        let back = head.to_key(&store).unwrap();
        assert_keys_equal!(
            pnp_keygen::v1,
            format!("{loc} lagrange only"),
            back,
            reference
        );

        // Both plus the class forms: `c` more columns per key column, each
        // the class transform of the coefficient column byte for byte — what
        // the paged numerator reads as it is instead of transforming.
        let store = Store::<midnight_curves_v1::Fq>::new(Box::new(MemBlob::new()));
        let head = install_pk_as::<_, MidnightCircuit<'static, IrSource>>(
            &mut &pk_bytes[..],
            format,
            ir.used_chips(),
            &store,
            1 << 10,
            Forms::WithClasses,
        )
        .unwrap_or_else(|e| panic!("{loc}: install_pk with classes: {e}"));
        assert_eq!(head.forms(), Forms::WithClasses);
        let classes = head.domain.extended_classes();
        assert_eq!(head.fixed_class.len(), classes);
        assert_eq!(head.perm_class.len(), classes);
        assert_eq!(head.columns().len(), columns * (2 + classes) - gates_only);
        assert_eq!(store.layout().len(), columns * (2 + classes) - gates_only);
        assert_eq!(
            store.bytes(),
            (columns * (2 + classes) - gates_only) as u64 * per_column,
            "{loc}: class index footprint"
        );
        head.check(&store).unwrap();
        let mut scratch = vec![<midnight_curves_v1::Fq as ff::Field>::ZERO; 2 << 10];
        for (coeff_ids, class_ids) in [
            (&head.fixed_coeff, &head.fixed_class),
            (&head.perm_coeff, &head.perm_class),
        ] {
            for (i, &coeff) in coeff_ids.iter().enumerate() {
                for s in 0..classes {
                    let want = store.create(n).unwrap();
                    head.domain
                        .coeff_to_class_col_across(
                            (&store, coeff),
                            s,
                            (&store, want),
                            10,
                            &mut scratch,
                        )
                        .unwrap();
                    let mut a = vec![<midnight_curves_v1::Fq as ff::Field>::ZERO; n];
                    let mut b = vec![<midnight_curves_v1::Fq as ff::Field>::ZERO; n];
                    store.read(want, 0, &mut a).unwrap();
                    store.read(class_ids[s][i], 0, &mut b).unwrap();
                    assert!(
                        a == b,
                        "{loc}: class {s} of column {i} differs from the transform"
                    );
                    store.release(want);
                }
            }
        }
        let back = head.to_key(&store).unwrap();
        assert_keys_equal!(
            pnp_keygen::v1,
            format!("{loc} with classes"),
            back,
            reference
        );
        let mut wrong = head.clone();
        wrong.perm_class.clear();
        assert!(
            wrong.check(&store).is_err(),
            "{loc}: class columns on one set only accepted"
        );
        eprintln!("{loc}: k={k}: {columns} columns x (2 + {classes}) forms, every class column == its transform");

        // The checked format — what the FFI reads an untrusted key with —
        // lands the same key; and on a truncated payload it fails (the
        // unchecked reader unwraps a short read, exactly as `read_pk` does)
        // and leaves the store as it was.
        let store = Store::<midnight_curves_v1::Fq>::new(Box::new(MemBlob::new()));
        let head = install_pk::<_, MidnightCircuit<'static, IrSource>>(
            &mut &pk_bytes[..],
            SerdeFormat::RawBytes,
            ir.used_chips(),
            &store,
            1 << 10,
        )
        .unwrap_or_else(|e| panic!("{loc}: install_pk checked: {e}"));
        let back = head.to_key(&store).unwrap();
        assert_keys_equal!(
            pnp_keygen::v1,
            format!("{loc} checked format"),
            back,
            reference
        );
        for c in head.columns() {
            store.release(c);
        }
        assert_eq!(store.bytes(), 0);
        let cut = &pk_bytes[..pk_bytes.len() - 40];
        assert!(
            install_pk::<_, MidnightCircuit<'static, IrSource>>(
                &mut &cut[..],
                SerdeFormat::RawBytes,
                ir.used_chips(),
                &store,
                1 << 10
            )
            .is_err(),
            "{loc}: truncated payload accepted"
        );
        assert_eq!(
            store.bytes(),
            0,
            "{loc}: a failed install left columns behind"
        );
        let cut = &pk_bytes[..pk_bytes.len() / 2];
        assert!(
            install_pk::<_, MidnightCircuit<'static, IrSource>>(
                &mut &cut[..],
                SerdeFormat::RawBytes,
                ir.used_chips(),
                &store,
                1 << 10
            )
            .is_err(),
            "{loc}: half a payload accepted"
        );
        assert_eq!(
            store.bytes(),
            0,
            "{loc}: a failed install left columns behind"
        );
        seen += 1;
    }
    assert!(seen == 3 || std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some());
}

/// `Deployed::install` streams the `.prover` file into a store and lands the
/// key `prepare` holds; the index digest is a function of the file.
#[test]
fn deployed_install_streams_the_prover_file() {
    let _serial = serial();
    use pnp_keygen::v1::index_digest;
    use pnp_store::{MemBlob, Store};
    use pnp_workload::deployed::{prover_key_path, Deployed};

    let mut digests = Vec::new();
    for loc in shipped::LOCS {
        let d = match Deployed::prepare(loc) {
            Ok(d) => d,
            Err(pnp_workload::deployed::PrepareError::MissingArtefacts(_))
                if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() =>
            {
                continue
            }
            // The fixture rule already printed the skip (or panicked under PNP_REQUIRE_FIXTURES).
            Err(pnp_workload::deployed::PrepareError::MissingFixture(_)) => continue,
            Err(e) => panic!("{loc}: prepare: {e}"),
        };
        let store = Store::<midnight_curves_v1::Fq>::new(Box::new(MemBlob::new()));
        let head = d
            .install(&store, 1 << 10)
            .unwrap_or_else(|e| panic!("{loc}: install: {e}"));
        assert_eq!(head.k, d.k);
        let back = head.to_key(&store).unwrap();
        assert_keys_equal!(pnp_keygen::v1, format!("{loc} streamed"), back, *d.key());

        let digest = d.index_digest().unwrap();
        assert_eq!(
            digest,
            d.index_digest().unwrap(),
            "{loc}: digest is not a function of the file"
        );
        let path = prover_key_path(loc).unwrap();
        assert_eq!(path, d.prover_path());
        let mut whole = std::fs::File::open(&path).unwrap();
        assert_eq!(
            digest,
            index_digest(&mut whole).unwrap(),
            "{loc}: digest over the whole file differs"
        );
        // The line is part of the key: the 0.8 line's index of the same
        // bytes is another index.
        let mut whole = std::fs::File::open(&path).unwrap();
        assert_ne!(digest, pnp_keygen::v2::index_digest(&mut whole).unwrap());
        assert!(
            !digests.contains(&digest),
            "{loc}: digest collides with another key"
        );
        digests.push(digest);
        eprintln!(
            "{loc}: k={} streamed install == prepare; digest {}",
            d.k,
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
    }
}

/// A resident key into a store and back, on both lines; and `install_pk`
/// from `write_pk`'s bytes at every power-of-two block.
#[test]
fn from_key_to_key_round_trip_on_both_lines() {
    let _serial = serial();
    // 0.8, the synthetic control circuit at k=10: 7 columns, cheap enough
    // for eleven block sizes.
    {
        use midnight_proofs::{plonk::Circuit, utils::SerdeFormat};
        use pnp_keygen::v2::{install_pk, keygen, write_pk, Forms, KeyHead, Srs};
        use pnp_store::{MemBlob, Store};
        use pnp_workload::synthetic::{witness_circuit, MyCircuit};
        use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

        let k = 10;
        let srs = Srs::unsafe_setup(k, ChaCha20Rng::from_seed([11; 32]));
        let circuit = witness_circuit(k);
        let key = keygen(&srs, k, &circuit).expect("keygen");

        let store = Store::<midnight_curves::Fq>::new(Box::new(MemBlob::new()));
        let head = KeyHead::from_key(&key, &store).unwrap();
        assert_eq!(head.forms(), Forms::Both);
        head.check(&store).unwrap();
        let back = head.to_key(&store).unwrap();
        assert_keys_equal!(pnp_keygen::v2, "synthetic from_key/to_key", back, key);

        // Lagrange only, from a key whose coefficient forms were taken.
        let mut taken = key.clone();
        let _ = taken.take_coeffs();
        let head = KeyHead::from_key(&taken, &store).unwrap();
        assert_eq!(head.forms(), Forms::LagrangeOnly);
        let back = head.to_key(&store).unwrap();
        assert_keys_equal!(
            pnp_keygen::v2,
            "synthetic lagrange-only from_key/to_key",
            back,
            key
        );
        // ...and one whose Lagrange forms were taken is refused.
        let mut taken = key.clone();
        let _ = taken.take_lagrange();
        assert!(KeyHead::from_key(&taken, &store).is_err());

        let format = SerdeFormat::RawBytesUnchecked;
        let mut bytes = Vec::new();
        write_pk(&key, &mut bytes, format).unwrap();
        // `MyCircuit::Params` is `()`.
        let () = circuit.params();
        for log_block in 0..=k {
            let store = Store::<midnight_curves::Fq>::new(Box::new(MemBlob::new()));
            let head = install_pk::<_, MyCircuit<midnight_curves::Fq>>(
                &mut &bytes[..],
                format,
                (),
                &store,
                1 << log_block,
            )
            .unwrap_or_else(|e| panic!("synthetic install at block 2^{log_block}: {e}"));
            // The size read from the head alone covers what the install reserved on the blob at every block (its
            // transform's working column included), and is at most one column over what it wrote.
            let sized = pnp_keygen::v2::index_bytes_with::<_, MyCircuit<midnight_curves::Fq>>(
                &mut &bytes[..],
                format,
                (),
                |_| head.forms(),
            )
            .unwrap();
            let column =
                ((1u64 << k) * 32).div_ceil(pnp_store::COLUMN_ALIGN) * pnp_store::COLUMN_ALIGN;
            assert!(
                store.reserved() <= sized && sized <= store.bytes() + column,
                "synthetic install block=2^{log_block}: reserved {}, written {}, sized {sized}",
                store.reserved(),
                store.bytes()
            );
            let back = head.to_key(&store).unwrap();
            assert_keys_equal!(
                pnp_keygen::v2,
                format!("synthetic install block=2^{log_block}"),
                back,
                key
            );
        }
        // A block that is not a power of two rounds down; one past `n` clamps.
        for block in [3usize, 1000, 1 << 12] {
            let store = Store::<midnight_curves::Fq>::new(Box::new(MemBlob::new()));
            let head = install_pk::<_, MyCircuit<midnight_curves::Fq>>(
                &mut &bytes[..],
                format,
                (),
                &store,
                block,
            )
            .unwrap();
            let back = head.to_key(&store).unwrap();
            assert_keys_equal!(
                pnp_keygen::v2,
                format!("synthetic install block={block}"),
                back,
                key
            );
        }
    }
    // 0.7, the shipped dust/spend key at k=13 through `from_key`.
    {
        use midnight_proofs_v1::utils::SerdeFormat;
        use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
        use midnight_zkir::IrSource;
        use pnp_keygen::v1::{read_pk, KeyHead};
        use pnp_store::{MemBlob, Store};

        if let Some((ir, _, pk_bytes)) = shipped::key("midnight/dust/spend") {
            let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
                &mut &pk_bytes[..],
                SerdeFormat::RawBytesUnchecked,
                ir.used_chips(),
            )
            .unwrap();
            let store = Store::<midnight_curves_v1::Fq>::new(Box::new(MemBlob::new()));
            let head = KeyHead::from_key(&key, &store).unwrap();
            let columns = key.fixed_values.len() + key.permutations.len();
            assert_eq!(
                head.columns().len(),
                2 * columns - shipped::GATES_ONLY[0],
                "dust/spend: the Lagrange forms only gates read left out"
            );
            let back = head.to_key(&store).unwrap();
            assert_keys_equal!(pnp_keygen::v1, "dust/spend from_key/to_key", back, key);
            for c in head.columns() {
                store.release(c);
            }
            assert_eq!(store.bytes(), 0);
        }
    }
}

/// The stands' circuit (the SHA proxy, 0.8 line): 21 of its 32 fixed columns
/// are read by gates only. An index of it with the coefficient forms holds
/// those 21 Lagrange columns fewer — `21·32·2^k` bytes — a Lagrange-only one
/// all of them; `to_key` gives back the key it was installed from, and
/// `from_key` leaves out the same columns `install_pk` does.
#[test]
fn the_proxy_index_leaves_out_the_lagrange_columns_only_gates_read() {
    let _serial = serial();
    use midnight_proofs::utils::SerdeFormat;
    use midnight_zk_stdlib::MidnightCircuit;
    use pnp_keygen::v2::{install_pk_as, write_pk, Forms, KeyHead};
    use pnp_store::{MemBlob, Store, COLUMN_ALIGN};
    use pnp_workload::dynamic::{keygen_seeded, params, ShaPreImageDyn};

    let (k, _srs, key) = keygen_seeded(24, 7);
    let n = 1usize << k;
    let readers = pnp_keygen::lagrange_readers(&key.circuit);
    assert_eq!(readers.len(), 32, "fixed columns, selectors converted");
    assert_eq!(key.fixed_values.len(), 32);
    let gates_only = readers.iter().filter(|&&r| !r).count();
    assert_eq!(gates_only, 21, "the proxy's fixed columns only gates read");
    let columns = key.fixed_values.len() + key.permutations.len();
    let per_column = (n as u64 * 32).div_ceil(COLUMN_ALIGN) * COLUMN_ALIGN;

    let mut bytes = Vec::new();
    write_pk(&key, &mut bytes, SerdeFormat::RawBytes).unwrap();
    let classes = key.domain.extended_classes();
    for (forms, per_key_column, left_out) in [
        (Forms::Both, 2, gates_only),
        (Forms::WithClasses, 2 + classes, gates_only),
        (Forms::LagrangeOnly, 1, 0),
    ] {
        let store = Store::<midnight_curves::Fq>::new(Box::new(MemBlob::new()));
        let head = install_pk_as::<_, MidnightCircuit<'static, ShaPreImageDyn>>(
            &mut &bytes[..],
            SerdeFormat::RawBytes,
            params(24, k),
            &store,
            1 << 10,
            forms,
        )
        .unwrap_or_else(|e| panic!("{forms:?}: install: {e}"));
        assert_eq!(head.forms(), forms);
        let held = per_key_column * columns - left_out;
        assert_eq!(head.columns().len(), held, "{forms:?}: columns");
        assert_eq!(store.layout().len(), held, "{forms:?}: store columns");
        assert_eq!(
            store.bytes(),
            held as u64 * per_column,
            "{forms:?}: {left_out} columns of 32·2^k fewer"
        );
        assert_eq!(
            head.fixed_lagrange.iter().filter(|l| l.is_none()).count(),
            left_out
        );
        head.check(&store).unwrap();
        let back = head.to_key(&store).unwrap();
        assert_keys_equal!(
            pnp_keygen::v2,
            format!("proxy {forms:?} install/to_key"),
            back,
            key
        );
        eprintln!("proxy k={k} {forms:?}: {held} columns, {:.2} MiB ({left_out} Lagrange columns left out)", store.bytes() as f64 / 1048576.0);
    }

    // `from_key` lands what a `Both` install lands, and gives the key back.
    let store = Store::<midnight_curves::Fq>::new(Box::new(MemBlob::new()));
    let head = KeyHead::from_key(&key, &store).unwrap();
    assert_eq!(head.forms(), Forms::Both);
    assert_eq!(
        head.fixed_lagrange
            .iter()
            .map(Option::is_some)
            .collect::<Vec<_>>(),
        readers
    );
    assert_eq!(
        store.bytes(),
        (2 * columns - gates_only) as u64 * per_column
    );
    let back = head.to_key(&store).unwrap();
    assert_keys_equal!(pnp_keygen::v2, "proxy from_key/to_key", back, key);
}

/// The installer's peak allocation, measured: a function of the block, not
/// of the key. `read_pk`'s peak beside it for scale.
#[test]
fn install_peak_allocation_does_not_scale_with_the_key() {
    let _serial = serial();
    use midnight_proofs_v1::utils::SerdeFormat;
    use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
    use midnight_zkir::IrSource;
    use pnp_keygen::v1::{read_head, read_pk};
    use pnp_store::{FileBlob, Store};
    use pnp_workload::deployed::Deployed;

    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let dir = std::env::temp_dir();
    let format = SerdeFormat::RawBytesUnchecked;
    // Rayon's pool, once, outside every measured region: `fft_blocked` uses
    // it above 1024-row blocks and its first use allocates the pool.
    rayon::ThreadPoolBuilder::new().build_global().ok();
    let mut rows: Vec<(String, u32, usize, usize, usize, usize)> = Vec::new();
    let mut fixed_block_peaks = Vec::new();
    for loc in shipped::LOCS {
        let Some((ir, k, pk_bytes)) = shipped::key(loc) else {
            continue;
        };
        let n = 1usize << k;
        let d = Deployed::prepare(loc).unwrap_or_else(|e| panic!("{loc}: prepare: {e}"));
        let (head, head_peak) = peak_of(|| {
            read_head::<_, MidnightCircuit<'static, IrSource>>(
                &mut &pk_bytes[..],
                format,
                ir.used_chips(),
            )
            .unwrap()
        });
        drop(head);
        let (key, resident_peak) = peak_of(|| {
            read_pk::<_, MidnightCircuit<'static, IrSource>>(
                &mut &pk_bytes[..],
                format,
                ir.used_chips(),
            )
            .unwrap()
        });
        let columns = key.fixed_values.len() + key.permutations.len();
        let gates_only = pnp_keygen::lagrange_readers(&key.circuit)
            .iter()
            .filter(|&&r| !r)
            .count();
        drop(key);
        for block in [1usize << 8, 1 << 10, n] {
            let store =
                Store::<midnight_curves_v1::Fq>::new(Box::new(FileBlob::temp_in(&dir).unwrap()));
            // The stream is opened inside the region: the file reader and
            // the inflater are part of what an install costs.
            let (head, peak) = peak_of(|| {
                d.install(&store, block)
                    .unwrap_or_else(|e| panic!("{loc}: install: {e}"))
            });
            assert_eq!(
                head.columns().len(),
                (2 + head.fixed_class.len()) * columns - gates_only,
                "{loc}: the forms the rule chose"
            );
            // The bound: two blocks of scratch, the transform's half-block of
            // twiddles and block of swap pairs (16 B each), the store's
            // staging (at most 1 MiB), the inflater and the head — and not a
            // column.
            let bound =
                head_peak + 2 * 32 * block + 16 * block / 2 + 16 * block + (1 << 20) + (1 << 20);
            assert!(
                peak <= bound,
                "{loc}: install at block {block} held {} > bound {}",
                peak,
                bound
            );
            if block == 1 << 10 {
                fixed_block_peaks.push((k, peak));
            }
            rows.push((loc.to_string(), k, block, peak, head_peak, resident_peak));
            drop(head);
        }
    }
    eprintln!("| key | k | block rows | install peak | head alone | read_pk peak | one column |");
    eprintln!("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
    for (loc, k, block, peak, head_peak, resident_peak) in &rows {
        eprintln!(
            "| {loc} | {k} | {block} | {:.2} MiB | {:.2} MiB | {:.2} MiB | {:.2} MiB |",
            mib(*peak),
            mib(*head_peak),
            mib(*resident_peak),
            mib(32 << k)
        );
    }
    // At one block size the peak must not grow with `k` beyond what the head
    // (the lowered circuit, the domain) costs: at 2^10 rows, from k=13 to
    // k=15 a column quadruples and the install's peak must not.
    if fixed_block_peaks.len() == 3 {
        let (min_k, min_peak) = fixed_block_peaks
            .iter()
            .min_by_key(|(k, _)| *k)
            .copied()
            .unwrap();
        let (max_k, max_peak) = fixed_block_peaks
            .iter()
            .max_by_key(|(k, _)| *k)
            .copied()
            .unwrap();
        assert!(max_peak as f64 <= min_peak as f64 * 1.5 + (1 << 20) as f64,
            "install peak grew from {:.2} MiB at k={min_k} to {:.2} MiB at k={max_k} at a fixed block", mib(min_peak), mib(max_peak));
    }
}
