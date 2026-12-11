//! The paged keygen lands the key the resident one lands.
//!
//! * `keygen_paged` into a store, read back through `KeyHead::to_key`,
//!   equals `keygen` field by field — every Lagrange column, every
//!   coefficient column, every commitment, the transcript representative —
//!   on the synthetic control circuit and on `ShaPreImageDyn` at k=13..16
//!   against the **published** SRS (`bls_midnight_2p<k>`, resident for
//!   `keygen`, paged from the file for `keygen_paged`), at block sizes `n`
//!   and `2^10`; and `write_pk_head`'s bytes equal `write_pk`'s.
//! * The store holds the columns in the key's order: the fixed columns, the
//!   converted selectors last, the permutation columns, then the
//!   coefficient forms.
//! * A circuit with every kind of `Rational` fixed cell (zero, one and real
//!   denominators, a zero numerator, a reassigned cell, a `fill_from_row`
//!   through a table column) and selectors: paged == resident, both lines.
//! * The three deployed keys, from the shipped IR on the 0.7 line, through
//!   the paged SRS: `write_pk_head` reproduces the shipped payload.
//! * A store that stops accepting writes: `Error::Io`, nothing left live.
//! * Peak allocation (counting allocator) at k=15 vs k=16, minus the stated
//!   resident floor (cycle tables, ω table, selectors), at a 2^10 block.
//!
//! Byte identity is the criterion, so every comparison is `==` on the field
//! elements and the points.
#![cfg(not(target_arch = "wasm32"))]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex, MutexGuard,
    },
};

use pnp_store::{Blob, Budget, FileBlob, MemBlob, Store};

// ---------------------------------------------------------------- allocator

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

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(Ordering::Relaxed);
    HIGH.store(base, Ordering::Relaxed);
    let out = f();
    (out, HIGH.load(Ordering::Relaxed).saturating_sub(base))
}

fn mib(b: u64) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

// ------------------------------------------------------------------ helpers

fn srs_file(k: u32) -> PathBuf {
    pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}"))
}

fn scratch_dir() -> PathBuf {
    let d = std::env::temp_dir().join("pnp-keygen-paged-tests");
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

/// Budgets that give a block of `n` and of `2^10` rows.
fn budgets(n: usize) -> Vec<(Budget, usize)> {
    let threads = rayon::current_num_threads();
    let mut out = vec![(Budget::unbounded(threads), n)];
    if n > 1024 {
        // 80·B ≤ 0.5·budget → B = 2^10 at 160·2^10 bytes.
        let b = Budget {
            resident_bytes: 160 * 1024,
            threads,
        };
        assert_eq!(b.block_rows(n), 1024);
        out.push((b, 1024));
    }
    out
}

/// A blob that refuses writes past `cap` bytes.
struct Capped {
    inner: MemBlob,
    cap: u64,
}

impl Blob for Capped {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        if len > self.cap {
            return Err(io::Error::other("store full"));
        }
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        if off + from.len() as u64 > self.cap {
            return Err(io::Error::other("store full"));
        }
        self.inner.write_at(off, from)
    }
}

/// Every field of two keys, by `==`; the domain by its pinned form.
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

/// The store holds the key's columns in the key's order, all `n` rows,
/// nothing else live.
///
/// The Lagrange columns are created first and consecutively (ids `0..l`, in
/// the key's order: fixed, selectors, permutations); every coefficient
/// column comes after all of them, in the same order, and `columns()`
/// interleaves L then C per column. The coefficient ids are asserted
/// increasing, not consecutive: a blocked transform may create and release
/// a scratch column of its own (the four-step FFT's spare), and the store never
/// reuses an id — the ids are the store's, not the key's, and nothing on disk
/// depends on them.
macro_rules! assert_store_order {
    ($head:expr, $store:expr, $n:expr) => {{
        let head = &$head;
        let store = &$store;
        let l = head.fixed_lagrange.len() + head.perm_lagrange.len();
        // Keygen keeps every Lagrange column: they are the key's bytes.
        let lagrange: Vec<u32> = head
            .fixed_lagrange
            .iter()
            .map(|c| c.expect("keygen keeps every Lagrange column"))
            .chain(head.perm_lagrange.iter().copied())
            .map(|c| c.raw())
            .collect();
        let coeff: Vec<u32> = head
            .fixed_coeff
            .iter()
            .chain(head.perm_coeff.iter())
            .map(|c| c.raw())
            .collect();
        assert_eq!(
            lagrange,
            (0..l as u32).collect::<Vec<_>>(),
            "Lagrange column ids in the key's order: fixed, selectors, permutations"
        );
        assert_eq!(coeff.len(), l, "one coefficient column per Lagrange column");
        assert!(
            coeff.windows(2).all(|w| w[0] < w[1]) && coeff.first().is_none_or(|&c| c >= l as u32),
            "coefficient column ids after every Lagrange column, in the same order: {coeff:?}"
        );
        let ids: Vec<u32> = head.columns().iter().map(|c| c.raw()).collect();
        let expect: Vec<u32> = (0..l).flat_map(|i| [lagrange[i], coeff[i]]).collect();
        assert_eq!(ids, expect, "`columns()` interleaves L then C per column");
        for c in head.columns() {
            assert_eq!(store.len(c), $n);
        }
        let live = head.columns().len() as u64
            * ((32 * $n as u64).div_ceil(pnp_store::COLUMN_ALIGN) * pnp_store::COLUMN_ALIGN);
        assert_eq!(store.bytes(), live, "only the key's columns are live");
    }};
}

// -------------------------------------------------------------------- tests

/// `ShaPreImageDyn` at k=13..16 and the synthetic circuit at k=13..16, on
/// the 0.8 line, against the published SRS: paged == resident at blocks `n`
/// and `2^10`; `write_pk_head` == `write_pk`.
#[test]
fn paged_keygen_equals_the_resident_one_at_k_13_to_16() {
    use midnight_proofs::{circuit::Value, utils::SerdeFormat};
    use midnight_zk_stdlib::MidnightCircuit;
    use pnp_keygen::v2::{
        keygen, keygen_paged_with_stats, write_pk, write_pk_head, PagedSrs, Srs, SrsSource,
    };
    use pnp_workload::{
        dynamic::{dyn_k, ShaPreImageDyn},
        synthetic::MyCircuit,
    };
    let _g = serial();

    for k in 13..=16u32 {
        let n = 1usize << k;
        let path = srs_file(k);
        if !path.exists() {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                eprintln!("k={k}: no {} — skipped", path.display());
                continue;
            }
            panic!("{}: not fetched (ci/fetch-artefacts.sh)", path.display());
        }
        let resident_srs = Srs::read_file(&path).expect("SRS");
        let paged_srs = SrsSource::Paged(PagedSrs::open_file(&path).expect("paged SRS"));

        // The production shape at this k, and the synthetic control.
        let bytes = [24usize, 256, 512, 2048][(k - 13) as usize];
        assert_eq!(dyn_k(bytes), k);
        let relation = ShaPreImageDyn { bytes };
        let sha = MidnightCircuit::new(&relation, Value::unknown(), Value::unknown(), Some(k));
        let synthetic: MyCircuit<midnight_curves::Fq> = MyCircuit {
            a: Value::unknown(),
            k,
        };

        macro_rules! run {
            ($name:expr, $circuit:expr) => {{
                let key = keygen(&resident_srs, k, &$circuit).expect("keygen");
                let mut resident_bytes = Vec::new();
                write_pk(&key, &mut resident_bytes, SerdeFormat::RawBytes).unwrap();
                for (budget, block) in budgets(n) {
                    for file in [false, true] {
                        if file && block == n {
                            continue;
                        }
                        let store: Store<midnight_curves::Fq> = if file {
                            Store::new(Box::new(FileBlob::temp_in(scratch_dir()).expect("temp blob")))
                        } else {
                            Store::new(Box::new(MemBlob::new()))
                        };
                        let (head, stats) = keygen_paged_with_stats(&paged_srs, k, &$circuit, &store, &budget)
                            .unwrap_or_else(|e| panic!("{}: k={k} block {block}: keygen_paged: {e}", $name));
                        assert_eq!(stats.block_rows, block);
                        let what = format!("{} k={k} block {block}{}", $name, if file { " (FileBlob)" } else { "" });
                        let back = head.to_key(&store).expect("to_key");
                        assert_keys_equal!(pnp_keygen::v2, what, back, key);
                        assert_store_order!(head, store, n);
                        for wblock in [block, 1000, n] {
                            let mut paged_bytes = Vec::new();
                            write_pk_head(&head, &store, &mut paged_bytes, SerdeFormat::RawBytes, wblock).unwrap();
                            assert!(paged_bytes == resident_bytes, "{what}: write_pk_head at {wblock} rows != write_pk ({} vs {} bytes)", paged_bytes.len(), resident_bytes.len());
                        }
                        let (r, w) = store.io_bytes();
                        eprintln!(
                            "{what}: {} fixed + {} perm columns; msm block {}, page switches {}, fractional cells {}; cycles {:.1} MiB, mapping {:.1} MiB, ω table {:.1} MiB, selectors {:.2} MiB, page cache {:.2} MiB; store I/O {:.1} MiB read / {:.1} MiB written; == keygen, write_pk bytes equal",
                            head.fixed_lagrange.len(), head.perm_lagrange.len(), stats.msm_block_rows, stats.page_switches, stats.fractional_cells,
                            mib(stats.cycles_bytes), mib(stats.mapping_bytes), mib(stats.omega_table_bytes), mib(stats.selector_bytes), mib(stats.page_cache_bytes), mib(r), mib(w)
                        );
                        for c in head.columns() {
                            store.release(c);
                        }
                        assert_eq!(store.bytes(), 0);
                    }
                }
            }};
        }
        run!("ShaPreImageDyn", sha);
        run!("synthetic", synthetic);
    }
}

/// Every kind of fixed `Rational`, a reassigned cell, a table column
/// (`fill_from_row`), selectors — on both lines, at k=6 (a domain smaller
/// than a page) and k=11, at every budget.
macro_rules! fractions_line {
    ($module:ident, $proofs:ident, $curves:ident, $keygen:path) => {
        mod $module {
            use super::*;
            use $keygen as keygen;
            use $curves::Fq as F;
            use ff::Field;
            use $proofs::{
                circuit::{Layouter, SimpleFloorPlanner, Value},
                plonk::{Advice, Circuit, Column, ConstraintSystem, Constraints, Error, Fixed, Selector, TableColumn},
                poly::Rotation,
                utils::{rational::Rational, SerdeFormat},
            };
            use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

            #[derive(Clone)]
            struct Config { a: Column<Advice>, b: Column<Advice>, f: Column<Fixed>, g: Column<Fixed>, q: Selector, t: TableColumn }

            #[derive(Clone)]
            struct Fractions { rows: usize }

            impl Circuit<F> for Fractions {
                type Config = Config;
                type FloorPlanner = SimpleFloorPlanner;
                type Params = ();
                fn without_witnesses(&self) -> Self { self.clone() }
                fn configure(cs: &mut ConstraintSystem<F>) -> Config {
                    let a = cs.advice_column();
                    let b = cs.advice_column();
                    cs.enable_equality(a);
                    cs.enable_equality(b);
                    let f = cs.fixed_column();
                    let g = cs.fixed_column();
                    let q = cs.selector();
                    let t = cs.lookup_table_column();
                    cs.create_gate("f·a + g·b", |meta| {
                        let a = meta.query_advice(a, Rotation::cur());
                        let b = meta.query_advice(b, Rotation::cur());
                        let f = meta.query_fixed(f, Rotation::cur());
                        let g = meta.query_fixed(g, Rotation::cur());
                        Constraints::with_selector(q, vec![f * a + g * b])
                    });
                    cs.lookup("a in t", |meta| vec![(meta.query_advice(a, Rotation::cur()), t)]);
                    Config { a, b, f, g, q, t }
                }
                fn synthesize(&self, c: Config, mut layouter: impl Layouter<F>) -> Result<(), Error> {
                    layouter.assign_table(|| "t", |mut table| {
                        for i in 0..5u64 {
                            table.assign_cell(|| "t", c.t, i as usize, || Value::known(F::from(i * 3)))?;
                        }
                        Ok(())
                    })?;
                    layouter.assign_region(|| "fractions", |mut region| {
                        let mut prev = None;
                        for row in 0..self.rows {
                            let r = row as u64;
                            let denominator = match row % 5 { 0 => F::ZERO, 1 => F::ONE, _ => F::from(r + 3) };
                            let numerator = if row % 7 == 2 { F::ZERO } else { F::from(r + 5) };
                            region.assign_fixed(|| "f", c.f, row, || Value::known(Rational::Rational(numerator, denominator)))?;
                            // Assigned twice: first a fraction, then what stays.
                            region.assign_fixed(|| "g", c.g, row, || Value::known(Rational::Rational(F::from(11), F::from(13))))?;
                            region.assign_fixed(|| "g", c.g, row, || Value::known(if row % 3 == 0 { Rational::Trivial(F::from(r)) } else if row % 3 == 1 { Rational::Zero } else { Rational::Rational(F::from(r + 1), F::from(r + 2)) }))?;
                            let a = region.assign_advice(|| "a", c.a, row, || Value::known(F::ZERO))?;
                            let b = region.assign_advice(|| "b", c.b, row, || Value::known(F::ZERO))?;
                            if row % 2 == 0 {
                                c.q.enable(&mut region, row)?;
                            }
                            if let Some(p) = prev {
                                region.constrain_equal(p, a.cell())?;
                            }
                            region.constrain_equal(a.cell(), b.cell())?;
                            prev = Some(b.cell());
                        }
                        Ok(())
                    })
                }
            }

            #[test]
            fn every_kind_of_fixed_cell_pages_the_same() {
                let _g = serial();
                for (k, rows) in [(6u32, 40usize), (11, 1500)] {
                    let n = 1usize << k;
                    let circuit = Fractions { rows };
                    let srs = keygen::Srs::unsafe_setup(k, ChaCha20Rng::from_seed([71; 32]));
                    let key = keygen::keygen(&srs, k, &circuit).unwrap();
                    let mut resident_bytes = Vec::new();
                    keygen::write_pk(&key, &mut resident_bytes, SerdeFormat::RawBytesUnchecked).unwrap();
                    let src = keygen::SrsSource::Resident(srs.clone());
                    for (budget, block) in budgets(n).into_iter().chain([(Budget { resident_bytes: 160 * 2, threads: 1 }, 2)]) {
                        let store: Store<F> = Store::new(Box::new(MemBlob::new()));
                        let (head, stats) = keygen::keygen_paged_with_stats(&src, k, &circuit, &store, &budget).unwrap();
                        assert_eq!(stats.block_rows, block);
                        assert!(stats.fractional_cells > 0, "the circuit has fractions");
                        let back = head.to_key(&store).unwrap();
                        assert_keys_equal!($keygen, format!("{} k={k} block {block}", stringify!($module)), back, key);
                        assert_store_order!(head, store, n);
                        let mut paged_bytes = Vec::new();
                        keygen::write_pk_head(&head, &store, &mut paged_bytes, SerdeFormat::RawBytesUnchecked, block).unwrap();
                        assert!(paged_bytes == resident_bytes, "write_pk bytes");
                        eprintln!("{} k={k} block {block}: {} fixed (incl. 1 selector, 1 table) + {} perm, {} fractional cells, {} page switches: == keygen", stringify!($module), head.fixed_lagrange.len(), head.perm_lagrange.len(), stats.fractional_cells, stats.page_switches);
                    }
                }
            }
        }
    };
}

fractions_line!(
    line_v1,
    midnight_proofs_v1,
    midnight_curves_v1,
    pnp_keygen::v1
);
fractions_line!(line_v2, midnight_proofs, midnight_curves, pnp_keygen::v2);

/// The three deployed keys on the 0.7 line: `keygen_paged` from the shipped
/// IR through the paged SRS, `write_pk_head` == the shipped payload.
#[test]
fn deployed_keys_are_reproduced_paged() {
    use midnight_proofs_v1::{circuit::Value, utils::SerdeFormat};
    use midnight_serialize::{Deserializable, Serializable};
    use midnight_transient_crypto::proofs::{KeyLocation, ProverKey, Resolver, Zkir};
    use midnight_zk_stdlib_v1::MidnightCircuit;
    use midnight_zkir::IrSource;
    use pnp_keygen::v1::{keygen_paged_with_stats, write_pk_head, PagedSrs, SrsSource};
    use std::{borrow::Cow, io::Read};
    let _g = serial();

    let r = pnp_zk_params::CacheResolver::default();
    let mut seen = 0;
    for loc in [
        "midnight/dust/spend",
        "midnight/zswap/output",
        "midnight/zswap/spend",
    ] {
        let Some(m) =
            pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc)))).expect("io")
        else {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                continue;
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
        let (max_bit_len, k) = (payload[0], payload[1] as u32);
        let mut cursor = &payload[2..];
        let _rel =
            <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();
        let pk_bytes = cursor;
        let n = 1usize << k;

        let srs = SrsSource::Paged(PagedSrs::open_file(&srs_file(k)).expect("paged SRS"));
        let circuit =
            MidnightCircuit::new(&ir, Value::unknown(), Value::unknown(), Some(max_bit_len));
        for (budget, block) in budgets(n) {
            let store: Store<midnight_curves_v1::Fq> = Store::new(Box::new(
                FileBlob::temp_in(scratch_dir()).expect("temp blob"),
            ));
            let (head, stats) = keygen_paged_with_stats(&srs, k, &circuit, &store, &budget)
                .unwrap_or_else(|e| panic!("{loc}: keygen_paged: {e}"));
            assert_eq!(stats.block_rows, block);
            let mut ours = Vec::new();
            write_pk_head(
                &head,
                &store,
                &mut ours,
                SerdeFormat::RawBytesUnchecked,
                block,
            )
            .unwrap();
            assert!(ours == pk_bytes, "{loc}: paged keygen at block {block} does not reproduce the shipped key ({} vs {} bytes)", ours.len(), pk_bytes.len());
            eprintln!("{loc}: k={k} block {block}: fixed={} perm={} page switches {} fractional cells {} — shipped payload reproduced by write_pk_head", head.fixed_lagrange.len(), head.perm_lagrange.len(), stats.page_switches, stats.fractional_cells);
        }
        seen += 1;
    }
    assert!(seen == 3 || std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some());
}

/// A store that stops taking writes: the error comes back as `Error::Io`
/// and every column is released.
#[test]
fn a_full_store_fails_cleanly() {
    use midnight_proofs::circuit::Value;
    use pnp_keygen::{
        v2::{keygen_paged, Srs, SrsSource},
        Error,
    };
    use pnp_workload::synthetic::MyCircuit;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
    let _g = serial();

    let k = 10;
    let srs = SrsSource::Resident(Srs::unsafe_setup(k, ChaCha20Rng::from_seed([3; 32])));
    let circuit: MyCircuit<midnight_curves::Fq> = MyCircuit {
        a: Value::unknown(),
        k,
    };
    let mut failed = 0;
    for cap in [1u64 << 16, 1 << 18, 1 << 20, 1 << 21] {
        let store: Store<midnight_curves::Fq> = Store::new(Box::new(Capped {
            inner: MemBlob::new(),
            cap,
        }));
        match keygen_paged(
            &srs,
            k,
            &circuit,
            &store,
            &Budget {
                resident_bytes: 160 * 64,
                threads: 1,
            },
        ) {
            Err(Error::Io(e)) => {
                failed += 1;
                eprintln!(
                    "store capped at {} KiB: Error::Io({e}); {} bytes live after",
                    cap >> 10,
                    store.bytes()
                );
            }
            Err(e) => panic!("capped at {cap}: {e}"),
            Ok(head) => {
                eprintln!(
                    "store capped at {} KiB: fits ({} columns)",
                    cap >> 10,
                    head.columns().len()
                );
                for c in head.columns() {
                    store.release(c);
                }
            }
        }
        assert_eq!(store.bytes(), 0, "capped at {cap}: nothing left live");
    }
    assert!(failed >= 2, "at least the small caps must fail");
}

/// Peak allocation of `keygen_paged` at k=15, 16 and 17 on `FileBlob`
/// stores at a 2^10 block, minus the resident tables the keygen keeps by
/// design — the cycle tables during synthesis (or the mapping and ω table
/// afterwards, whichever is larger) and the bit-packed selectors. What is
/// left is the fixed-cell page cache (`2·C_f·min(2^15, n)·32`: it steps
/// once from k=15, where one page is the column, to k=16, where there are
/// two, and is constant from there — the same step the prover's advice
/// cache has), the block-sized buffers, and whatever the circuit's own
/// synthesis holds (the layouter's region list on the synthetic circuit,
/// ≈ 20 B/row of gadget state on `ShaPreImageDyn`). The assertion is on
/// the flat regime, k=16 → k=17; k=15 → k=16 is reported with the step.
#[test]
fn peak_allocation_beyond_the_resident_floor_does_not_double_with_k() {
    use midnight_proofs::circuit::Value;
    use midnight_zk_stdlib::MidnightCircuit;
    use pnp_keygen::v2::{keygen_paged_with_stats, PagedSrs, SrsSource};
    use pnp_workload::{dynamic::ShaPreImageDyn, synthetic::MyCircuit};
    let _g = serial();

    let threads = rayon::current_num_threads();
    let budget = Budget {
        resident_bytes: 160 * 1024,
        threads,
    };
    let ks = [15u32, 16, 17];
    let mut beyond_floor = Vec::new();
    for &k in &ks {
        let path = srs_file(k);
        if !path.exists() {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                return;
            }
            panic!("{}: not fetched", path.display());
        }
        let n = 1usize << k;
        let srs = SrsSource::Paged(PagedSrs::open_file(&path).expect("paged SRS"));
        let bytes = match k {
            15 => 512,
            16 => 2048,
            _ => 4096,
        };
        let relation = ShaPreImageDyn { bytes };
        let sha = MidnightCircuit::new(&relation, Value::unknown(), Value::unknown(), Some(k));
        let synthetic: MyCircuit<midnight_curves::Fq> = MyCircuit {
            a: Value::unknown(),
            k,
        };
        let mut row = [0f64; 2];
        for (i, name) in ["synthetic", "ShaPreImageDyn"].into_iter().enumerate() {
            let store: Store<midnight_curves::Fq> = Store::new(Box::new(
                FileBlob::temp_in(scratch_dir()).expect("temp blob"),
            ));
            let base = LIVE.load(Ordering::Relaxed);
            let (out, peak) = peak_of(|| {
                if i == 0 {
                    keygen_paged_with_stats(&srs, k, &synthetic, &store, &budget)
                } else {
                    keygen_paged_with_stats(&srs, k, &sha, &store, &budget)
                }
            });
            let (head, stats) = out.expect("keygen_paged");
            let tables = (stats.cycles_bytes + stats.selector_bytes)
                .max(stats.mapping_bytes + stats.omega_table_bytes + stats.selector_bytes);
            let pages_max =
                2 * head.fixed_lagrange.len() as u64 * (pnp_store::PAGE_ROWS.min(n) as u64) * 32;
            let beyond = (peak as u64).saturating_sub(tables);
            row[i] = beyond as f64;
            eprintln!(
                "{name} k={k}: block {} rows, msm block {}: peak {:.2} MiB over a {:.2} MiB baseline; resident tables {:.2} MiB (cycles {:.2}, mapping {:.2}, ω table {:.2}, selectors {:.2}); beyond the tables {:.2} MiB, of which the page cache {:.2} MiB (at most {:.2}); scratch {:.2} MiB, page switches {}; store {:.1} MiB",
                stats.block_rows, stats.msm_block_rows, mib(peak as u64), mib(base as u64), mib(tables),
                mib(stats.cycles_bytes), mib(stats.mapping_bytes), mib(stats.omega_table_bytes), mib(stats.selector_bytes),
                mib(beyond), mib(stats.page_cache_bytes), mib(pages_max), mib(stats.scratch_bytes), stats.page_switches, mib(store.bytes())
            );
            assert!(
                stats.page_cache_bytes <= pages_max,
                "the page cache holds at most two pages per column"
            );
            assert_eq!(
                store.len(head.fixed_lagrange[0].expect("keygen keeps every Lagrange column")),
                n
            );
            for c in head.columns() {
                store.release(c);
            }
        }
        beyond_floor.push(row);
    }
    for (w, from) in beyond_floor.windows(2).zip(ks) {
        let (lo, hi) = (w[0], w[1]);
        let synthetic = hi[0] / lo[0].max(1.0);
        let sha = hi[1] / lo[1].max(1.0);
        eprintln!("beyond-the-tables ratio k={} / k={from}: synthetic {synthetic:.2}, ShaPreImageDyn {sha:.2} (a resident keygen: 2.0){}", from + 1,
            if from == 15 { " — the page cache's one step, one page per column to two" } else { "" });
        if from >= 16 {
            assert!(
                synthetic < 1.5 && sha < 1.5,
                "the working set beyond the tables doubled: {synthetic:.2} / {sha:.2}"
            );
        }
    }
}

/// [`Forms::LagrangeOnly`]: the same Lagrange columns and commitments, no
/// coefficient columns, half the store; `write_pk_head` bytes equal.
#[test]
fn lagrange_only_keygen_writes_the_same_key_file() {
    use midnight_proofs::{circuit::Value, utils::SerdeFormat};
    use pnp_keygen::v2::{keygen, keygen_paged_as, write_pk, write_pk_head, Forms, Srs, SrsSource};
    use pnp_workload::synthetic::MyCircuit;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
    let _g = serial();

    let k = 12;
    let n = 1usize << k;
    let srs = Srs::unsafe_setup(k, ChaCha20Rng::from_seed([9; 32]));
    let circuit: MyCircuit<midnight_curves::Fq> = MyCircuit {
        a: Value::unknown(),
        k,
    };
    let key = keygen(&srs, k, &circuit).unwrap();
    let mut resident_bytes = Vec::new();
    write_pk(&key, &mut resident_bytes, SerdeFormat::RawBytes).unwrap();
    let src = SrsSource::Resident(srs);
    let store: Store<midnight_curves::Fq> = Store::new(Box::new(MemBlob::new()));
    let (head, _) = keygen_paged_as(
        &src,
        k,
        &circuit,
        &store,
        &Budget::unbounded(1),
        Forms::LagrangeOnly,
    )
    .unwrap();
    assert_eq!(head.forms(), Forms::LagrangeOnly);
    assert!(head.fixed_coeff.is_empty() && head.perm_coeff.is_empty());
    let cols = head.fixed_lagrange.len() + head.perm_lagrange.len();
    let col_bytes = (32 * n as u64).div_ceil(pnp_store::COLUMN_ALIGN) * pnp_store::COLUMN_ALIGN;
    assert_eq!(
        store.bytes(),
        cols as u64 * col_bytes,
        "the Lagrange half only"
    );
    let back = head.to_key(&store).unwrap();
    assert_keys_equal!(pnp_keygen::v2, "lagrange only", back, key);
    let mut paged_bytes = Vec::new();
    write_pk_head(&head, &store, &mut paged_bytes, SerdeFormat::RawBytes, 1000).unwrap();
    assert!(paged_bytes == resident_bytes);
    eprintln!(
        "lagrange only k={k}: {cols} columns, {:.1} MiB in the store, write_pk_head == write_pk",
        mib(store.bytes())
    );
}
