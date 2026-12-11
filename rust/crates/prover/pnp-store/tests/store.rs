//! The store's contract: bytes in are bytes out, on both lines and every
//! blob; unwritten rows are zero; wrapped reads wrap; released bytes are
//! reused; the counters count.

mod common;

use common::*;
use ff::Field;
use group::prime::PrimeCurveAffine;
use group::Group;
use pnp_store::{Blob, ColId, Element, FileBlob, MemBlob, Store, COLUMN_ALIGN};

fn mem<T: Element>() -> Store<T> {
    Store::new(Box::new(MemBlob::new()))
}

fn file<T: Element>() -> Store<T> {
    Store::new(Box::new(FileBlob::temp_in(temp_dir()).expect("temp file")))
}

fn round_trip<T: Element + PartialEq + std::fmt::Debug>(store: &Store<T>, rows: &[T]) -> ColId {
    let c = store.create_from(rows).unwrap();
    assert_eq!(store.len(c), rows.len());
    assert_eq!(store.to_vec(c).unwrap(), rows);
    // A read in the middle, a read at the very end, a rewrite of the middle.
    let mut mid = vec![T::zero(); 5];
    store.read(c, 3, &mut mid).unwrap();
    assert_eq!(mid, &rows[3..8]);
    let mut last = vec![T::zero(); 1];
    store.read(c, rows.len() - 1, &mut last).unwrap();
    assert_eq!(last[0], rows[rows.len() - 1]);
    let patch: Vec<T> = rows[..4].to_vec();
    store.write(c, 10, &patch).unwrap();
    let mut back = store.to_vec(c).unwrap();
    assert_eq!(&back[10..14], &patch[..]);
    back[10..14].copy_from_slice(&rows[10..14]);
    assert_eq!(back, rows);
    c
}

#[test]
fn fq_v2_round_trips_on_mem_and_file() {
    let rows = rows_v2(1000, 1);
    round_trip(&mem(), &rows);
    round_trip(&file(), &rows);
}

#[test]
fn fq_v1_round_trips_on_mem_and_file() {
    let rows = rows_v1(1000, 2);
    round_trip(&mem(), &rows);
    round_trip(&file(), &rows);
}

#[test]
fn g1_round_trips_including_the_identity() {
    use midnight_curves::{G1Affine, G1Projective};
    use rand_core::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([7u8; 32]);
    let mut rows: Vec<G1Affine> = (0..50)
        .map(|_| G1Projective::random(&mut rng).into())
        .collect();
    rows[17] = G1Affine::identity();
    round_trip(&mem(), &rows);
    round_trip(&file(), &rows);

    use midnight_curves_v1::{G1Affine as G1Affine1, G1Projective as G1Projective1};
    let mut rows: Vec<G1Affine1> = (0..50)
        .map(|_| G1Projective1::random(&mut rng).into())
        .collect();
    rows[3] = G1Affine1::identity();
    round_trip(&mem(), &rows);
    round_trip(&file(), &rows);
}

#[test]
fn fq_encoding_is_the_raw_montgomery_form() {
    use midnight_curves::serde_traits::SerdeObject;
    for x in rows_v2(16, 3) {
        let mut out = [0u8; 32];
        x.encode(&mut out);
        assert_eq!(out.to_vec(), x.to_raw_bytes(), "encode is write_raw");
        assert_eq!(<Fq2 as Element>::decode(&out), x);
    }
    let mut z = [0xffu8; 32];
    <Fq2 as Element>::zero().encode(&mut z);
    assert_eq!(z, [0u8; 32], "zero is zero limbs");
    assert_eq!(<Fq1 as Element>::zero(), Fq1::ZERO);
    assert_eq!(<Fq2 as Element>::BYTES, pnp_store::FIELD_BYTES as usize);
    assert_eq!(<Fq1 as Element>::BYTES, pnp_store::FIELD_BYTES as usize);
}

#[test]
fn fq_memory_is_its_raw_form_and_the_store_reads_and_writes_it_directly() {
    // The direct path: a slice of `Fq` lends its memory as the encoding, on
    // both lines; the group does not (its raw form is a conversion), so it
    // keeps the stage.
    fn staged<T: Element>(rows: &[T]) -> Vec<u8> {
        let mut out = vec![0u8; rows.len() * T::BYTES];
        for (x, b) in rows.iter().zip(out.chunks_mut(T::BYTES)) {
            x.encode(b);
        }
        out
    }
    let rows2 = rows_v2(64, 5);
    let enc2 = staged(&rows2);
    assert_eq!(
        <Fq2 as Element>::as_raw_bytes(&rows2).expect("Fq's memory is its raw form"),
        &enc2[..]
    );
    let mut back2 = vec![Fq2::ZERO; rows2.len()];
    <Fq2 as Element>::as_raw_bytes_mut(&mut back2)
        .unwrap()
        .copy_from_slice(&enc2);
    assert_eq!(
        back2, rows2,
        "bytes written into the view are the elements decode would make"
    );
    let rows1 = rows_v1(64, 6);
    let enc1 = staged(&rows1);
    assert_eq!(
        <Fq1 as Element>::as_raw_bytes(&rows1).expect("the 0.7 line too"),
        &enc1[..]
    );
    let mut back1 = vec![Fq1::ZERO; rows1.len()];
    <Fq1 as Element>::as_raw_bytes_mut(&mut back1)
        .unwrap()
        .copy_from_slice(&enc1);
    assert_eq!(back1, rows1);
    assert!(
        <midnight_curves::G1Affine as Element>::as_raw_bytes(&[
            midnight_curves::G1Affine::identity()
        ])
        .is_none(),
        "the group stays staged"
    );
    assert!(
        <u8 as Element>::as_raw_bytes(&[1u8]).is_none()
            && <u64 as Element>::as_raw_bytes(&[1u64]).is_none()
    );
    // A column written through the store lands on the blob as the staged
    // encoding, byte for byte — the same scratch a build before the direct
    // path would have written and reads — and reads back through it.
    let blob = FileBlob::temp_in(temp_dir()).unwrap();
    let path = blob.path().unwrap().to_path_buf();
    let store: Store<Fq2> = Store::new(Box::new(blob));
    let rows = rows_v2(3000, 7);
    let c = store.create_from(&rows).unwrap();
    store.write(c, 100, &rows[..10]).unwrap();
    store.flush().unwrap();
    let layout = store.layout();
    let col = layout.iter().find(|l| l.id == c).unwrap();
    let mut on_disk = vec![0u8; rows.len() * 32];
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(&path).unwrap();
        f.seek(SeekFrom::Start(col.off)).unwrap();
        f.read_exact(&mut on_disk).unwrap();
    }
    let mut expect = rows.clone();
    expect[100..110].copy_from_slice(&rows[..10]);
    assert_eq!(on_disk, staged(&expect), "the blob holds encode's bytes");
    assert_eq!(store.to_vec(c).unwrap(), expect);
    let mut mid = vec![Fq2::ZERO; 7];
    store.read(c, 2995, &mut mid[..5]).unwrap();
    assert_eq!(&mid[..5], &expect[2995..3000]);
    assert_eq!(
        &mid[5..],
        &[Fq2::ZERO; 2][..],
        "a short read touches only its rows"
    );
    let (r, w) = store.io_bytes();
    assert_eq!(
        w,
        (rows.len() + 10) as u64 * 32,
        "the counters count the direct path"
    );
    assert_eq!(r, (rows.len() + 5) as u64 * 32);
}

#[test]
fn unwritten_rows_read_as_zero() {
    let store: Store<Fq2> = mem();
    let c = store.create(100).unwrap();
    assert_eq!(store.to_vec(c).unwrap(), vec![Fq2::ZERO; 100]);
    assert_eq!(store.io_bytes(), (0, 0), "zeros from memory, not the blob");

    // Written in the middle first: rows before are a gap the store fills,
    // rows after are still answered from memory.
    let rows = rows_v2(10, 4);
    store.write(c, 40, &rows).unwrap();
    let back = store.to_vec(c).unwrap();
    assert_eq!(&back[..40], &vec![Fq2::ZERO; 40][..]);
    assert_eq!(&back[40..50], &rows[..]);
    assert_eq!(&back[50..], &vec![Fq2::ZERO; 50][..]);
    let (r, w) = store.io_bytes();
    assert_eq!(w, 50 * 32, "the gap and the data");
    assert_eq!(r, 50 * 32, "only the extent is read");

    // Then earlier: no gap, no extent change.
    store.write(c, 5, &rows[..3]).unwrap();
    let back = store.to_vec(c).unwrap();
    assert_eq!(&back[5..8], &rows[..3]);
    assert_eq!(&back[8..40], &vec![Fq2::ZERO; 32][..]);
    assert_eq!(store.io_bytes().1, 53 * 32);
}

#[test]
fn read_wrapped_goes_round_the_end_and_round_again() {
    for store in [mem::<Fq2>(), file::<Fq2>()] {
        let rows = rows_v2(16, 5);
        let c = store.create_from(&rows).unwrap();
        for start in 0..16 {
            for len in [0, 1, 5, 16, 17, 40] {
                let mut got = vec![Fq2::ZERO; len];
                store.read_wrapped(c, start, &mut got).unwrap();
                let want: Vec<Fq2> = (0..len).map(|i| rows[(start + i) % 16]).collect();
                assert_eq!(got, want, "start {start} len {len}");
            }
        }
        // A start past the end is taken modulo the length too.
        let mut got = vec![Fq2::ZERO; 3];
        store.read_wrapped(c, 16 + 14, &mut got).unwrap();
        assert_eq!(got, vec![rows[14], rows[15], rows[0]]);
    }
}

#[test]
fn release_then_create_reuses_the_bytes_and_reads_zero() {
    let store: Store<Fq2> = mem();
    let n = 4096; // 128 KiB: two aligned units
    let a = store.create_from(&rows_v2(n, 6)).unwrap();
    let footprint = store.reserved();
    assert_eq!(footprint, n as u64 * 32);
    assert_eq!(store.bytes(), footprint);

    store.release(a);
    assert_eq!(store.bytes(), 0);
    assert_eq!(store.high_water(), footprint);
    assert_eq!(store.reserved(), footprint, "parked, not returned");

    // Same size: the parked region, and it reads as zero, not as `a`.
    let b = store.create(n).unwrap();
    assert_ne!(a, b, "ids are never reused");
    assert_eq!(store.reserved(), footprint, "no new bytes on the blob");
    assert_eq!(store.to_vec(b).unwrap(), vec![Fq2::ZERO; n]);
    let (r0, _) = store.io_bytes();
    let mut one = [Fq2::ZERO];
    store.read(b, n - 1, &mut one).unwrap();
    assert_eq!(
        store.io_bytes().0,
        r0,
        "an unwritten reused row costs no read"
    );

    // `n − 1` rows is the same size class; `n + 1` is not.
    store.release(b);
    let c = store.create(n - 1).unwrap();
    assert_eq!(store.reserved(), footprint);
    store.release(c);
    assert_eq!(
        store.high_water(),
        footprint,
        "the peak so far was `a` alone"
    );
    // Three units, and the parked two touch the end of the reserved space:
    // they are grown into, not skipped (the earlier allocator appended after
    // them, at five units).
    let d = store.create(n + 1).unwrap();
    assert_eq!(
        store.reserved(),
        3 * COLUMN_ALIGN,
        "the top region grown, not skipped"
    );
    assert_eq!(store.bytes(), 3 * COLUMN_ALIGN);
    assert_eq!(store.high_water(), 3 * COLUMN_ALIGN, "and now `d`");
    store.release(d);
}

#[test]
fn the_free_list_is_first_fit_lowest_with_neighbours_merged() {
    let store: Store<Fq2> = mem();
    let unit = 2048; // one aligned unit at 32 B
                     // Five columns of one unit, then release the middle three: one parked
                     // region of three units, not three of one.
    let cols: Vec<_> = (0..5).map(|_| store.create(unit).unwrap()).collect();
    assert_eq!(store.reserved(), 5 * COLUMN_ALIGN);
    store.release(cols[2]);
    store.release(cols[1]);
    store.release(cols[3]);
    // A two-unit column takes the low end of the merged region ...
    let two = store.create(2 * unit).unwrap();
    assert_eq!(store.reserved(), 5 * COLUMN_ALIGN, "no new space");
    assert_eq!(
        store.layout().iter().find(|l| l.id == two).unwrap().off,
        COLUMN_ALIGN
    );
    // ... a one-unit column the unit left of it ...
    let one = store.create(unit).unwrap();
    assert_eq!(store.reserved(), 5 * COLUMN_ALIGN);
    assert_eq!(
        store.layout().iter().find(|l| l.id == one).unwrap().off,
        3 * COLUMN_ALIGN
    );
    // ... and the next needs new space.
    let more = store.create(unit).unwrap();
    assert_eq!(store.reserved(), 6 * COLUMN_ALIGN);
    // Release the top two and the one below them: one region at the top,
    // which a four-unit column grows into rather than skipping.
    store.release(more);
    store.release(cols[4]);
    store.release(one);
    let four = store.create(4 * unit).unwrap();
    assert_eq!(
        store.layout().iter().find(|l| l.id == four).unwrap().off,
        3 * COLUMN_ALIGN
    );
    assert_eq!(
        store.reserved(),
        7 * COLUMN_ALIGN,
        "three parked units grown by one"
    );
    // The lowest fitting region wins even when a higher one fits exactly:
    // release the first column (one unit at 0) and `two` (two units at 1):
    // merged, three units at 0; then a one-unit request lands at 0.
    store.release(cols[0]);
    store.release(two);
    let low = store.create(unit).unwrap();
    assert_eq!(store.layout().iter().find(|l| l.id == low).unwrap().off, 0);
    assert_eq!(store.reserved(), 7 * COLUMN_ALIGN);
    // Everything released: the whole blob is one parked region and the
    // next column of any size starts at 0.
    store.release(low);
    store.release(four);
    assert_eq!(store.bytes(), 0);
    let big = store.create(10 * unit).unwrap();
    assert_eq!(store.layout().iter().find(|l| l.id == big).unwrap().off, 0);
    assert_eq!(
        store.reserved(),
        10 * COLUMN_ALIGN,
        "grown from 7 to 10 units, not 17"
    );
    assert_eq!(
        store.to_vec(big).unwrap(),
        vec![Fq2::ZERO; 10 * unit],
        "and it reads as zero"
    );
}

#[test]
fn high_water_and_io_bytes_count_exactly() {
    let store: Store<Fq1> = mem();
    let n = 2048; // one aligned unit at 32 B
    let unit = n as u64 * 32;
    assert_eq!(unit, COLUMN_ALIGN);
    let a = store.create_from(&rows_v1(n, 7)).unwrap();
    let b = store.create_from(&rows_v1(n, 8)).unwrap();
    let c = store.create(n).unwrap();
    assert_eq!(store.bytes(), 3 * unit);
    assert_eq!(store.high_water(), 3 * unit);
    assert_eq!(store.io_bytes(), (0, 2 * unit));
    store.release(b);
    store.release(c);
    assert_eq!(store.bytes(), unit);
    assert_eq!(store.high_water(), 3 * unit);
    let _ = store.to_vec(a).unwrap();
    let mut half = vec![Fq1::ZERO; n / 2];
    store.read(a, n / 2, &mut half).unwrap();
    assert_eq!(store.io_bytes(), (unit + unit / 2, 2 * unit));
    // A tiny column still costs one aligned unit and reads/writes only its rows.
    let t = store.create_from(&rows_v1(3, 9)).unwrap();
    assert_eq!(store.bytes(), 2 * unit);
    assert_eq!(store.io_bytes(), (unit + unit / 2, 2 * unit + 3 * 32));
    let _ = store.to_vec(t).unwrap();
    assert_eq!(
        store.io_bytes(),
        (unit + unit / 2 + 3 * 32, 2 * unit + 3 * 32)
    );
}

#[test]
fn out_of_range_and_released_are_errors() {
    let store: Store<Fq2> = mem();
    let c = store.create(10).unwrap();
    let mut buf = vec![Fq2::ZERO; 4];
    assert!(store.read(c, 8, &mut buf).is_err());
    assert!(store.write(c, 8, &buf).is_err());
    store.release(c);
    assert!(store.read(c, 0, &mut buf).is_err());
    assert!(store.write(c, 0, &buf).is_err());
}

/// A memory blob that cannot grow says so and keeps what it holds (on
/// wasm32 the abort was a trap that condemned the instance).
#[test]
fn mem_blob_that_cannot_grow_is_an_error() {
    let blob = MemBlob::new();
    blob.write_at(0, &[1, 2, 3]).unwrap();
    let e = blob.set_len(usize::MAX as u64 / 2).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::OutOfMemory, "{e}");
    assert_eq!(blob.len(), 3);
    blob.set_len(5).unwrap();
    let mut got = [9u8; 5];
    blob.read_at(0, &mut got).unwrap();
    assert_eq!(got, [1, 2, 3, 0, 0]);
    blob.set_len(2).unwrap();
    assert_eq!(blob.len(), 2);
}

#[test]
fn file_blob_temp_is_named_and_unlinked_on_drop() {
    let blob = FileBlob::temp_in(temp_dir()).unwrap();
    let path = blob.path().unwrap().to_path_buf();
    assert!(path.exists());
    assert!(path
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("pnp-store-"));
    blob.write_at(100, &[1, 2, 3]).unwrap();
    assert_eq!(blob.len(), 103, "a write past the end extends");
    let mut back = [0u8; 3];
    blob.read_at(100, &mut back).unwrap();
    assert_eq!(back, [1, 2, 3]);
    let mut zeros = [9u8; 4];
    blob.read_at(0, &mut zeros).unwrap();
    assert_eq!(zeros, [0; 4], "the hole reads as zero");
    assert!(
        blob.read_at(101, &mut back).is_err(),
        "past the end is an error, not short"
    );
    blob.set_len(50).unwrap();
    assert_eq!(blob.len(), 50);
    drop(blob);
    assert!(!path.exists(), "unlinked on drop");
}

#[test]
fn file_blob_open_and_read_only() {
    let dir = temp_dir();
    let path = dir.join(format!(
        "pnp-store-test-{}-{}.blob",
        std::process::id(),
        line!()
    ));
    std::fs::write(&path, [5u8; 40]).unwrap();
    {
        let rw = FileBlob::open(&path).unwrap();
        assert_eq!(rw.len(), 40, "length from the file");
        rw.write_at(40, &[6u8; 8]).unwrap();
        assert_eq!(rw.len(), 48);
    }
    let ro = FileBlob::open_read_only(&path).unwrap();
    assert_eq!(ro.len(), 48);
    let mut b = [0u8; 8];
    ro.read_at(40, &mut b).unwrap();
    assert_eq!(b, [6u8; 8]);
    assert_eq!(
        ro.write_at(0, &[1]).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        ro.set_len(1).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    drop(ro);
    assert!(path.exists(), "an opened path is not the blob's to unlink");
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_store_is_sync_and_reads_from_many_threads() {
    fn sync<T: Send + Sync>() {}
    sync::<Store<Fq2>>();
    sync::<Store<midnight_curves_v1::G1Affine>>();
    sync::<pnp_store::SealedBlob<FileBlob>>();
    sync::<pnp_store::SealedBlob<MemBlob>>();
    let store: Store<Fq2> = file();
    let rows = rows_v2(10_000, 10);
    let c = store.create_from(&rows).unwrap();
    std::thread::scope(|s| {
        for t in 0..8 {
            let store = &store;
            let rows = &rows;
            s.spawn(move || {
                let mut buf = vec![Fq2::ZERO; 1000];
                for _ in 0..20 {
                    store.read(c, t * 1000, &mut buf).unwrap();
                    assert_eq!(buf, &rows[t * 1000..(t + 1) * 1000]);
                }
            });
        }
    });
}

#[test]
fn a_persistent_store_reopens_from_its_layout_with_the_same_ids() {
    use pnp_store::ColumnLayout;
    let dir = temp_dir();
    let path = dir.join(format!(
        "pnp-store-test-{}-{}.index",
        std::process::id(),
        line!()
    ));
    std::fs::write(&path, []).unwrap();
    let rows_a = rows_v2(3000, 30);
    let rows_b = rows_v2(2048, 31);
    let (layout, a, b, partial) = {
        let store: Store<Fq2> = Store::new(Box::new(FileBlob::open(&path).unwrap()));
        let gone = store.create(10).unwrap();
        let a = store.create_from(&rows_a).unwrap();
        let b = store.create_from(&rows_b).unwrap();
        store.release(gone);
        let partial = store.create(500).unwrap();
        store.write(partial, 0, &rows_a[..100]).unwrap();
        (store.layout(), a, b, partial)
    };
    assert_eq!(layout.len(), 3);
    assert_eq!(
        layout[0],
        ColumnLayout {
            id: a,
            off: COLUMN_ALIGN,
            len: 3000,
            extent: 3000
        }
    );
    assert_eq!(
        layout[1],
        ColumnLayout {
            id: b,
            off: 3 * COLUMN_ALIGN,
            len: 2048,
            extent: 2048
        }
    );
    // `partial` took the released column's unit at offset 0: exact-size reuse.
    assert_eq!(
        layout[2],
        ColumnLayout {
            id: partial,
            off: 0,
            len: 500,
            extent: 100
        }
    );

    // The next process has only the numbers: the layout rebuilt from them
    // through `ColId::from_raw` / `ColumnLayout::from_raw` is the same layout
    // and reopens the same columns under the same ids.
    let raw: Vec<(u32, u64, usize, usize)> = layout.iter().map(|l| l.to_raw()).collect();
    let rebuilt: Vec<ColumnLayout> = raw
        .iter()
        .map(|&(id, off, len, extent)| ColumnLayout::from_raw(id, off, len, extent))
        .collect();
    assert_eq!(rebuilt, layout);
    assert_eq!(ColId::from_raw(a.raw()), a);
    assert_eq!(ColId::from_raw(partial.raw()), partial);
    let store: Store<Fq2> =
        Store::open(Box::new(FileBlob::open(&path).unwrap()), &rebuilt).unwrap();
    assert_eq!(store.to_vec(ColId::from_raw(a.raw())).unwrap(), rows_a);
    assert_eq!(store.to_vec(b).unwrap(), rows_b);
    let p = store.to_vec(partial).unwrap();
    assert_eq!(&p[..100], &rows_a[..100]);
    assert_eq!(&p[100..], &vec![Fq2::ZERO; 400][..]);
    assert_eq!(store.layout(), layout, "the same layout again");
    assert_eq!(store.bytes(), 4 * COLUMN_ALIGN);
    assert_eq!(store.reserved(), 4 * COLUMN_ALIGN);
    // New columns land after everything the layout named, under fresh ids.
    let c = store.create(1).unwrap();
    assert!(c.raw() > partial.raw());
    assert_eq!(store.layout().last().unwrap().off, 4 * COLUMN_ALIGN);
    assert_eq!(store.io_bytes(), ((3000 + 2048 + 100) * 32, 0));

    // A layout that does not fit the shape is refused.
    let bad = [ColumnLayout {
        id: a,
        off: 1,
        len: 3000,
        extent: 3000,
    }];
    assert!(Store::<Fq2>::open(Box::new(MemBlob::new()), &bad).is_err());
    let bad = [ColumnLayout {
        id: a,
        off: 0,
        len: 10,
        extent: 11,
    }];
    assert!(Store::<Fq2>::open(Box::new(MemBlob::new()), &bad).is_err());
    let bad = [layout[0], layout[0]];
    assert!(Store::<Fq2>::open(Box::new(MemBlob::new()), &bad).is_err());
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn empty_reads_and_writes_change_nothing() {
    let store: Store<Fq2> = mem();
    let c = store.create(100).unwrap();
    store.write(c, 100, &[]).unwrap();
    store.read(c, 100, &mut []).unwrap();
    assert_eq!(store.io_bytes(), (0, 0), "no gap fill for an empty write");
    assert!(store.write(c, 101, &[]).is_err(), "but still bounded");
    let blob = MemBlob::new();
    blob.write_at(1000, &[]).unwrap();
    assert_eq!(blob.len(), 0);
}

#[test]
fn the_pool_lends_buffers_back_zeroed_and_drains() {
    let store: Store<Fq2> = mem();
    // Fresh: a zeroed buffer of the asked length, and nothing pooled.
    let mut a = store.take_buf(100);
    assert_eq!(a.len(), 100);
    assert!(a.iter().all(|x| *x == Fq2::ZERO));
    assert_eq!(store.pooled_bytes(), 0);
    a.iter_mut().for_each(|x| *x = Fq2::ONE);
    let cap_a = a.capacity();
    store.give_buf(a);
    assert_eq!(store.pooled_bytes(), cap_a as u64 * 32);
    // Taken again at a smaller length: the same allocation, zeroed.
    let b = store.take_buf(40);
    assert_eq!(b.len(), 40);
    assert_eq!(b.capacity(), cap_a);
    assert!(b.iter().all(|x| *x == Fq2::ZERO));
    assert_eq!(store.pooled_bytes(), 0);
    // Best fit: of two pooled buffers the smaller that holds the request.
    let big = store.take_buf(1000);
    store.give_buf(big);
    store.give_buf(b);
    let c = store.take_buf(30);
    assert_eq!(
        c.capacity(),
        cap_a,
        "the 100-row buffer, not the 1000-row one"
    );
    let d = store.take_buf(500);
    assert!(d.capacity() >= 1000);
    assert_eq!(store.pooled_bytes(), 0);
    store.give_buf(c);
    store.give_buf(d);
    assert!(store.pooled_bytes() > 0);
    store.drain_buffers();
    assert_eq!(store.pooled_bytes(), 0);
    // Empty vectors are not pooled.
    store.give_buf(Vec::new());
    assert_eq!(store.pooled_bytes(), 0);
    // `Fq` reads and writes go straight between the slice and the blob
    // (`Element::as_raw_bytes`): no stage is ever taken.
    let col = store.create_from(&rows_v2(3000, 1)).unwrap();
    for _ in 0..3 {
        let _ = store.to_vec(col).unwrap();
    }
    assert_eq!(store.pooled_bytes(), 0, "the direct path pools no stage");
    // A type without the raw view stages through pooled bytes: one stage
    // after the first I/O, no more after many.
    let bytes: Store<u8> = mem();
    let col = bytes.create_from(&vec![7u8; 3000]).unwrap();
    let after_one = bytes.pooled_bytes();
    assert!(after_one > 0);
    for _ in 0..50 {
        let _ = bytes.to_vec(col).unwrap();
    }
    assert_eq!(bytes.pooled_bytes(), after_one);
    bytes.drain_buffers();
    assert_eq!(bytes.pooled_bytes(), 0);
}
