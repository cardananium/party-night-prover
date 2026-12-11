//! The passes against their naive twins: the same rows, in the stated order,
//! at every block size — including the ones that do not divide `n`.

mod common;

use common::*;
use ff::Field;
use pnp_store::{
    for_each_block, for_each_window, for_each_window_across, map_into, map_into_across, rev_blocks,
    MemBlob, Store,
};

fn mem() -> Store<Fq2> {
    Store::new(Box::new(MemBlob::new()))
}

#[test]
fn for_each_block_visits_every_row_once_bottom_up_and_writes_back_on_true() {
    let store = mem();
    let rows = rows_v2(100, 1);
    let c = store.create_from(&rows).unwrap();
    for block in [1, 3, 7, 32, 50, 100, 1000] {
        let mut seen = Vec::new();
        let mut starts = Vec::new();
        for_each_block(&store, c, block, |start, b| {
            starts.push(start);
            assert_eq!(b.len(), block.min(100 - start));
            seen.extend_from_slice(b);
            false
        })
        .unwrap();
        assert_eq!(seen, rows, "block {block}");
        assert_eq!(starts, (0..100).step_by(block).collect::<Vec<_>>());
    }
    // Write back: double every row, in two passes of different block sizes,
    // then check it read through the store rather than through the buffer.
    for_each_block(&store, c, 9, |_, b| {
        b.iter_mut().for_each(|x| *x = x.double());
        true
    })
    .unwrap();
    let want: Vec<Fq2> = rows.iter().map(|x| x.double()).collect();
    assert_eq!(store.to_vec(c).unwrap(), want);
    // A `false` pass changes nothing on the store however it scribbles.
    for_each_block(&store, c, 9, |_, b| {
        b.iter_mut().for_each(|x| *x = Fq2::ONE);
        false
    })
    .unwrap();
    assert_eq!(store.to_vec(c).unwrap(), want);
    assert!(for_each_block(&store, c, 0, |_, _| false).is_err());
}

#[test]
fn rev_blocks_is_for_each_block_reversed() {
    let store = mem();
    let rows = rows_v2(100, 2);
    let c = store.create_from(&rows).unwrap();
    for block in [1, 3, 7, 32, 50, 100, 1000] {
        let mut up = Vec::new();
        for_each_block(&store, c, block, |start, b| {
            up.push((start, b.to_vec()));
            false
        })
        .unwrap();
        let mut down = Vec::new();
        rev_blocks(&store, c, block, |start, b| {
            down.push((start, b.to_vec()));
            false
        })
        .unwrap();
        up.reverse();
        assert_eq!(up, down, "block {block}");
        assert_eq!(down[0].0, (100 - 1) / block * block, "the top block first");
    }
    // A Horner pass: the carried value across blocks, top down, equals the
    // resident evaluation.
    let x = Fq2::from(7u64);
    let want = rows.iter().rev().fold(Fq2::ZERO, |acc, a| acc * x + a);
    for block in [1, 6, 100] {
        let mut acc = Fq2::ZERO;
        rev_blocks(&store, c, block, |_, b| {
            for a in b.iter().rev() {
                acc = acc * x + a;
            }
            false
        })
        .unwrap();
        assert_eq!(acc, want, "block {block}");
    }
}

/// The naive twin: every column, every row of the band, one modulo.
fn naive_band(col: &[Fq2], start: usize, len: usize, reach: usize) -> Vec<Fq2> {
    let n = col.len();
    (0..len + 2 * reach)
        .map(|i| col[(start + i + n * (reach / n + 1) - reach) % n])
        .collect()
}

#[test]
fn for_each_window_bands_equal_a_naive_wrapped_gather() {
    let store = mem();
    let n = 16;
    let cols: Vec<Vec<Fq2>> = (0..3).map(|i| rows_v2(n, 10 + i)).collect();
    let ids: Vec<_> = cols.iter().map(|c| store.create_from(c).unwrap()).collect();
    for block in [1, 3, 4, 8, 16, 32] {
        for reach in [0, 1, 6, 7, 8, 16, 20] {
            let mut starts = Vec::new();
            for_each_window(&store, &ids, block, reach, |start, bands| {
                starts.push(start);
                let len = block.min(n - start);
                assert_eq!(bands.len(), 3);
                for (band, col) in bands.iter().zip(&cols) {
                    assert_eq!(band.len(), len + 2 * reach);
                    assert_eq!(
                        band,
                        &naive_band(col, start, len, reach),
                        "block {block} reach {reach} start {start}"
                    );
                    // The window's own rows sit at `reach..reach + len`.
                    assert_eq!(&band[reach..reach + len], &col[start..start + len]);
                }
            })
            .unwrap();
            assert_eq!(starts, (0..n).step_by(block).collect::<Vec<_>>());
        }
    }
    // A rotation of −7 at row 0 reads row n − 7: the wrap-around a window must
    // handle.
    for_each_window(&store, &ids[..1], 4, 7, |start, bands| {
        if start == 0 {
            assert_eq!(bands[0][0], cols[0][n - 7]);
            assert_eq!(bands[0][7], cols[0][0]);
        }
    })
    .unwrap();
    // No columns: nothing to do, no error. Unequal lengths: an error.
    for_each_window(&store, &[], 4, 1, |_, _| panic!("no window")).unwrap();
    let odd = store.create(5).unwrap();
    assert!(for_each_window(&store, &[ids[0], odd], 4, 1, |_, _| {}).is_err());
}

#[test]
fn map_into_sums_columns_in_place_and_from_nothing() {
    let store = mem();
    let n = 50;
    let a = rows_v2(n, 20);
    let b = rows_v2(n, 21);
    let ia = store.create_from(&a).unwrap();
    let ib = store.create_from(&b).unwrap();
    let want: Vec<Fq2> = a.iter().zip(&b).map(|(x, y)| x + y).collect();
    for block in [1, 7, 50, 64] {
        let dst = store.create(n).unwrap();
        map_into(&store, &[ia, ib], dst, block, |start, ins, out| {
            assert_eq!(ins.len(), 2);
            assert_eq!(ins[0].len(), out.len());
            assert_eq!(out.len(), block.min(n - start));
            for (i, o) in out.iter_mut().enumerate() {
                *o = ins[0][i] + ins[1][i];
            }
        })
        .unwrap();
        assert_eq!(store.to_vec(dst).unwrap(), want, "block {block}");
        store.release(dst);
    }
    // In place: `dst` is a source.
    map_into(&store, &[ia], ia, 8, |_, ins, out| {
        for (i, o) in out.iter_mut().enumerate() {
            *o = ins[0][i].square();
        }
    })
    .unwrap();
    assert_eq!(
        store.to_vec(ia).unwrap(),
        a.iter().map(|x| x.square()).collect::<Vec<_>>()
    );
    // From nothing: a geometric sequence by row number.
    let g = store.create(n).unwrap();
    let w = Fq2::from(3u64);
    map_into(&store, &[], g, 16, |start, ins, out| {
        assert!(ins.is_empty());
        let mut p = w.pow_vartime([start as u64]);
        for o in out.iter_mut() {
            *o = p;
            p *= w;
        }
    })
    .unwrap();
    let mut want = Vec::new();
    let mut p = Fq2::ONE;
    for _ in 0..n {
        want.push(p);
        p *= w;
    }
    assert_eq!(store.to_vec(g).unwrap(), want);
    let short = store.create(3).unwrap();
    assert!(map_into(&store, &[ia], short, 8, |_, _, _| {}).is_err());
}

#[test]
fn across_stores_is_the_same_pass_with_columns_from_two_places() {
    let index = mem();
    let scratch = mem();
    let n = 64;
    let key = rows_v2(n, 40);
    let wit = rows_v2(n, 41);
    let ik = index.create_from(&key).unwrap();
    let iw = scratch.create_from(&wit).unwrap();
    // Windows: the key's column beside the witness's, the same bands as the
    // single-store pass gives when both sit in one store.
    let both = mem();
    let bk = both.create_from(&key).unwrap();
    let bw = both.create_from(&wit).unwrap();
    for block in [5, 16, 64] {
        let mut one = Vec::new();
        for_each_window(&both, &[bk, bw], block, 7, |s, b| one.push((s, b.to_vec()))).unwrap();
        let mut two = Vec::new();
        for_each_window_across(&[(&index, ik), (&scratch, iw)], block, 7, |s, b| {
            two.push((s, b.to_vec()))
        })
        .unwrap();
        assert_eq!(one, two, "block {block}");
    }
    // Map: a key column into a scratch column, twisted by row.
    let dst = scratch.create(n).unwrap();
    let w = Fq2::from(5u64);
    map_into_across(
        &[(&index, ik), (&scratch, iw)],
        (&scratch, dst),
        10,
        |start, ins, out| {
            let mut p = w.pow_vartime([start as u64]);
            for (i, o) in out.iter_mut().enumerate() {
                *o = ins[0][i] * p + ins[1][i];
                p *= w;
            }
        },
    )
    .unwrap();
    let mut p = Fq2::ONE;
    let want: Vec<Fq2> = key
        .iter()
        .zip(&wit)
        .map(|(k, x)| {
            let v = k * p + x;
            p *= w;
            v
        })
        .collect();
    assert_eq!(scratch.to_vec(dst).unwrap(), want);
    assert_eq!(index.io_bytes().1, n as u64 * 32, "the index was only read");
}
