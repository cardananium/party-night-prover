//! `PagedAdvice` against a `Vec<Vec<F>>` model — writes, updates, the tail,
//! untouched pages reading as zero, never-assigned columns — and the
//! page-switch count under a floor-planner-shaped write pattern and under
//! random rows (run with `--nocapture` for the table).

mod stream_common;

use ff::{Field, PrimeField};
use pnp_prover::stream::PagedAdvice;
use pnp_store::{Element, PAGE_ROWS};
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use stream_common::mem_store;

fn model<F: PrimeField + Element + Send + Sync>() {
    let store = mem_store::<F>();
    let mut rng = ChaCha20Rng::from_seed([51; 32]);
    let n = 1usize << 12;
    let cols = 4;
    // Small pages so evictions happen: 16 pages a column, 2 resident.
    let mut cache = PagedAdvice::with_pages(&store, n, cols, 256, 2);
    let mut model: Vec<Vec<F>> = vec![vec![F::ZERO; n]; cols];
    let mut written: Vec<Vec<bool>> = vec![vec![false; n]; cols];
    // Column 3 is never assigned.
    for _ in 0..20_000 {
        let c = rng.next_u64() as usize % 3;
        let r = rng.next_u64() as usize % (n - 7);
        match rng.next_u64() % 3 {
            0 => {
                let v = F::random(&mut rng);
                cache.set(c, r, v).unwrap();
                model[c][r] = v;
            }
            1 => {
                let f = F::random(&mut rng);
                cache.update(c, r, |x| *x *= f).unwrap();
                model[c][r] *= f;
            }
            _ => {
                assert_eq!(cache.get(c, r).unwrap(), model[c][r], "get {c} {r}");
            }
        }
        written[c][r] = true;
    }
    // A read of a page never written costs no page load beyond its own and
    // reads zero.
    assert_eq!(cache.get(2, n - 1).unwrap(), F::ZERO);
    assert_eq!(cache.get(3, 5).unwrap(), F::ZERO);
    // The tail, per column in ascending order, as the phase loop draws it.
    for (c, col) in model.iter_mut().enumerate().take(3) {
        let tail: Vec<F> = (0..7).map(|_| F::random(&mut rng)).collect();
        cache.write_tail(c, n - 7, &tail).unwrap();
        col[n - 7..].copy_from_slice(&tail);
    }
    let ids = cache.flush_all().unwrap();
    assert_eq!(ids.len(), cols);
    for c in 0..3 {
        assert_eq!(
            store.to_vec(ids[c].unwrap()).unwrap(),
            model[c],
            "column {c}"
        );
    }
    assert!(
        ids[3].is_none(),
        "never-assigned column has no store column"
    );
    let z = cache.column(3).unwrap();
    assert_eq!(
        store.to_vec(z).unwrap(),
        model[3],
        "never-assigned column is zeros"
    );
    assert_eq!(cache.flush_all().unwrap()[3], Some(z));
    // Writing after a flush and flushing again still lands.
    cache.set(0, 3, F::from(77u64)).unwrap();
    model[0][3] = F::from(77u64);
    let ids2 = cache.flush_all().unwrap();
    assert_eq!(ids2[0], ids[0]);
    assert_eq!(store.to_vec(ids[0].unwrap()).unwrap(), model[0]);
    assert!(
        cache.page_switches() > 16 * 3,
        "pages were evicted and refetched: {}",
        cache.page_switches()
    );

    // The standard shape at k ≤ 15: one page is the column, one switch per
    // touched column, whatever the order.
    let mut cache = PagedAdvice::new(&store, n, 2);
    assert_eq!(cache.page_rows(), n);
    for _ in 0..1000 {
        let r = rng.next_u64() as usize % n;
        cache.set(0, r, F::ONE).unwrap();
        cache.set(1, n - 1 - r, F::ONE).unwrap();
    }
    assert_eq!(cache.page_switches(), 2);
    let ids = cache.flush_all().unwrap();
    assert!(ids.iter().all(Option::is_some));
    // At k > 15 the page is PAGE_ROWS.
    let cache = PagedAdvice::<F>::new(&store, 1 << 17, 1);
    assert_eq!(cache.page_rows(), PAGE_ROWS);
}

#[test]
fn paged_advice_model_v1() {
    model::<midnight_curves_v1::Fq>();
}

#[test]
fn paged_advice_model_v2() {
    model::<midnight_curves::Fq>();
}

/// The write pattern of `SingleChipLayouter::assign_region`: each region
/// starts at the high-water of the columns it touches and advances them, so
/// region starts are monotone per column and jump across columns; rows
/// inside a region are assigned in any order. Region heights up to `max_h`.
fn floor_planner(
    n: usize,
    cols: usize,
    max_h: usize,
    rng: &mut ChaCha20Rng,
) -> Vec<(usize, usize)> {
    let usable = n - 7;
    let mut high = vec![0usize; cols];
    let mut writes = Vec::new();
    loop {
        let h = 1 + rng.next_u64() as usize % max_h;
        let mut subset: Vec<usize> = (0..cols)
            .filter(|_| rng.next_u64().is_multiple_of(2))
            .collect();
        if subset.is_empty() {
            subset.push(rng.next_u64() as usize % cols);
        }
        let start = subset.iter().map(|&c| high[c]).max().unwrap();
        if start + h > usable {
            break;
        }
        for &c in &subset {
            let mut rows: Vec<usize> = (start..start + h).collect();
            // Shuffle: the gadget's own order inside the region.
            for i in (1..rows.len()).rev() {
                rows.swap(i, rng.next_u64() as usize % (i + 1));
            }
            for r in rows {
                writes.push((c, r));
            }
            high[c] = start + h;
        }
    }
    writes
}

fn measure<F: Field + Element + Send + Sync>(
    name: &str,
    n: usize,
    cols: usize,
    page_rows: usize,
    pages: usize,
    writes: &[(usize, usize)],
) -> (u64, u64) {
    let store = mem_store::<F>();
    let mut cache = PagedAdvice::with_pages(&store, n, cols, page_rows, pages);
    let mut touched: Vec<Vec<bool>> = vec![vec![false; n.div_ceil(page_rows)]; cols];
    for &(c, r) in writes {
        cache.set(c, r, F::ONE).unwrap();
        touched[c][r / page_rows] = true;
    }
    cache.flush_all().unwrap();
    let distinct: u64 = touched
        .iter()
        .map(|t| t.iter().filter(|x| **x).count() as u64)
        .sum();
    let switches = cache.page_switches();
    println!(
        "| {name} | 2^{} | {cols} | 2^{} | {pages} | {} | {distinct} | {switches} | {} |",
        n.trailing_zeros(),
        page_rows.trailing_zeros(),
        writes.len(),
        switches - distinct
    );
    (switches, distinct)
}

#[test]
fn paged_advice_switches() {
    type F = midnight_curves::Fq;
    let mut rng = ChaCha20Rng::from_seed([52; 32]);
    let n = 1usize << 17;
    let cols = 9;
    println!(
        "| pattern | n | cols | page | slots | writes | distinct pages | switches | refetches |"
    );
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    for &max_h in &[6usize, 255] {
        let writes = floor_planner(n, cols, max_h, &mut rng);
        let name = format!("floor planner, regions ≤ {max_h}");
        for &(page, slots) in &[
            (1usize << 15, 1usize),
            (1 << 15, 2),
            (1 << 12, 1),
            (1 << 12, 2),
            (1 << 10, 1),
            (1 << 10, 2),
            (1 << 10, 4),
        ] {
            let (switches, distinct) = measure::<F>(&name, n, cols, page, slots, &writes);
            if slots >= 2 {
                assert_eq!(
                    switches, distinct,
                    "{name}: two pages per column never refetch"
                );
            }
        }
    }
    // Random rows: every write is a switch. (At 2^15-row pages this moves a
    // 1 MiB page per write and is slow in a debug build; measured once —
    // 20 000 writes, 36 pages, 10 072 switches — and left out here.)
    let random: Vec<(usize, usize)> = (0..5_000)
        .map(|_| (rng.next_u64() as usize % cols, rng.next_u64() as usize % n))
        .collect();
    for &(page, slots) in &[(1usize << 12, 2usize), (1 << 10, 2)] {
        let (switches, distinct) = measure::<F>("random rows", n, cols, page, slots, &random);
        assert!(
            switches > 3 * distinct,
            "random rows thrash: {switches} switches, {distinct} pages"
        );
    }
}
