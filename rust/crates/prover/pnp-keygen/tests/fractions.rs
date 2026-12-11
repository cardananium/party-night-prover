use ff::Field;
use pnp_keygen::core::{resolve_fractions, SparseFractions};

fn check<F: Field + From<u64>>() {
    let cells = vec![
        vec![
            (F::from(12), Some(F::from(3))),
            (F::ZERO, Some(F::from(7))),
            (F::from(8), Some(F::ZERO)),
            (F::from(9), Some(F::ONE)),
            (F::from(11), None),
        ],
        vec![],
    ];
    let expected: Vec<Vec<F>> = cells
        .iter()
        .map(|c| {
            c.iter()
                .map(|(n, d)| *n * d.map(|d| d.invert().unwrap_or(F::ZERO)).unwrap_or(F::ONE))
                .collect()
        })
        .collect();
    assert_eq!(resolve_fractions(cells.clone()), expected);
    let mut values: Vec<Vec<F>> = cells.iter().map(|c| vec![F::ZERO; c.len()]).collect();
    let mut sparse = SparseFractions::default();
    for (column, row) in [(0, 0), (0, 4)] {
        values[column][row] = sparse.assign(column, row, F::from(37), Some(F::from(5)));
    }
    for (column, cells) in cells.iter().enumerate() {
        for (row, (n, d)) in cells.iter().enumerate() {
            values[column][row] = sparse.assign(column, row, *n, *d);
        }
    }
    assert_eq!(
        sparse.len(),
        1,
        "overwritten and trivial denominators must disappear"
    );
    sparse.resolve(&mut values);
    assert_eq!(values, expected);
}

#[test]
fn fractions_v1() {
    check::<midnight_curves_v1::Fq>();
}
#[test]
fn fractions_v2() {
    check::<midnight_curves::Fq>();
}
