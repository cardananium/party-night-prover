//! Geometry of the paged prover when a native accelerator has a known cap.
//! Independent of the JS/C interface. The host serializes backend replacement
//! against active jobs; each proof takes one snapshot.
use std::sync::atomic::{AtomicU64, Ordering};

static GPU_BYTES: AtomicU64 = AtomicU64::new(0);

/// Publish a native Metal/Vulkan cap, or zero when routing to CPU.
pub fn set_gpu_bytes(bytes: u64) {
    GPU_BYTES.store(bytes, Ordering::Release);
}

pub(crate) fn gpu_bytes() -> u64 {
    if pnp_accel::cpu_forced() {
        0
    } else {
        GPU_BYTES.load(Ordering::Acquire)
    }
}

pub(crate) fn fft_rows(original: usize, bytes: u64) -> usize {
    if bytes == 0 || std::env::var("PNP_NATIVE_NTT").as_deref() == Ok("off") {
        return original;
    }
    let setting = std::env::var("PNP_NATIVE_BLOCK").unwrap_or_default();
    if setting == "off" {
        return original;
    }
    let top = setting
        .parse::<u32>()
        .ok()
        .filter(|k| (13..=30).contains(k))
        .unwrap_or(30);
    (13..=original.ilog2().min(top))
        .rev()
        .find(|&k| pnp_domain::device::native_ntt_bytes(k, true).is_some_and(|need| need <= bytes))
        .map_or(original, |k| 1 << k)
}

// Two simultaneous sets of bands including both halos fit in the original
// host window. Four locals, a CPU probe, GPU output and metadata must also fit.
pub(crate) fn window_rows(
    original: usize,
    n: usize,
    bands: usize,
    reach: usize,
    bytes: u64,
) -> Option<usize> {
    if bytes == 0 {
        return None;
    }
    let host = (original / 2).saturating_sub(reach);
    let device = (bytes.saturating_sub(1 << 20) / 32 / (bands as u64 + 6)) as usize;
    if original == n && n.saturating_add(2usize.saturating_mul(reach)) <= device {
        return None;
    }
    let max = host.min(device.saturating_sub(reach.saturating_mul(2)));
    (max >= 1024).then(|| 1 << max.ilog2())
}

/// How the prover leaves a class column it transforms at some block: what
/// [`choose_fft`] times there.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Laid {
    /// In order: the four-step with its transpose.
    Natural,
    /// In the four-step's strips (`Domain::coeff_to_class_col_strips`).
    Strips,
    /// In tiles of `2^log_tile` rows, the block pass's outputs written
    /// `group` at a time (`Domain::coeff_to_class_col_tiles`).
    Tiles { log_tile: u32, group: usize },
}

/// One trial transform of [`choose_fft`]: the column `source` into class 0
/// in `dst`, a column of `scratch`, at blocks of `rows` rows, left as `how`
/// says; a trial in tiles writes its first pass to `spare`, another column
/// of `scratch`. The layout returned is the one `dst` has: the one asked
/// for from two blocks up, in order below that.
fn trial<F: ff::WithSmallOrderMulGroup<3> + pnp_store::Element>(
    domain: &pnp_domain::Domain<F>,
    source: (&pnp_store::Store<F>, pnp_store::ColId),
    scratch: &pnp_store::Store<F>,
    (dst, spare): (pnp_store::ColId, Option<pnp_store::ColId>),
    rows: usize,
    how: Laid,
    work: &mut [F],
) -> std::io::Result<pnp_store::ColLayout> {
    match (how, spare) {
        (Laid::Strips, _) => {
            domain.coeff_to_class_col_strips(source, 0, (scratch, dst), rows.ilog2(), work)
        }
        (Laid::Tiles { log_tile, group }, Some(spare)) => domain.coeff_to_class_col_tiles(
            source,
            0,
            spare,
            (scratch, dst),
            rows.ilog2(),
            log_tile,
            group,
            work,
        ),
        // No first-pass column: not a trial this probe can run.
        (Laid::Tiles { .. }, None) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a trial in tiles without its first-pass column",
        )),
        (Laid::Natural, _) => domain
            .coeff_to_class_col_across(source, 0, (scratch, dst), rows.ilog2(), work)
            .map(|()| pnp_store::ColLayout::Natural),
    }
}

/// The scratch a trial of [`choose_fft`] takes at blocks of `rows` rows:
/// the transform's two blocks, and one more where the tiles' block pass
/// holds an output for its group.
fn trial_work(rows: usize, how: Laid) -> usize {
    match how {
        Laid::Tiles { group, .. } => (group + 1) * rows,
        Laid::Natural | Laid::Strips => 2 * rows,
    }
}

/// Time the same public column through the complete transform, including its
/// store passes — the transform the prover would run at that block (`laid`).
/// Each shape gets one warm-up (which can include GPU admission, and for
/// tiles fills the trial column's gaps once, as only the proof's first
/// transform does) before its timed run. Scratch and the result are
/// disposable; the transcript and witness are untouched. No disk or
/// in-process timing cache is required.
pub(crate) fn choose_fft<F: ff::WithSmallOrderMulGroup<3> + pnp_store::Element>(
    domain: &pnp_domain::Domain<F>,
    source: (&pnp_store::Store<F>, pnp_store::ColId),
    scratch: &pnp_store::Store<F>,
    original: usize,
    candidate: usize,
    laid: impl Fn(usize) -> Laid,
) -> usize {
    if original == candidate
        || candidate < 1 << 14
        || !matches!(
            std::env::var("PNP_NATIVE_BLOCK").as_deref(),
            Err(_) | Ok("auto")
        )
    {
        return candidate;
    }
    struct Temporary<'a, T: pnp_store::Element>(&'a pnp_store::Store<T>, pnp_store::ColId);
    impl<T: pnp_store::Element> Drop for Temporary<'_, T> {
        fn drop(&mut self) {
            self.0.release(self.1);
        }
    }
    let Ok(dst) = scratch.create(domain.n()) else {
        return candidate;
    };
    let dst = Temporary(scratch, dst);
    let trials = [original, candidate, candidate / 2].map(|rows| (rows, laid(rows)));
    // The tiles' first pass writes a column of its own, created where a
    // trial is in tiles and nowhere else.
    let spare = if trials
        .iter()
        .any(|(_, how)| matches!(how, Laid::Tiles { .. }))
    {
        let Ok(spare) = scratch.create(domain.n()) else {
            return candidate;
        };
        Some(Temporary(scratch, spare))
    } else {
        None
    };
    let columns = (dst.1, spare.as_ref().map(|spare| spare.1));
    let mut best = (std::time::Duration::MAX, original);
    for (rows, how) in trials {
        let mut work = vec![F::ZERO; trial_work(rows, how)];
        let mut once = || {
            pnp_accel::execution::checkpoint();
            trial(domain, source, scratch, columns, rows, how, &mut work).map(|_| ())
        };
        if once().is_err() {
            continue;
        }
        let start = std::time::Instant::now();
        if once().is_err() {
            continue;
        }
        let elapsed = start.elapsed();
        if std::env::var_os("PNP_TRACE_STAGES").is_some() {
            eprintln!(
                "PNP_NATIVE_BLOCK_PROBE k={} column_ms={:.3} laid={how:?}",
                rows.ilog2(),
                elapsed.as_secs_f64() * 1e3
            );
        }
        if elapsed < best.0 {
            best = (elapsed, rows);
        }
    }
    best.1
}

#[cfg(test)]
mod tests {
    use super::*;
    use midnight_curves::Fq;
    use pnp_store::{MemBlob, Store};

    #[test]
    fn mobile_caps_fit_both_window_buffers_and_the_ntt_probe() {
        let cap = 128 << 20;
        assert_eq!(fft_rows(1 << 22, cap), 1 << 20);
        assert_eq!(fft_rows(1 << 22, 0), 1 << 22);
        let tile = window_rows(1 << 18, 1 << 22, 63, 6, cap).unwrap();
        assert!(2 * (tile + 12) <= (1 << 18) + 12);
        assert!((tile as u64 + 12) * (63 + 6) * 32 + (1 << 20) <= cap);
        assert_eq!(window_rows(8192, 8192, 63, 6, cap), None);
    }

    #[test]
    fn column_crossover_releases_its_trial_column() {
        let n = 1 << 15;
        let key = Store::<Fq>::new(Box::new(MemBlob::new()));
        let scratch = Store::<Fq>::new(Box::new(MemBlob::new()));
        let domain = pnp_domain::Domain::new(3, 15);
        let col = key
            .create_from(&(0..n).map(|i| Fq::from(i as u64)).collect::<Vec<_>>())
            .unwrap();
        let selected = choose_fft(&domain, (&key, col), &scratch, n, n / 2, |_| Laid::Natural);
        assert!([n, n / 2, n / 4].contains(&selected));
        assert!(scratch.layout().is_empty());
    }

    /// Whatever the prover would leave at a block — in order, strips, tiles a
    /// block at a time and two — the probe asks about each of its three
    /// blocks in turn, picks one of them, and releases what it created: the
    /// trial column, and a first-pass column where a trial is in tiles and
    /// nowhere else (the transform in order creates one of its own, the
    /// strips none: the scratch's high water says which ran).
    #[test]
    fn column_crossover_times_strips_and_tiles_and_releases_its_columns() {
        let n = 1 << 15;
        let column = (n * 32) as u64;
        let key = Store::<Fq>::new(Box::new(MemBlob::new()));
        let domain = pnp_domain::Domain::new(3, 15);
        let col = key
            .create_from(&(0..n).map(|i| Fq::from(i as u64)).collect::<Vec<_>>())
            .unwrap();
        for (how, columns) in [
            (Laid::Natural, 2),
            (Laid::Strips, 1),
            (
                Laid::Tiles {
                    log_tile: 10,
                    group: 1,
                },
                2,
            ),
            (
                Laid::Tiles {
                    log_tile: 12,
                    group: 2,
                },
                2,
            ),
        ] {
            let scratch = Store::<Fq>::new(Box::new(MemBlob::new()));
            let asked = std::cell::RefCell::new(Vec::new());
            let selected = choose_fft(&domain, (&key, col), &scratch, n, n / 2, |rows| {
                asked.borrow_mut().push(rows);
                how
            });
            assert!([n, n / 2, n / 4].contains(&selected), "{how:?}");
            assert_eq!(
                *asked.borrow(),
                [n, n / 2, n / 4],
                "{how:?}: every block asked how its column is left"
            );
            assert!(
                scratch.layout().is_empty(),
                "{how:?}: a trial column was left"
            );
            assert_eq!(
                scratch.bytes(),
                0,
                "{how:?}: a trial column's bytes were left"
            );
            assert_eq!(
                scratch.high_water(),
                columns * column,
                "{how:?}: the columns its trials held"
            );
        }
    }

    /// A trial is the transform it is asked for: the column it leaves holds
    /// the class transform's rows where the layout asked for puts them —
    /// in order, in the four-step's strips, in tiles of the size given —
    /// from two blocks a column up, and in order at one block whatever was
    /// asked; its scratch is two blocks, or the group's and one. A trial in
    /// tiles without a first-pass column is refused, not run as another.
    #[test]
    fn a_trial_leaves_the_column_as_it_was_asked_to() {
        use pnp_store::ColLayout;
        let (k, n) = (15u32, 1usize << 15);
        let key = Store::<Fq>::new(Box::new(MemBlob::new()));
        let scratch = Store::<Fq>::new(Box::new(MemBlob::new()));
        let domain = pnp_domain::Domain::new(3, k);
        let col = key
            .create_from(
                &(0..n)
                    .map(|i| Fq::from(i as u64 * 7 + 3))
                    .collect::<Vec<_>>(),
            )
            .unwrap();
        let (dst, spare) = (scratch.create(n).unwrap(), scratch.create(n).unwrap());
        // The reference: the transform in order at one block.
        let mut work = vec![Fq::from(0u64); trial_work(n, Laid::Natural)];
        assert_eq!(
            trial(
                &domain,
                (&key, col),
                &scratch,
                (dst, None),
                n,
                Laid::Natural,
                &mut work
            )
            .unwrap(),
            ColLayout::Natural
        );
        let reference = scratch.to_vec(dst).unwrap();
        assert_ne!(
            reference,
            key.to_vec(col).unwrap(),
            "the reference is a transform"
        );
        for log_block in [k, k - 1, k - 2, k - 3] {
            let rows = 1usize << log_block;
            for how in [
                Laid::Natural,
                Laid::Strips,
                Laid::Tiles {
                    log_tile: 10,
                    group: 1,
                },
                Laid::Tiles {
                    log_tile: 12,
                    group: 2,
                },
                Laid::Tiles {
                    log_tile: 11,
                    group: 3,
                },
            ] {
                let expected = match how {
                    _ if log_block == k => ColLayout::Natural,
                    Laid::Natural => ColLayout::Natural,
                    Laid::Strips => ColLayout::Strips { log_block },
                    Laid::Tiles { log_tile, .. } => ColLayout::Tiles {
                        log_block,
                        log_tile,
                    },
                };
                let blocks = match how {
                    Laid::Tiles { group, .. } => group + 1,
                    _ => 2,
                };
                assert_eq!(
                    trial_work(rows, how),
                    blocks * rows,
                    "{how:?} at blocks of 2^{log_block}"
                );
                let mut work = vec![Fq::from(0u64); trial_work(rows, how)];
                let layout = trial(
                    &domain,
                    (&key, col),
                    &scratch,
                    (dst, Some(spare)),
                    rows,
                    how,
                    &mut work,
                )
                .unwrap();
                assert_eq!(layout, expected, "{how:?} at blocks of 2^{log_block}");
                let got = scratch.to_vec(dst).unwrap();
                assert!((0..n).all(|t| got[layout.pos(n, t)] == reference[t]), "{how:?} at blocks of 2^{log_block}: the column is not the transform in that layout");
                if log_block < k && how != Laid::Natural {
                    assert_ne!(
                        got, reference,
                        "{how:?} at blocks of 2^{log_block}: the layouts are told apart"
                    );
                }
            }
        }
        let mut work = vec![
            Fq::from(0u64);
            trial_work(
                n / 4,
                Laid::Tiles {
                    log_tile: 10,
                    group: 1
                }
            )
        ];
        assert!(trial(
            &domain,
            (&key, col),
            &scratch,
            (dst, None),
            n / 4,
            Laid::Tiles {
                log_tile: 10,
                group: 1
            },
            &mut work
        )
        .is_err());
    }
}
