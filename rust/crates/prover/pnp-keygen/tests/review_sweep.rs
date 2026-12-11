//! The index sweep (`pnp_keygen::index_sweep`) at its edges: links and
//! directories under an index's name, a stamp in the future or left as a
//! link, a record written before path notes existed, and the cost over
//! thousands of records. From the review of the sweep.
#![cfg(unix)]

use pnp_keygen::index_sweep::{sweep, sweep_due, STAMP, UNUSED_FOR};
use std::{
    fs,
    path::Path,
    time::{Duration, SystemTime},
};

fn aged(p: &Path, days: i64) {
    let f = fs::OpenOptions::new().write(true).open(p).unwrap();
    let t = if days >= 0 {
        SystemTime::now() - Duration::from_secs(days as u64 * 86400)
    } else {
        SystemTime::now() + Duration::from_secs((-days) as u64 * 86400)
    };
    f.set_modified(t).unwrap();
}

#[test]
fn review_sweep_edges() {
    let root = std::env::temp_dir().join(format!("pnp-review-sweep-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let idx = root.join("pnp-key-index");
    let outside = root.join("outside");
    fs::create_dir_all(&idx).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let d1 = "a".repeat(64);
    let d2 = "b".repeat(64);
    // An old index (no record) whose .index is a symlink to a file outside the directory.
    let victim = outside.join("precious.bin");
    fs::write(&victim, b"not the prover's").unwrap();
    aged(&victim, 30);
    fs::write(idx.join(format!("{d1}.head")), b"h").unwrap();
    aged(&idx.join(format!("{d1}.head")), 30);
    std::os::unix::fs::symlink(&victim, idx.join(format!("{d1}.index"))).unwrap();
    // A directory named like an index, old.
    fs::create_dir_all(idx.join(format!("{d2}.index"))).unwrap();
    fs::write(idx.join(format!("{d2}.index")).join("inner"), b"x").unwrap();
    fs::write(idx.join(format!("{d2}.head")), b"h").unwrap();
    aged(&idx.join(format!("{d2}.head")), 30);
    let out = sweep(&idx, UNUSED_FOR, SystemTime::now()).unwrap();
    eprintln!("sweep: {out:?}");
    assert!(
        victim.is_file(),
        "a file outside the directory was removed through a symlink"
    );
    assert!(
        fs::symlink_metadata(idx.join(format!("{d1}.index"))).is_err(),
        "the link itself is removed"
    );
    assert!(
        idx.join(format!("{d2}.index")).join("inner").is_file(),
        "a directory under an index's name is left alone"
    );

    // A stamp with a modification time in the future (a clock that was ahead): is the sweep suppressed?
    fs::write(idx.join(format!("{d2}.head")), b"h").unwrap();
    aged(&idx.join(format!("{d2}.head")), 30);
    fs::write(idx.join(STAMP), b"").unwrap();
    aged(&idx.join(STAMP), -365);
    let due = sweep_due(&idx);
    assert!(
        due.is_some(),
        "a stamp a year in the future is a clock set back: due"
    );
    assert!(
        !idx.join(format!("{d2}.head")).is_file(),
        "the 30-day-old head swept"
    );
    let t = fs::metadata(idx.join(STAMP)).unwrap().modified().unwrap();
    assert!(t <= SystemTime::now(), "the stamp set to now");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn review_legacy_record_and_stamp_symlink() {
    use pnp_keygen::digest_cache::{cached_at, scheme_id, PATH_NOTE};
    use std::io::Read;
    let root = std::env::temp_dir().join(format!("pnp-review-sweep2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let idx = root.join("pnp-key-index");
    fs::create_dir_all(&idx).unwrap();
    let key = root.join("app.prover");
    fs::write(&key, vec![3u8; 10_000]).unwrap();
    aged(&key, 30);
    let scheme = scheme_id(b"review");
    let h = |r: &mut dyn Read| -> std::io::Result<[u8; 32]> {
        let mut v = Vec::new();
        r.read_to_end(&mut v)?;
        let mut o = [0u8; 32];
        o[0] = v.len() as u8;
        o[1] = 0xab;
        Ok(o)
    };
    let d = cached_at(&key, ".pnp-index-digest", &scheme, &idx, h).unwrap();
    let rec = fs::read_dir(&idx)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().ends_with(".pnp-index-digest"))
        .unwrap();
    let note = std::path::PathBuf::from(format!("{}{}", rec.display(), PATH_NOTE));
    assert!(note.is_file());
    // A record written before notes existed: no note. A hit does not add one.
    fs::remove_file(&note).unwrap();
    let d2 = cached_at(
        &key,
        ".pnp-index-digest",
        &scheme,
        &idx,
        |_r: &mut dyn Read| panic!("hashed again"),
    )
    .unwrap();
    assert_eq!(d, d2);
    assert!(note.is_file(), "a read hit writes the missing note");
    // Its index, installed 30 days ago, the record 8 days old: the sweep that runs before this key's open.
    let hexd: String = d.iter().map(|b| format!("{b:02x}")).collect();
    for ext in ["index", "head"] {
        let p = idx.join(format!("{hexd}.{ext}"));
        fs::write(&p, b"x").unwrap();
        aged(&p, 30);
    }
    aged(&rec, 8);
    let out = sweep(&idx, UNUSED_FOR, SystemTime::now()).unwrap();
    assert!(
        idx.join(format!("{hexd}.head")).is_file(),
        "the unchanged key's index stays: {out:?}"
    );

    // The stamp as a symlink to a file elsewhere (a shared scratch dir someone else prepared).
    let victim = root.join("victim.txt");
    fs::write(&victim, b"important contents").unwrap();
    aged(&victim, 3);
    let _ = fs::remove_file(idx.join(STAMP));
    std::os::unix::fs::symlink(&victim, idx.join(STAMP)).unwrap();
    let _ = sweep_due(&idx);
    assert_eq!(
        fs::read(&victim).unwrap(),
        b"important contents",
        "the stamp is never written through a link"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn review_sweep_cost() {
    use pnp_keygen::digest_cache::{cached_at, scheme_id};
    use std::io::Read;
    let root = std::env::temp_dir().join(format!("pnp-review-sweep3-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let idx = root.join("pnp-key-index");
    let keys = root.join("keys");
    fs::create_dir_all(&idx).unwrap();
    fs::create_dir_all(&keys).unwrap();
    let scheme = scheme_id(b"review");
    let n = 3000;
    for i in 0..n {
        let key = keys.join(format!("k{i}.prover"));
        fs::write(&key, (i as u32).to_le_bytes()).unwrap();
        aged(&key, 1);
        let d = cached_at(
            &key,
            ".pnp-index-digest",
            &scheme,
            &idx,
            |r: &mut dyn Read| {
                let mut v = Vec::new();
                r.read_to_end(&mut v)?;
                let mut o = [0u8; 32];
                o[..4].copy_from_slice(&v);
                o[31] = 1;
                Ok(o)
            },
        )
        .unwrap();
        let hexd: String = d.iter().map(|b| format!("{b:02x}")).collect();
        for ext in ["index", "head"] {
            let p = idx.join(format!("{hexd}.{ext}"));
            fs::write(&p, b"x").unwrap();
            aged(&p, 30);
        }
        // and one stale index nobody vouches for, used 2 days ago
        let stale: String = format!("{:064x}", i as u128 + (1u128 << 100));
        for ext in ["index", "head"] {
            let p = idx.join(format!("{stale}.{ext}"));
            fs::write(&p, b"x").unwrap();
            aged(&p, 2);
        }
    }
    let entries = fs::read_dir(&idx).unwrap().count();
    let mut times = Vec::new();
    for _ in 0..5 {
        let t = std::time::Instant::now();
        let out = sweep(&idx, UNUSED_FOR, SystemTime::now()).unwrap();
        times.push(t.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(out.indexes, 0);
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    eprintln!("cost: {entries} entries ({n} vouched records+notes+indexes, {n} young stale indexes): sweep ms min {:.1} median {:.1} max {:.1} (debug build)", times[0], times[2], times[4]);
    let _ = fs::remove_dir_all(&root);
}
