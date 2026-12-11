//! The descriptor, held to Midnight's own published artefacts.
//!
//! This is the test that keeps [`pnp_admit::descriptor`] from being a plausible
//! story about a file format. Everything it asserts is either a value this
//! project independently knows (the deployed circuits' `k`, which
//! `pnp_workload::deployed` hard-codes and proves against) or a value in a
//! *different file* (the `.bzkir`'s size, against the IR length the descriptor
//! derives from the `.prover`'s gzip trailer).
//!
//! Two properties matter and both are asserted:
//!
//! 1. **Cheapness.** Only `HEAD_BYTES` from the front and 4 bytes from the back
//!    are ever read. The test opens the files with `seek`, so a regression that
//!    starts reading the whole key fails here rather than showing up as a slow
//!    wallet.
//! 2. **Exactness.** The derived column counts and IR length are not
//!    approximations; they are checked for equality.
//!
//! Skips by name without the zk-params artefacts under PNP_ALLOW_NO_ARTEFACTS,
//! the same escape hatch every other artefact-dependent gate in this workspace
//! uses (`ci/fetch-artefacts.sh` is what fills the cache).

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use pnp_admit::descriptor::{Columns, HEAD_BYTES, PROVER_TAG};
use pnp_admit::shape::ShapeSource;
use pnp_admit::{admit, srs_bytes, Intent, KeyDescriptor, Missing, PolicyTable, Resources, Route};

/// k, fixed, permutation, name — the four keys `ci/fetch-artefacts.sh` fetches.
/// `k` here is this project's own knowledge of these circuits
/// (`pnp_workload::deployed`), not something read out of the file under test.
const EXPECT: &[(&str, u32, u32, u32, &str)] = &[
    ("dust/9/spend", 13, 19, 8, "midnight/dust/spend"),
    ("zswap/9/output", 14, 37, 10, "midnight/zswap/output"),
    ("zswap/9/spend", 15, 37, 10, "midnight/zswap/spend"),
    ("zswap/9/sign", 13, 32, 9, "midnight/zswap/sign"),
];

/// The shape of each, as the `pnp-lower` agree test prints the lowered
/// circuit (the sizes map): advice, instance, lookups, trashcans,
/// degree, blinding factors — and the architecture `used_chips` selects.
type ShapeRow = (
    &'static str,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    (bool, bool, bool),
);
const SHAPE: &[ShapeRow] = &[
    ("dust/9/spend", 8, 2, 1, 1, 5, 6, (false, true, false)),
    ("zswap/9/output", 9, 2, 3, 1, 5, 6, (true, true, true)),
    ("zswap/9/spend", 9, 2, 3, 1, 5, 6, (true, true, true)),
    ("zswap/9/sign", 8, 2, 3, 0, 5, 5, (false, false, true)),
];

const IR_TAG: &[u8] = b"midnight:ir-source[v2]:";

fn cache() -> PathBuf {
    pnp_zk_params::cache_dir()
}

/// Read exactly what a caller over HTTP would: the head, and the trailer.
/// Returns the bytes read, so the test can assert on the volume.
fn two_ranges(path: &Path) -> std::io::Result<(Vec<u8>, u64, u32, u64)> {
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let mut head = vec![0u8; HEAD_BYTES.min(len as usize)];
    f.read_exact(&mut head)?;
    f.seek(SeekFrom::End(-4))?;
    let mut t = [0u8; 4];
    f.read_exact(&mut t)?;
    let read = head.len() as u64 + 4;
    Ok((head, len, u32::from_le_bytes(t), read))
}

fn skip_or_panic(what: &str) -> bool {
    if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
        eprintln!("SKIPPING (PNP_ALLOW_NO_ARTEFACTS is set): {what}");
        return true;
    }
    panic!("{what}\nrun ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1 to skip");
}

#[test]
fn the_deployed_keys_describe_themselves_from_their_first_8_kib() {
    let dir = cache();
    if !dir.join("zswap/9/spend.prover").exists()
        && skip_or_panic(&format!("no keys in {}", dir.display()))
    {
        return;
    }
    for (rel, k, fixed, permutation, name) in EXPECT {
        let path = dir.join(format!("{rel}.prover"));
        let (head, len, isize_field, read) = two_ranges(&path).expect("read the two ranges");
        assert!(head.starts_with(PROVER_TAG), "{rel}: not a prover key");

        let d = KeyDescriptor::from_prover_head(&head, len, isize_field)
            .unwrap_or_else(|e| panic!("{rel}: {e}"));

        // The number we came for, against what this project independently knows.
        assert_eq!(d.k, *k, "{rel}: k");
        assert_eq!(
            d.columns,
            Columns::Known {
                fixed: *fixed,
                permutation: *permutation
            },
            "{rel}: columns"
        );
        assert_eq!(d.circuit.as_deref(), Some(*name), "{rel}: fingerprint");
        assert_eq!(d.artefact_bytes, len, "{rel}: artefact size");

        // The independent check: the IR length the descriptor derived from the
        // `.prover`'s gzip trailer must equal the prover of the separately
        // published `.bzkir`. Nothing in the derivation looked at that file.
        let bzkir = dir.join(format!("{rel}.bzkir"));
        let raw = std::fs::read(&bzkir).expect("the published .bzkir");
        assert!(raw.starts_with(IR_TAG), "{rel}: unexpected .bzkir tag");
        assert_eq!(
            d.ir_bytes,
            Some((raw.len() - IR_TAG.len()) as u64),
            "{rel}: derived IR length disagrees with the published .bzkir"
        );

        // The IR was walked, not measured off the trailer: its byte count is
        // the walk's, the columns came from the head, and the trailer agreed.
        let ir =
            d.ir.as_ref()
                .unwrap_or_else(|| panic!("{rel}: the IR was not walked: {:?}", d.notes));
        assert_eq!(
            ir.bytes,
            (raw.len() - IR_TAG.len()) as u64,
            "{rel}: walked IR length"
        );
        assert!(
            d.notes
                .iter()
                .any(|n| n.contains("the gzip trailer agrees")),
            "{rel}: {:?}",
            d.notes
        );
        let &(_, advice, instance, lookups, trashcans, degree, bf, (jubjub, poseidon, sha2_256)) =
            SHAPE.iter().find(|s| s.0 == *rel).expect("a shape row");
        assert_eq!(
            (ir.arch.jubjub, ir.arch.poseidon, ir.arch.sha2_256),
            (jubjub, poseidon, sha2_256),
            "{rel}: arch"
        );
        let shape = d
            .shape
            .unwrap_or_else(|| panic!("{rel}: no shape: {:?}", d.notes));
        assert_eq!(
            shape.source,
            ShapeSource::Arch,
            "{rel}: the shape comes from the IR, not the fingerprint"
        );
        assert_eq!(
            (
                shape.advice,
                shape.instance,
                shape.lookups,
                shape.trashcans,
                shape.degree,
                shape.blinding_factors
            ),
            (advice, instance, lookups, trashcans, degree, bf),
            "{rel}: shape"
        );
        assert_eq!(
            shape.key_fixed(),
            *fixed,
            "{rel}: the table's fixed+selectors is the key's fixed count"
        );
        assert_eq!(shape.permutation, *permutation);
        assert_eq!(
            d.inflated_bytes,
            Some(isize_field as u64),
            "{rel}: below 4 GiB the trailer is exact"
        );

        // The `.verifier` sidecar says the same thing by a different route.
        let verifier =
            std::fs::read(dir.join(format!("{rel}.verifier"))).expect("the published .verifier");
        let v = KeyDescriptor::from_verifier(&verifier)
            .unwrap_or_else(|e| panic!("{rel}.verifier: {e}"));
        assert_eq!(v.k, d.k, "{rel}: verifier k");
        assert_eq!(v.max_bit_len, d.max_bit_len);
        assert_eq!(v.columns, d.columns, "{rel}: verifier columns");
        assert_eq!(v.arch, d.arch, "{rel}: verifier arch");
        assert_eq!(v.shape, d.shape, "{rel}: verifier shape");
        assert_eq!(v.circuit, d.circuit);
        // Its inflated size has no IR term (the IR is not in the verifier).
        assert_eq!(
            v.inflated_bytes.unwrap() + ir.bytes,
            d.inflated_bytes.unwrap()
        );

        // And the cost, which is the whole reason this exists.
        assert!(
            read <= HEAD_BYTES as u64 + 4,
            "{rel}: read more than two ranges"
        );
        eprintln!(
            "{rel}: k={} columns={}+{} ir={} bytes ({} instructions, {} inputs); shape {}a/{}i/{}L/{}T deg {} bf {}, \
             S={} Q={} reach {}; described from {read} bytes of {len} ({}x)",
            d.k, fixed, permutation, ir.bytes, ir.instructions, ir.num_inputs,
            shape.advice, shape.instance, shape.lookups, shape.trashcans, shape.degree, shape.blinding_factors,
            shape.numerator_sets(), shape.point_sets, shape.reach(), len / read
        );
    }
}

#[test]
fn a_short_head_still_yields_k_and_says_the_columns_are_unverified() {
    let dir = cache();
    let path = dir.join("zswap/9/spend.prover");
    if !path.exists() && skip_or_panic(&format!("no keys in {}", dir.display())) {
        return;
    }
    let (head, len, isize_field, _) = two_ranges(&path).expect("read the two ranges");
    // 512 bytes is far too little to inflate past a 1 271-byte IR, but it is
    // plenty for the two bytes that carry `max_bit_len` and `k`. The point is
    // that the answer degrades rather than lies.
    let d = KeyDescriptor::from_prover_head(&head[..512], len, isize_field).expect("a descriptor");
    assert_eq!(d.k, 15);
    assert_eq!(d.columns, Columns::Unverified);
    assert_eq!(d.circuit, None, "no fingerprint without confirmed columns");
    assert_eq!(d.ir_bytes, None);
    assert_eq!(
        d.ir, None,
        "512 bytes do not reach the end of a 1 271-byte IR"
    );
    assert_eq!(
        d.shape, None,
        "and without columns there is no fingerprint to fall back on"
    );
    // The modelled scale falls back to the anchor shape, not to a guess.
    assert_eq!(d.column_scale(), 1.0);

    // Enough to walk the IR but not to count the permutation commitments:
    // the shape is known from the architecture and said to be unconfirmed.
    let d = KeyDescriptor::from_prover_head(&head[..4096], len, isize_field).expect("a descriptor");
    assert!(d.ir.is_some(), "{:?}", d.notes);
    if d.columns == Columns::Unverified {
        assert_eq!(d.shape.map(|s| s.advice), Some(9));
        assert!(
            d.notes.iter().any(|n| n.contains("not confirmed")),
            "{:?}",
            d.notes
        );
    }
}

#[test]
fn a_wrong_trailer_reports_unknown_columns_rather_than_wrong_ones() {
    let dir = cache();
    let path = dir.join("dust/9/spend.prover");
    if !path.exists() && skip_or_panic(&format!("no keys in {}", dir.display())) {
        return;
    }
    let (head, len, isize_field, _) = two_ranges(&path).expect("read the two ranges");
    // This is the >4 GiB case in miniature: ISIZE is a u32 and wraps, so a
    // caller can be handed a trailer that is simply not the payload length.
    let d = KeyDescriptor::from_prover_head(&head, len, isize_field.wrapping_add(1))
        .expect("a descriptor");
    assert_eq!(
        d.k, 13,
        "k comes from the payload, so a bad trailer cannot move it"
    );
    assert_eq!(d.columns, Columns::Unknown);
    assert_eq!(
        d.inflated_bytes, None,
        "a trailer that failed its own check is not reported"
    );
    assert!(d.ir.is_some(), "the IR walk does not depend on the trailer");
    assert!(
        d.notes.iter().any(|n| n.contains("columns unknown")),
        "{:?}",
        d.notes
    );
}

/// The production shape above 4 GiB: the head-alone derivation is what
/// describes it, and it is exercised here on a real head with the trailer a
/// k=25 key would have.
///
/// No k=25 key is assumed to exist, so the
/// real zswap/spend head is re-inflated, its `k` bytes patched to 25, and
/// re-deflated into a synthetic head. Everything else in the head — the IR,
/// the commitments, the column-section marker — is the real key's, which is
/// what the derivation reads.
#[test]
fn a_key_above_four_gib_is_described_from_its_head_alone() {
    use std::io::{Read, Write};
    let dir = cache();
    let path = dir.join("zswap/9/spend.prover");
    if !path.exists() && skip_or_panic(&format!("no keys in {}", dir.display())) {
        return;
    }
    let raw = std::fs::read(&path).expect("read the key");
    let (declared, blob_at) = pnp_admit::scale::compact(&raw, PROVER_TAG.len()).unwrap();
    assert_eq!(blob_at as u64 + declared, raw.len() as u64);
    // The first 16 KiB of the payload is more than the IR and both
    // commitment lists; the rest of the key is columns.
    let mut d = flate2::read::GzDecoder::new(&raw[blob_at..]);
    let mut payload = vec![0u8; 16384];
    d.read_exact(&mut payload).expect("inflate 16 KiB");
    assert_eq!(payload[1], 15);
    let k = 25u8;
    payload[1] = k;
    let ir_len = 1271usize;
    assert_eq!(payload[2 + ir_len], 0x03, "VK_VERSION where the IR ends");
    assert_eq!(payload[2 + ir_len + 1], 15);
    payload[2 + ir_len + 1] = k;
    // The column-section marker after the 47 commitments: BE(37) BE(2^15) -> BE(2^25).
    let marker_at = 2 + ir_len + 6 + 96 * 47;
    assert_eq!(
        &payload[marker_at..marker_at + 8],
        &[0, 0, 0, 37, 0, 0, 0x80, 0]
    );
    payload[marker_at + 4..marker_at + 8].copy_from_slice(&(1u32 << 25).to_be_bytes());
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(&payload).unwrap();
    let gz = e.finish().unwrap();
    // A head is a prefix of the file; the file's declared length is whatever
    // a 40 GB key would have — a 5-byte SCALE form (marker `(5-4)<<2 | 3`,
    // then five little-endian bytes, the last nonzero). The trailer is the
    // exact payload length mod 2^32.
    let inflated: u64 = 16 + ir_len as u64 + 47 * (100 + 32 * (1u64 << 25));
    assert!(inflated > u32::MAX as u64);
    let file_len = 40_000_000_000u64;
    let blob_at2 = PROVER_TAG.len() + 6;
    let blob_len = file_len - blob_at2 as u64;
    let mut head = PROVER_TAG.to_vec();
    head.push(0b11 | (1 << 2));
    head.extend(&blob_len.to_le_bytes()[..5]);
    assert_ne!(head[head.len() - 1], 0);
    assert_eq!(head.len(), blob_at2);
    head.extend(&gz[..HEAD_BYTES.min(gz.len())]);
    let d = KeyDescriptor::from_prover_head(
        &head[..HEAD_BYTES.min(head.len())],
        file_len,
        inflated as u32,
    )
    .expect("a descriptor");
    assert_eq!(d.k, 25);
    assert_eq!(
        d.columns,
        Columns::Known {
            fixed: 37,
            permutation: 10
        },
        "{:?}",
        d.notes
    );
    assert_eq!(d.inflated_bytes, Some(inflated), "exact above 4 GiB");
    assert_eq!(d.ir_bytes, Some(ir_len as u64));
    assert!(
        d.notes.iter().any(|n| n.contains("ISIZE has wrapped")),
        "{:?}",
        d.notes
    );
    let shape = d.shape.expect("shape from the architecture");
    assert_eq!((shape.advice, shape.lookups, shape.trashcans), (9, 3, 1));
    assert_eq!(
        d.circuit, None,
        "k=25 is not a deployed fingerprint, and that is not needed"
    );
    eprintln!("synthetic k=25 zswap/spend head: {:?}", d.notes);
}

#[test]
fn the_tag_and_the_declared_length_are_both_enforced() {
    let dir = cache();
    let path = dir.join("dust/9/spend.prover");
    if !path.exists() && skip_or_panic(&format!("no keys in {}", dir.display())) {
        return;
    }
    let (head, len, isize_field, _) = two_ranges(&path).expect("read the two ranges");
    let mut wrong_tag = head.clone();
    wrong_tag[0] ^= 0xff;
    assert!(KeyDescriptor::from_prover_head(&wrong_tag, len, isize_field).is_err());
    // A truncated download: the SCALE prefix says the file is longer than it is.
    assert!(KeyDescriptor::from_prover_head(&head, len - 1, isize_field).is_err());
}

#[test]
fn the_srs_size_formula_matches_every_published_srs() {
    let dir = cache();
    let mut checked = 0;
    for k in 10..=24u32 {
        let p = dir.join(format!("bls_midnight_2p{k}"));
        let Ok(m) = std::fs::metadata(&p) else {
            continue;
        };
        assert_eq!(m.len(), srs_bytes(k), "bls_midnight_2p{k}");
        checked += 1;
    }
    if checked == 0 && skip_or_panic(&format!("no bls_midnight_2p* in {}", dir.display())) {
        return;
    }
    eprintln!("srs_bytes() exact on {checked} published SRS files");
}

#[test]
fn a_cold_phone_is_told_what_to_fetch_and_how_much() {
    let dir = cache();
    let path = dir.join("zswap/9/spend.prover");
    if !path.exists() && skip_or_panic(&format!("no keys in {}", dir.display())) {
        return;
    }
    let (head, len, isize_field, _) = two_ranges(&path).expect("read the two ranges");
    let d = KeyDescriptor::from_prover_head(&head, len, isize_field).expect("a descriptor");

    let caps = pnp_caps::fixtures::iphone_12_constrained();
    let a = admit(
        &d,
        &caps,
        &Resources::nothing_cached(),
        Intent::Interactive,
        &PolicyTable::default(),
    );

    // Nothing cached, so both artefacts are named with their exact sizes.
    assert!(!a.ok(), "nothing is cached; this cannot be ready");
    assert_eq!(
        a.fetch_bytes,
        len + srs_bytes(15),
        "the key plus the k=15 SRS"
    );
    assert!(a
        .missing
        .iter()
        .any(|m| matches!(m, pnp_admit::Missing::ProvingKey { .. })));
    assert!(a
        .missing
        .iter()
        .any(|m| matches!(m, pnp_admit::Missing::Srs { k: 15, .. })));
    eprintln!(
        "cold low-memory phone fixture, zswap/spend:\n{}",
        a.explain()
    );

    // With both present the fetch list empties, and what remains — if anything
    // — is the host's own limits rather than a download.
    let warm = Resources {
        have_proving_key: true,
        have_srs_k: Some(15),
        ..Resources::nothing_cached()
    };
    let b = admit(
        &d,
        &caps,
        &warm,
        Intent::Interactive,
        &PolicyTable::default(),
    );
    assert_eq!(b.fetch_bytes, 0);
    assert!(!b.missing.iter().any(pnp_admit::Missing::is_fetchable));
    eprintln!(
        "warm low-memory phone fixture, zswap/spend: feasibility {:?}\n{}",
        b.feasibility,
        b.explain()
    );
}

#[test]
fn a_host_with_nowhere_to_spill_is_told_that_and_not_just_the_shortfall() {
    let dir = cache();
    let path = dir.join("zswap/9/spend.prover");
    if !path.exists() && skip_or_panic(&format!("no keys in {}", dir.display())) {
        return;
    }
    let (head, len, isize_field, _) = two_ranges(&path).expect("read the two ranges");
    let d = KeyDescriptor::from_prover_head(&head, len, isize_field).expect("a descriptor");
    let warm = Resources {
        have_proving_key: true,
        have_srs_k: Some(15),
        ..Resources::nothing_cached()
    };

    // An MV3 service worker: it can compile wasm, and it has no synchronous
    // durable store reachable from inside a proof — `createSyncAccessHandle`
    // is `[Exposed=DedicatedWorker]` and a service worker has no `Worker`
    // constructor to get into one.
    //
    // The budget is squeezed deliberately. The stock fixture plans k=15 as
    // `Tight`, with no shortfall, so it would never reach the branch under
    // test — and a test that cannot fail is not a test. 96 MiB is below the
    // k=15 peak on any profile, which forces a shortfall onto a host that has
    // nowhere to put it: exactly the case the caller must not read as "fine,
    // it will stream".
    let mut sw = pnp_caps::fixtures::chrome_extension_service_worker();
    sw.memory.available = Some(96 << 20);
    sw.memory.injected_process_cap = Some(96 << 20);
    sw.memory.in_use = Some(0);
    let a = admit(&d, &sw, &warm, Intent::Interactive, &PolicyTable::default());
    eprintln!(
        "MV3 service worker, 96 MiB, zswap/spend: {:?}\n{}",
        a.feasibility,
        a.explain()
    );
    assert!(
        a.plan.shortfall_bytes > 0,
        "the squeezed budget must produce a shortfall"
    );
    assert!(
        !a.plan.spill.is_available(),
        "a service worker has no synchronous store"
    );
    let told = a
        .missing
        .iter()
        .find(|m| matches!(m, pnp_admit::Missing::SpillTarget { .. }));
    let told = told.unwrap_or_else(|| {
        panic!(
            "a shortfall with no spill target must say so: {:?}",
            a.missing
        )
    });
    assert_eq!(told.short_bytes(), a.plan.shortfall_bytes);
    assert!(
        !told.is_fetchable(),
        "no download makes a service worker page to disk"
    );
    assert!(!a.ok_after_fetch());

    // The offscreen document is the same extension with the constraint lifted:
    // it owns a worker, so OPFS's synchronous handle is reachable. Whatever the
    // verdict, it must not be the one above.
    let mut off = pnp_caps::fixtures::chrome_offscreen_document();
    off.memory.available = Some(96 << 20);
    off.memory.injected_process_cap = Some(96 << 20);
    off.memory.in_use = Some(0);
    let b = admit(
        &d,
        &off,
        &warm,
        Intent::Interactive,
        &PolicyTable::default(),
    );
    eprintln!(
        "offscreen document, 96 MiB, zswap/spend: {:?}\n{}",
        b.feasibility,
        b.explain()
    );
    assert!(b.plan.shortfall_bytes > 0, "same squeeze, same shortfall");
    assert!(
        !b.missing
            .iter()
            .any(|m| matches!(m, pnp_admit::Missing::SpillTarget { .. })),
        "an offscreen document has a worker, so it has a spill target"
    );
}

#[test]
fn a_build_without_the_spill_layer_is_told_so_separately_from_the_host() {
    let dir = cache();
    let path = dir.join("zswap/9/spend.prover");
    if !path.exists() && skip_or_panic(&format!("no keys in {}", dir.display())) {
        return;
    }
    let (head, len, isize_field, _) = two_ranges(&path).expect("read the two ranges");
    let d = KeyDescriptor::from_prover_head(&head, len, isize_field).expect("a descriptor");

    // A phone with a real filesystem — so the HOST can spill — squeezed until
    // the k=15 plan does not fit. Everything below varies only the allocator
    // the caller says its binary linked.
    let mut caps = pnp_caps::fixtures::iphone_15_pro();
    caps.memory.available = Some(160 << 20);
    caps.memory.process_cap = Some(160 << 20);
    caps.memory.in_use = Some(0);
    // A build without the paged prover: every build before it existed. On one
    // with it, this squeeze routes to paging instead (the next test), and the
    // spill-layer question does not arise.
    let warm = || Resources {
        have_proving_key: true,
        have_srs_k: Some(15),
        paged_prover: Some(false),
        ..Resources::nothing_cached()
    };
    let told = |a: &pnp_admit::Admission| {
        a.missing
            .iter()
            .any(|m| matches!(m, pnp_admit::Missing::SpillLayerNotLinked { .. }))
    };

    // 2 = pnp_alloc::Mmap, which is what every shipped build links today.
    let mmap = admit(
        &d,
        &caps,
        &Resources {
            allocator_kind: Some(2),
            ..warm()
        },
        Intent::Interactive,
        &PolicyTable::default(),
    );
    assert!(
        mmap.plan.shortfall_bytes > 0,
        "the squeeze must produce a shortfall"
    );
    assert!(
        mmap.plan.spill.is_available(),
        "a phone has a filesystem to spill onto"
    );
    assert!(
        told(&mmap),
        "an mmap build leaning on spill must say so: {:?}",
        mmap.missing
    );
    assert!(!mmap.ok_after_fetch(), "no download links an allocator");
    assert_eq!(mmap.route, Route::Neither);
    assert!(mmap.verdict.contains("no paged prover"), "{}", mmap.verdict);
    eprintln!("phone fixture, 160 MiB, mmap build:\n{}", mmap.explain());

    // 3 was the code of a spill-layer build that no longer exists: an unknown
    // code now, so nothing is claimed about the build, as for 99 below.
    let retired = admit(
        &d,
        &caps,
        &Resources {
            allocator_kind: Some(3),
            ..warm()
        },
        Intent::Interactive,
        &PolicyTable::default(),
    );
    assert!(retired.plan.shortfall_bytes > 0);
    assert!(
        !told(&retired),
        "a retired code is not a claim: {:?}",
        retired.missing
    );

    // Unstated. This crate must not guess what a caller did not say — the
    // whole point of the field is that the build fact is not derivable here.
    let silent = admit(
        &d,
        &caps,
        &warm(),
        Intent::Interactive,
        &PolicyTable::default(),
    );
    assert!(
        !told(&silent),
        "an unstated allocator is not a claim: {:?}",
        silent.missing
    );

    // An unknown code cannot be acted on, and must not be an error either.
    let future = admit(
        &d,
        &caps,
        &Resources {
            allocator_kind: Some(99),
            ..warm()
        },
        Intent::Interactive,
        &PolicyTable::default(),
    );
    assert!(!told(&future));
    assert_eq!(future.plan.feasibility, silent.plan.feasibility);
}

/// The forecast against the runs it was fitted to.
///
/// The constants in `pnp_admit` are a model of a real-key k-sweep,
/// and a model that has drifted from its measurements is worse than no model:
/// it looks like knowledge. These are the measured figures, written down here
/// so a change to the constants that breaks agreement fails a test rather than
/// quietly ships a wrong number to a wallet.
///
/// Production-shaped circuit, 41 key columns (32 fixed with selectors + 9
/// permutation), prover only, Node 24 on a recent laptop.
#[test]
fn the_forecast_reproduces_the_runs_it_was_built_from() {
    // `(k, threads, measured peak MiB, measured ms)`
    const MEASURED: &[(u32, u32, f64, f64)] = &[
        (13, 1, 45.9, 5743.0),
        (14, 1, 91.7, 11551.0),
        (15, 1, 183.2, 21772.0),
        (16, 1, 366.4, 47979.0),
        (17, 1, 732.6, 87963.0),
        (18, 1, 1465.1, 173069.0),
        (15, 4, 189.3, 5869.0),
        (15, 8, 197.4, 3695.0),
        (15, 16, 213.5, 3252.0),
        // Independent of the fit: the thread curve was taken at k=15 alone, so
        // these two are the model predicting sizes it was not shown. The
        // measured speedup is 6.45x at k=17 and 7.09x at k=18 against the
        // curve's flat 6.70x, which is where the time band below is spent.
        (17, 16, 762.9, 13628.0),
        (18, 16, 1495.4, 24395.0),
    ];

    // The runs were taken on `ShaPreImageDyn`: 32 fixed (with selectors) +
    // 9 permutation = 41 key columns — the sizes map parsed the very keys
    // to 32F+9P. An earlier version of this test said 37 + 10 and the
    // constant was fitted to match; both are now per key column of the shape
    // actually measured.
    let sha = |k: u32| KeyDescriptor {
        k,
        max_bit_len: 8,
        columns: Columns::Known {
            fixed: 32,
            permutation: 9,
        },
        artefact_bytes: 0,
        inflated_bytes: None,
        ir_bytes: None,
        circuit: None,
        ir: None,
        arch: None,
        shape: None,
        notes: vec![],
    };

    // `(k, threads, measured releasing peak MiB)` — the O2a runs.
    const RELEASED: &[(u32, u32, f64)] = &[(15, 1, 142.2), (18, 1, 1137.1)];
    for &(k, threads, peak_mib) in RELEASED {
        let d = sha(k);
        let f = d.forecast_with(threads).expect("columns are known");
        let got = f.prove_peak_releasing_bytes as f64 / 1_048_576.0;
        eprintln!(
            "k={:2} releasing: {:7.1} MiB vs {:7.1} ({:+.1} %)",
            k,
            got,
            peak_mib,
            100.0 * (got - peak_mib) / peak_mib
        );
        assert!(
            (got - peak_mib).abs() / peak_mib < 0.05,
            "k={k} releasing peak off"
        );
    }

    for &(k, threads, peak_mib, ms) in MEASURED {
        let d = sha(k);
        let f = d.forecast_with(threads).expect("columns are known");
        // The releasing figure is the same peak times a measured constant, so
        // it is checked here too rather than left as an unexercised field.
        assert!(f.prove_peak_releasing_bytes < f.prove_peak_bytes);
        let got_mib = f.prove_peak_bytes as f64 / 1_048_576.0;
        let mem_err = (got_mib - peak_mib).abs() / peak_mib;
        let time_err = (f.prove_ms - ms).abs() / ms;
        eprintln!(
            "k={:2} t={:2}: peak {:7.1} MiB vs {:7.1} ({:+.1} %), time {:8.0} ms vs {:8.0} ({:+.1} %)",
            k,
            threads,
            got_mib,
            peak_mib,
            100.0 * (got_mib - peak_mib) / peak_mib,
            f.prove_ms,
            ms,
            100.0 * (f.prove_ms - ms) / ms
        );
        // Memory is the number a device is sized against and the measurement
        // was linear to a quarter of a percent, so it is held tightly.
        assert!(
            mem_err < 0.05,
            "k={k} t={threads}: peak off by {:.1} %",
            100.0 * mem_err
        );
        // Time was 10 % spread single-threaded before any interpolation, and
        // the thread curve is four points on one topology. 25 % is the loosest
        // band that is still a gate rather than a formality.
        assert!(
            time_err < 0.25,
            "k={k} t={threads}: time off by {:.1} %",
            100.0 * time_err
        );
    }
}

/// The paged route: the same squeeze as the spill-layer test, on a build
/// with the paged prover (the default), routes to paging and says so in the
/// documented words.
#[test]
fn a_squeezed_phone_is_routed_to_paging_with_the_documented_verdict() {
    let dir = cache();
    let path = dir.join("zswap/9/spend.prover");
    if !path.exists() && skip_or_panic(&format!("no keys in {}", dir.display())) {
        return;
    }
    let (head, len, isize_field, _) = two_ranges(&path).expect("read the two ranges");
    let d = KeyDescriptor::from_prover_head(&head, len, isize_field).expect("a descriptor");
    assert!(d.shape.is_some());

    let mut caps = pnp_caps::fixtures::iphone_15_pro();
    caps.memory.available = Some(160 << 20);
    caps.memory.process_cap = Some(160 << 20);
    caps.memory.in_use = Some(0);
    let warm = Resources {
        have_proving_key: true,
        have_srs_k: Some(15),
        ..Resources::nothing_cached()
    };
    let a = admit(
        &d,
        &caps,
        &warm,
        Intent::Interactive,
        &PolicyTable::default(),
    );
    eprintln!("phone fixture, 160 MiB, paged build:\n{}", a.explain());
    assert!(a.plan.shortfall_bytes > 0, "the in-core plan does not fit");
    assert_eq!(a.route, Route::Paged, "{}", a.verdict);
    let p = a.paged.as_ref().expect("a paged forecast");
    assert!(p.fits);
    assert!(p.floor.total <= a.plan.budget_bytes.unwrap());
    assert!(a.verdict.starts_with("needs paging: ~"), "{}", a.verdict);
    assert!(a.verdict.contains("-row blocks / "), "{}", a.verdict);
    assert!(
        a.verdict
            .contains(" GiB scratch on /var/mobile/Caches (8.0 GiB free)"),
        "{}",
        a.verdict
    );
    // Nothing is missing: scratch (112 columns of 1 MiB) and the key index
    // (94 MiB) fit in 8 GiB, and no spill-layer item applies on this route.
    assert!(a.missing.is_empty(), "{:?}", a.missing);
    assert!(a.ok(), "the paged route is a route");
    assert!(a.ok_after_fetch());

    // Short of disk: the scratch and the key index are counted, and the item
    // is storage, not memory.
    let short = Resources {
        storage_free_bytes: Some(100 << 20),
        ..warm.clone()
    };
    let b = admit(
        &d,
        &caps,
        &short,
        Intent::Interactive,
        &PolicyTable::default(),
    );
    assert_eq!(b.route, Route::Paged);
    let item = b
        .missing
        .iter()
        .find(|m| matches!(m, Missing::Storage { .. }))
        .expect("storage");
    if let Missing::Storage {
        need_bytes,
        have_bytes,
        ..
    } = item
    {
        assert_eq!(*have_bytes, 100 << 20);
        assert_eq!(*need_bytes, p.disk.scratch_bytes + p.disk.key_index_bytes);
    }
    assert!(!b.ok() && !b.ok_after_fetch());
    assert!(b.verdict.contains("(0.1 GiB free)"), "{}", b.verdict);
    // With the key index already installed only the scratch counts.
    let installed = Resources {
        have_key_index: true,
        ..short.clone()
    };
    let c = admit(
        &d,
        &caps,
        &installed,
        Intent::Interactive,
        &PolicyTable::default(),
    );
    if let Some(Missing::Storage { need_bytes, .. }) = c
        .missing
        .iter()
        .find(|m| matches!(m, Missing::Storage { .. }))
    {
        assert_eq!(*need_bytes, p.disk.scratch_bytes);
    }

    // A budget under the paged floor — below the advice page cache's 18 MiB
    // constant, which no block size can cut: both shortfalls, in bytes, and
    // the earlier spill accounting beside them.
    caps.memory.available = Some(16 << 20);
    caps.memory.process_cap = Some(16 << 20);
    let n = admit(
        &d,
        &caps,
        &warm,
        Intent::Interactive,
        &PolicyTable::default(),
    );
    eprintln!("phone fixture, 16 MiB:\n{}", n.explain());
    assert_eq!(n.route, Route::Neither, "{}", n.verdict);
    assert!(n
        .missing
        .iter()
        .any(|m| matches!(m, Missing::Memory { .. })));
    let floor = n
        .missing
        .iter()
        .find(|m| matches!(m, Missing::PagedFloor { .. }))
        .expect("paged floor");
    assert_eq!(
        floor.short_bytes(),
        n.paged.as_ref().unwrap().floor.total - n.plan.budget_bytes.unwrap()
    );
    assert!(n.verdict.contains("paged floor"), "{}", n.verdict);
    assert!(!n.ok());
    // A build that states its allocator and has the paged prover is short of
    // memory, not of a layer: nothing is missing from the build.
    let stated = admit(
        &d,
        &caps,
        &Resources {
            allocator_kind: Some(2),
            ..warm.clone()
        },
        Intent::Interactive,
        &PolicyTable::default(),
    );
    assert_eq!(stated.route, Route::Neither, "{}", stated.verdict);
    assert!(
        !stated
            .missing
            .iter()
            .any(|m| matches!(m, Missing::SpillLayerNotLinked { .. })),
        "a build with the paged prover is not missing a layer: {:?}",
        stated.missing
    );

    // The whole answer survives JSON, new fields included.
    let json = a.to_json();
    let back: pnp_admit::Admission = serde_json::from_str(&json).expect("round trip");
    assert_eq!(back, a);
    assert!(json.contains("\"route\": \"paged\""));
}

/// The worked example: a 1 GiB budget on zswap/spend at k=25. The floor
/// is the same number at every k past the point where the budget and not
/// `n` sets the blocks, the numerator is 624 MiB, the scratch is stated in
/// GiB — and the floor fits the gigabyte. On the first paged prover it did
/// not: the multi-open (Kate's two transform-sized blocks beside the
/// linear-combination pool, the final commitment and the transform scratch)
/// was 1 034 MiB, 1.04× the budget, and the route at exactly 1 GiB was
/// `Neither`. The multi-open fix (Kate and the forward evaluations at the
/// linear-combination block, the pools drained on either side of each
/// commitment, the transform scratch freed after the quotient's transforms) put
/// the multi-open at 362 MiB and the quotient's commitment at 458, under the
/// numerator; the largest phase is now a product stream beside the kept
/// transform scratch (the lookup products' term, 704 MiB — 80 MiB over the
/// numerator, a term that counts one block more than the stream holds and the
/// twiddles the stream does not hold beside it).
/// `paged::tests::the_docs_worked_example…` pins the three re-derived terms.
#[test]
fn the_paged_floor_at_one_gib_for_zswap_spend_at_k25_is_free_of_k_and_names_the_phase() {
    let dir = cache();
    let path = dir.join("zswap/9/spend.prover");
    if !path.exists() && skip_or_panic(&format!("no keys in {}", dir.display())) {
        return;
    }
    let (head, len, isize_field, _) = two_ranges(&path).expect("read the two ranges");
    let mut d = KeyDescriptor::from_prover_head(&head, len, isize_field).expect("a descriptor");
    let gib = 1u64 << 30;
    let floors: Vec<u64> = (20..=25)
        .map(|k| {
            d.k = k;
            let p = d.paged_forecast(gib, 16).expect("a shape");
            eprintln!(
                "k={k}: floor {:.1} MiB ({} {:.1} + fixed {:.1}; numerator {:.1}, multi-open {:.1}, pages {:.1}), B={} W={}, \
                 scratch {:.1} GiB + key index {:.1} GiB, I/O {:.2} TB, ~{:.1} h at 16 threads",
                p.floor.total as f64 / 1_048_576.0,
                p.floor.largest_phase,
                p.floor.working_set as f64 / 1_048_576.0,
                p.floor.fixed as f64 / 1_048_576.0,
                p.floor.numerator as f64 / 1_048_576.0,
                p.floor.multi_open as f64 / 1_048_576.0,
                p.floor.advice_pages as f64 / 1_048_576.0,
                p.blocks.block_rows,
                p.blocks.window_rows,
                p.disk.scratch_bytes as f64 / 1_073_741_824.0,
                p.disk.key_index_bytes as f64 / 1_073_741_824.0,
                p.io.total_bytes as f64 / 1e12,
                p.time.total_ms / 3_600_000.0
            );
            p.floor.total
        })
        .collect();
    let at25 = *floors.last().unwrap();
    // From k=22 the budget, not n, sets every block (B = 2^22 is what 0.5 GiB
    // buys); below it a column is smaller than the block the budget allows
    // and the floor is lower, never higher.
    assert!(
        floors[2..].iter().all(|&f| f == at25),
        "the floor does not contain n: {floors:?}"
    );
    assert!(floors[0] <= floors[1] && floors[1] <= at25, "{floors:?}");
    d.k = 25;
    let p = d.paged_forecast(gib, 16).unwrap();
    assert_eq!(p.blocks.block_rows, 1 << 22);
    assert_eq!(p.blocks.window_rows, 1 << 17);
    assert!(p.floor.numerator + p.floor.fixed < gib);
    assert!(
        p.floor.multi_open < p.floor.numerator && p.floor.quotient < p.floor.numerator,
        "{:?}",
        p.floor.phases()
    );
    assert!(p.fits, "{} MiB", at25 >> 20);
    assert!(at25 < 960 << 20 && at25 > 600 << 20, "{} MiB", at25 >> 20);
    let fits = d.paged_forecast(2 * gib, 16).unwrap();
    assert!(fits.fits, "{} MiB at 2 GiB", fits.floor.total >> 20);
    // Scratch in GiB: 112 columns of 1 GiB; the key index 75 GiB — 47
    // columns × 2 forms less the 19 Lagrange forms only gates read — (47 GiB
    // Lagrange only).
    assert_eq!(p.disk.scratch_bytes, 112 * gib);
    assert_eq!(p.disk.key_index_bytes, 75 * gib);
    assert_eq!(p.disk.key_index_lagrange_only_bytes, 47 * gib);
    let v = p.verdict(Some("/scratch"), Some(1_700 * gib));
    assert!(
        v.contains("187.0 GiB scratch on /scratch (1700.0 GiB free)"),
        "{v}"
    );
    assert!(v.contains("4194304-row blocks / 16 threads"), "{v}");
    // Under the hour at 16 threads since the class transforms leave the
    // four-step's strips to the window loop (four volumes, not six: the
    // forecast's I/O term; `paged::class_strips`).
    assert!(pnp_admit::paged::class_strips(
        d.shape.as_ref().unwrap(),
        25,
        &p.blocks,
        pnp_admit::IndexForms::Both
    )
    .is_some());
    assert!(v.ends_with(" min"), "{v}");
    // And at a phone's 8 threads the same numerator, a smaller multi-open
    // (blst's bucket scratch is one task per thread) and half the thread
    // term: a lower floor, the same phase.
    let p8 = d.paged_forecast(gib, 8).unwrap();
    assert_eq!(p.floor.numerator, p8.floor.numerator);
    assert!(p8.floor.multi_open < p.floor.multi_open);
    assert!(p8.floor.total < p.floor.total);
    assert_eq!(p8.floor.largest_phase, p.floor.largest_phase);
    // In a browser the thread term is the measured 2.02 MiB per thread.
    let cal = pnp_admit::Calibration::wasm();
    let w16 = d.paged_forecast_with(gib, 16, &cal).unwrap();
    let w8 = d.paged_forecast_with(gib, 8, &cal).unwrap();
    let per_thread = 2.02 * 1_048_576.0;
    assert!(((w16.floor.fixed - w8.floor.fixed) as f64 - 8.0 * per_thread).abs() < 2.0);
    // The admission at exactly 1 GiB on a phone: six threads make the
    // multi-open's bucket scratch six tasks' worth, and the floor is 1 003
    // MiB — 21 MiB inside the budget, so the route is paged and what is
    // short is the disk: 187 GiB of scratch and index (112 + 75: the index
    // without the 19 Lagrange columns only gates read) against 8 GiB.
    let mut caps = pnp_caps::fixtures::iphone_15_pro();
    caps.memory.available = Some(gib);
    caps.memory.process_cap = Some(gib);
    caps.memory.in_use = Some(0);
    let warm = Resources {
        have_proving_key: true,
        have_srs_k: Some(25),
        memory_bytes: Some(gib),
        ..Resources::nothing_cached()
    };
    let a = admit(
        &d,
        &caps,
        &warm,
        Intent::Interactive,
        &PolicyTable::default(),
    );
    eprintln!("k=25 at 1 GiB on a phone fixture:\n{}", a.explain());
    assert_eq!(a.route, Route::Paged, "{}", a.verdict);
    assert_eq!(a.paged.as_ref().unwrap().threads, 6);
    assert!(a.paged.as_ref().unwrap().fits);
    let storage = a
        .missing
        .iter()
        .find(|m| matches!(m, Missing::Storage { .. }))
        .expect("the disk is what is short");
    assert_eq!(storage.short_bytes(), (187 * gib) - (8 * gib));
    assert!(!a.ok() && !a.ok_after_fetch());
}

/// The JSON a host passes (H-w's loader, H-n's FFI), field by field: the
/// descriptor from `describe_key_json`, the caps, and the resources with the
/// paged fields — `memory_bytes` (the resident budget), `scratch_dir`,
/// `storage_free_bytes`, `have_key_index`, `scratch_bandwidth_bytes_per_s`.
#[test]
fn the_json_request_carries_the_paged_fields_through_admit_json() {
    let dir = cache();
    let path = dir.join("zswap/9/spend.prover");
    if !path.exists() && skip_or_panic(&format!("no keys in {}", dir.display())) {
        return;
    }
    let (head, len, isize_field, _) = two_ranges(&path).expect("read the two ranges");
    let descriptor_json = pnp_admit::describe_key_json(&head, len, isize_field);
    let descriptor: serde_json::Value =
        serde_json::from_str(&descriptor_json).expect("descriptor JSON");
    assert_eq!(descriptor["shape"]["advice"], 9);
    assert_eq!(descriptor["ir"]["arch"]["sha2_256"], true);
    let mut caps = pnp_caps::fixtures::iphone_15_pro();
    caps.memory.available = Some(160 << 20);
    caps.memory.process_cap = Some(160 << 20);
    caps.memory.in_use = Some(0);
    let request = serde_json::json!({
        "caps": serde_json::from_str::<serde_json::Value>(&caps.to_json()).unwrap(),
        "descriptor": descriptor,
        "resources": {
            "have_proving_key": true,
            "have_srs_k": 15,
            "memory_bytes": 160u64 << 20,
            "scratch_dir": "/data/user/0/app/cache/pnp",
            "storage_free_bytes": 3u64 << 30,
            "have_key_index": false,
            "scratch_bandwidth_bytes_per_s": 400_000_000u64
        },
        "intent": "interactive"
    });
    let answer = pnp_admit::admit_json(&request.to_string());
    let a: pnp_admit::Admission =
        serde_json::from_str(&answer).unwrap_or_else(|e| panic!("{e}: {answer}"));
    assert_eq!(a.route, Route::Paged, "{}", a.verdict);
    assert!(
        a.verdict
            .contains("scratch on /data/user/0/app/cache/pnp (3.0 GiB free)"),
        "{}",
        a.verdict
    );
    assert!(a.missing.is_empty(), "{:?}", a.missing);
    let p = a.paged.as_ref().unwrap();
    assert!(
        p.unmeasured.iter().all(|u| u != "io_bandwidth_bytes_per_s"),
        "a host-measured bandwidth is measured"
    );
    eprintln!("admit_json: {}", a.verdict);
    // A request that predates the paged fields still parses: they default.
    let old = serde_json::json!({ "caps": request["caps"], "descriptor": request["descriptor"] });
    let a: pnp_admit::Admission =
        serde_json::from_str(&pnp_admit::admit_json(&old.to_string())).unwrap();
    assert!(a
        .missing
        .iter()
        .any(|m| matches!(m, Missing::ProvingKey { .. })));
}

/// The architecture table's `fixed_gates_only` (`N_G`) is the circuit's: for
/// each of the eight architectures, `ZkStdLib::configure` on the deployed
/// line, lowered as a key's head is, walked by `pnp_keygen::lagrange_readers`
/// — the walk the install runs — gives the same count of fixed columns
/// nothing reads in Lagrange form, and the same fixed column count. From the
/// configuration alone: no artefact is needed.
#[test]
fn the_architecture_table_counts_the_lagrange_columns_an_index_leaves_out() {
    let mut rows = Vec::new();
    for (arch, shape) in pnp_admit::shape::ARCH_SHAPES {
        let (fixed, gates_only) =
            pnp_workload::deployed::arch_fixed_columns(arch.jubjub, arch.poseidon, arch.sha2_256);
        rows.push(format!(
            "jubjub {} poseidon {} sha2 {}: fixed {fixed} (table {}), gates only {gates_only} (table {})",
            arch.jubjub,
            arch.poseidon,
            arch.sha2_256,
            shape.key_fixed(),
            shape.fixed_gates_only
        ));
    }
    eprintln!("{}", rows.join("\n"));
    for (row, (arch, shape)) in pnp_admit::shape::ARCH_SHAPES.into_iter().enumerate() {
        let (fixed, gates_only) =
            pnp_workload::deployed::arch_fixed_columns(arch.jubjub, arch.poseidon, arch.sha2_256);
        assert_eq!(
            (fixed as u32, gates_only as u32),
            (shape.key_fixed(), shape.fixed_gates_only),
            "row {row}:\n{}",
            rows.join("\n")
        );
    }
}
