//! Real published generation10 material, both proof versions, and the
//! current ledger's complete proof verification and state transition.
//! Run with MIDNIGHT_PP pointing at ci/fetch-artefacts.sh's ledger9 cache.

use pnp_accel_core::execution::CancelToken;
use pnp_ledger9_fixtures::{build, cache_dir, deserialize_proven, NAMES};
use pnp_tx::{Phase, ProverKind};
use pnp_tx_v9::{decode_keys, Config, Kind, Options, Prover, SuppliedKeys};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

fn prover(scratch: &tempfile::TempDir, concurrency: usize) -> Prover {
    Prover::native(
        cache_dir(),
        Config {
            scratch_dir: scratch.path().into(),
            max_concurrency: concurrency,
            threads: 2,
            ..Default::default()
        },
    )
}

#[test]
fn mixed_contract_uses_paged_v3_and_is_accepted_by_ledger9() {
    let mut fixture = build("contract-call");
    let bytes = fixture.bytes();
    let keys: SuppliedKeys = fixture
        .external
        .iter()
        .cloned()
        .map(|(location, m)| (location, m.into()))
        .collect();
    let scratch = tempfile::tempdir().unwrap();
    let prover = prover(&scratch, 2);
    let mut wrong_tag = keys.clone();
    Arc::make_mut(&mut wrong_tag.get_mut("count").unwrap().verifier_key)[0] ^= 1;
    assert_eq!(
        prover
            .check_transaction(&fixture.bytes(), &wrong_tag)
            .unwrap_err()
            .kind,
        Kind::Format
    );
    let mut supplied_builtin = keys.clone();
    supplied_builtin.insert("midnight/dust/spend".into(), keys["count"].clone());
    assert_eq!(
        prover
            .check_transaction(&fixture.bytes(), &supplied_builtin)
            .unwrap_err()
            .kind,
        Kind::Format
    );
    let progress = Arc::new(Mutex::new(Vec::new()));
    let sink = progress.clone();
    let options = Options::default()
        .total_bytes(1 << 30)
        .on_progress(move |p| sink.lock().unwrap().push(p.clone()));
    let (check, plan) = prover
        .estimate_transaction(&bytes, &keys, &options)
        .unwrap();
    assert!(check
        .proofs
        .iter()
        .any(|p| p.location == "count" && p.external));
    assert!(check
        .proofs
        .iter()
        .any(|p| p.location == "midnight/dust/spend" && !p.external));
    assert!(plan
        .per_location
        .iter()
        .all(|(_, _, a)| a.prover_kind == ProverKind::Paged));
    assert!(plan
        .per_location
        .iter()
        .all(|(_, _, a)| a.resident_forecast_bytes == 0));

    let proved = prover
        .prove_transaction_seeded(&bytes, &keys, &options, 42)
        .unwrap();
    assert_eq!(proved.report.proofs.len(), check.proofs.len());
    assert!(proved.report.proofs.iter().all(|p| p.stats.srs_read > 0));
    let tx = deserialize_proven(&proved.bytes).unwrap();
    fixture.state.assert_apply(&tx, fixture.strictness);
    let events = progress.lock().unwrap();
    let done = events.last().unwrap();
    assert_eq!(done.phase, Phase::Done);
    assert_eq!(done.proofs_done, check.proofs.len() as u64);
    assert_eq!(done.proofs_total, check.proofs.len() as u64);
    assert_eq!(done.bytes_planned, plan.estimate.io_bytes);
    eprintln!(
        "mixed ledger9: {} paged proofs, {}ms, accepted",
        check.proofs.len(),
        proved.report.wall_ms
    );
}

#[test]
fn every_fixture_applies_and_rng_is_independent_of_concurrency() {
    let scratch = tempfile::tempdir().unwrap();
    let one = prover(&scratch, 1);
    let many = prover(&scratch, 4);
    let options = Options::default().total_bytes(1 << 30);
    for name in NAMES {
        let mut fixture = build(name);
        let bytes = fixture.bytes();
        let keys: SuppliedKeys = fixture
            .external
            .iter()
            .cloned()
            .map(|(location, m)| (location, m.into()))
            .collect();
        let a = one
            .prove_transaction_seeded(&bytes, &keys, &options, 42)
            .unwrap_or_else(|e| panic!("{name}/one: {e}"));
        let b = many
            .prove_transaction_seeded(&bytes, &keys, &options, 42)
            .unwrap_or_else(|e| panic!("{name}/many: {e}"));
        assert_eq!(
            a.bytes, b.bytes,
            "{name}: proof scheduling changed seeded bytes"
        );
        assert_eq!(a.report.plan_summary.concurrency, 1);
        let tx = deserialize_proven(&a.bytes).unwrap();
        fixture.state.assert_apply(&tx, fixture.strictness);
        eprintln!(
            "{name}: {} proofs, concurrency {}, accepted",
            b.report.proofs.len(),
            b.report.plan_summary.concurrency
        );
    }
}

#[test]
fn missing_keys_budget_and_cancellation_keep_structured_errors() {
    let fixture = build("contract-call");
    let scratch = tempfile::tempdir().unwrap();
    let prover = prover(&scratch, 1);
    assert_eq!(
        prover
            .check_transaction(&fixture.bytes(), &SuppliedKeys::new())
            .unwrap_err()
            .kind,
        Kind::Artefacts
    );
    let keys: SuppliedKeys = fixture
        .external
        .iter()
        .cloned()
        .map(|(location, m)| (location, m.into()))
        .collect();
    let too_small =
        prover.estimate_transaction(&fixture.bytes(), &keys, &Options::default().total_bytes(1));
    assert_eq!(too_small.unwrap_err().kind, Kind::Budget);
    let token = CancelToken::default();
    token.cancel();
    let cancelled = prover
        .prove_transaction_seeded(
            &fixture.bytes(),
            &keys,
            &Options::default().cancel(token),
            42,
        )
        .err()
        .unwrap();
    assert_eq!(cancelled.kind, Kind::Cancelled);
    let deadline = prover
        .prove_transaction_seeded(
            &fixture.bytes(),
            &keys,
            &Options::default().deadline(Duration::from_millis(1)),
            42,
        )
        .err()
        .unwrap();
    assert_eq!(deadline.kind, Kind::Deadline);
    assert!(!prover.is_busy());
}

#[test]
fn sdk_keys_framing_rejects_duplicates_trailing_and_builtin_locations() {
    fn frame(locations: &[&str]) -> Vec<u8> {
        let mut out = (locations.len() as u32).to_le_bytes().to_vec();
        for location in locations {
            for part in [location.as_bytes(), b"ir", b"pk", b"vk"] {
                out.extend_from_slice(&(part.len() as u32).to_le_bytes());
                out.extend_from_slice(part);
            }
        }
        out
    }
    assert!(decode_keys(&[]).unwrap().is_empty());
    let good = frame(&["count"]);
    assert_eq!(
        decode_keys(&good).unwrap()["count"].prover_key.as_slice(),
        b"pk"
    );
    for bad in [
        frame(&["count", "count"]),
        frame(&["midnight/dust/spend"]),
        frame(&["count"])[..8].to_vec(),
        [good, vec![0]].concat(),
    ] {
        assert_eq!(decode_keys(&bad).unwrap_err().kind, Kind::Format);
    }
}

#[test]
fn zkir2_minor_v2_uses_current_paged_engine_and_persistent_index() {
    use midnight_serialize::tagged_serialize;
    use midnight_transient_crypto_v3::{
        curve::Fr,
        proofs::{KeyLocation, Proof, ProofPreimage, ProvingKeyMaterial, PARAMS_VERIFIER},
    };
    use midnight_zkir_v2::{Instruction, IrMinorVersion, IrSource};
    use pnp_ledger9_fixtures::CacheParams;
    use pnp_tx_v9::{CircuitProver, HostedEngine};
    use rand::{rngs::StdRng, SeedableRng};

    let mut padding = 96;
    let ir = loop {
        let mut instructions = vec![
            Instruction::ConstrainToBoolean { var: 0 },
            Instruction::Assert { cond: 0 },
        ];
        instructions
            .extend((0..padding).map(|_| Instruction::TransientHash { inputs: vec![0, 0] }));
        let ir = IrSource {
            version: IrMinorVersion::V2,
            num_inputs: 1,
            do_communications_commitment: false,
            instructions: Arc::new(instructions),
        };
        if midnight_zk_stdlib::optimal_k(&ir) >= 11 {
            break ir;
        }
        padding *= 2;
    };
    let params = CacheParams::default();
    let (pk, vk) = pnp_tx::host::block_on(ir.v2_keygen(&params))
        .unwrap()
        .unwrap();
    let mut prover_key = Vec::new();
    let mut verifier_key = Vec::new();
    let mut ir_source = Vec::new();
    IrSource::serialize_prover_key_to_tagged(ir.version, &pk, &mut prover_key).unwrap();
    tagged_serialize(&vk, &mut verifier_key).unwrap();
    ir.serialize_to_tagged(&mut ir_source).unwrap();
    let keys: SuppliedKeys = [(
        "current-v2".into(),
        ProvingKeyMaterial {
            prover_key,
            verifier_key,
            ir_source,
        }
        .into(),
    )]
    .into();
    let preimage = ProofPreimage {
        inputs: vec![Fr::from(1)],
        private_transcript: vec![],
        public_transcript_inputs: vec![],
        public_transcript_outputs: vec![],
        binding_input: Fr::from(42),
        communications_commitment: None,
        key_location: KeyLocation("current-v2".into()),
    };
    let scratch = tempfile::tempdir().unwrap();
    let cfg = Config {
        scratch_dir: scratch.path().into(),
        threads: 2,
        ..Default::default()
    };
    let engine = HostedEngine::native(cache_dir(), cfg.clone());
    let a = engine.material("current-v2", &keys).unwrap().unwrap();
    let b = engine
        .material("current-v2", &keys.clone())
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&a.ir_source, &b.ir_source));
    assert!(
        matches!((&a.prover_key, &b.prover_key), (pnp_tx::ProverKey::Bytes(a), pnp_tx::ProverKey::Bytes(b)) if Arc::ptr_eq(a,b))
    );
    assert_eq!(engine.check(&preimage, &keys).unwrap().info.version, 3);
    let planned = engine.estimate("current-v2", &keys, 1 << 30).unwrap();
    assert_eq!(planned.assigned.prover_kind, ProverKind::Paged);
    let proved = engine
        .prove(
            &preimage,
            &keys,
            &planned.assigned,
            &mut StdRng::seed_from_u64(42),
        )
        .unwrap();
    let witness = pnp_zkir_v3_vm::v2::preprocess(&ir, &preimage).unwrap();
    vk.verify(
        &PARAMS_VERIFIER,
        &Proof(proved.bytes),
        witness.pis.into_iter().map(Fr),
    )
    .unwrap();
    assert!(proved.stats.srs_read > 0 && proved.stats.key_index_read > 0);
    let source = pnp_tx::CacheKeys {
        dir: cache_dir(),
        generation: 10,
    };
    let reopened = pnp_tx_v9::context_v3::Context::<IrSource>::open(
        engine.host().clone(),
        "current-v2",
        &a,
        &source,
        &cfg,
    )
    .unwrap();
    assert!(
        reopened.index_reused,
        "a current IR2 key must reopen its published paged index"
    );

    let mut wrong = keys.clone();
    *Arc::make_mut(&mut wrong.get_mut("current-v2").unwrap().verifier_key)
        .last_mut()
        .unwrap() ^= 1;
    let error = engine
        .prove(
            &preimage,
            &wrong,
            &planned.assigned,
            &mut StdRng::seed_from_u64(42),
        )
        .err()
        .expect("a changed verifier key must not reuse the warm context");
    assert!(matches!(error.kind, Kind::Format | Kind::Verify));
}

#[test]
fn a_zkir3_key_index_prepared_ahead_is_the_one_its_context_reopens() {
    use pnp_tx_v9::{context_v3, is_current_line, prepare_index, CircuitProver, HostedEngine};

    let fixture = build("contract-call");
    let (location, material) = fixture.external[0].clone();
    let keys: SuppliedKeys = [(location.clone(), material.into())].into();
    let scratch = tempfile::tempdir().unwrap();
    let cfg = Config {
        scratch_dir: scratch.path().into(),
        threads: 2,
        ..Default::default()
    };
    let engine = HostedEngine::native(cache_dir(), cfg.clone());
    let m = engine.material(&location, &keys).unwrap().unwrap();
    assert!(
        is_current_line(&m.ir_source).unwrap(),
        "the fixture's contract is ZKIR 3"
    );
    let host = engine.host().clone();
    let digest = context_v3::index_digest(&m.prover_key).unwrap();
    let prepare = |install| {
        prepare_index(
            &*host,
            &location,
            &m.ir_source,
            &m.prover_key,
            &digest,
            &cfg,
            install,
            0,
        )
    };
    assert_eq!(prepare(false).unwrap(), None, "nothing to reopen yet");
    let installed = prepare(true).unwrap().expect("installed");
    assert_eq!((installed.k, installed.reopened), (11, false));
    assert!(installed.columns > 0 && installed.index_bytes > 0);
    let reopened = prepare(false).unwrap().expect("reopened");
    assert_eq!(
        reopened,
        pnp_tx_v9::PreparedIndex {
            reopened: true,
            ..installed
        }
    );
    // The proof's context reopens the index prepared ahead of it.
    let source = pnp_tx::CacheKeys {
        dir: cache_dir(),
        generation: 10,
    };
    let ctx = context_v3::Context::<midnight_zkir_v3::IrSource>::open(
        host.clone(),
        &location,
        &m,
        &source,
        &cfg,
    )
    .unwrap();
    assert!(
        ctx.index_reused,
        "the context reopens what prepare_index installed"
    );
    assert_eq!(ctx.digest, digest);
    // A retained-line circuit is refused by name: its index is pnp_tx's.
    let dust = engine
        .material("midnight/dust/spend", &SuppliedKeys::new())
        .unwrap()
        .unwrap();
    assert!(!is_current_line(&dust.ir_source).unwrap());
    let refused = prepare_index(
        &*host,
        "midnight/dust/spend",
        &dust.ir_source,
        &dust.prover_key,
        &digest,
        &cfg,
        true,
        0,
    )
    .unwrap_err();
    assert_eq!(refused.kind, Kind::Format);
    assert!(refused.what.contains("retained-line"), "{}", refused.what);
}

#[test]
fn partitioned_pools_bound_threads_and_preserve_seeded_transaction_bytes() {
    // The builder's bytes: the fixture the ledger 9 fixture crate pins.
    let tx = build("shielded-transfer").bytes();
    let bytes = &tx[..];
    let scratch = tempfile::tempdir().unwrap();
    let make = |max_concurrency, thread_split| {
        Prover::native(
            cache_dir(),
            Config {
                scratch_dir: scratch.path().into(),
                max_concurrency,
                threads: 4,
                thread_split,
                ..Default::default()
            },
        )
    };
    let one = make(1, pnp_tx::ThreadSplit::Shared);
    let partitioned = make(4, pnp_tx::ThreadSplit::Partitioned);
    let keys = SuppliedKeys::new();
    let options = Options::default().total_bytes(1 << 30);
    let a = one
        .prove_transaction_seeded(bytes, &keys, &options, 42)
        .unwrap();
    let b = partitioned
        .prove_transaction_seeded(bytes, &keys, &options, 42)
        .unwrap();
    assert_eq!(a.bytes, b.bytes);
    let plan = b.report.plan_summary;
    assert!(plan.concurrency >= 1 && plan.concurrency * plan.threads_per_slot <= 4);
    assert!(plan
        .per_location
        .iter()
        .all(|(_, _, assigned)| assigned.budget.threads == plan.threads_per_slot));
}

/// The scratch ceiling on the retained line (the built-ins: `pnp_tx`'s
/// context) — planned, refused before proving, enforced while it runs, and
/// the transaction it admits is accepted by the ledger. 64 MiB is the
/// memory budget at which the shielded transfer's scratch does not stay in its
/// RAM tier: one proof at a time, the k=15 spend's scratch on the device.
#[test]
fn the_scratch_ceiling_holds_the_retained_line() {
    let mut fixture = build("shielded-transfer");
    let bytes = fixture.bytes();
    let keys = SuppliedKeys::new();
    let scratch = tempfile::tempdir().unwrap();
    let prover = prover(&scratch, 1);
    let leftovers = || -> Vec<String> {
        std::fs::read_dir(scratch.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".scratch"))
            .collect()
    };
    let at = |limit: Option<u64>| {
        let o = Options::default().total_bytes(64 << 20);
        match limit {
            Some(l) => o.scratch_limit_bytes(l),
            None => o,
        }
    };
    let (_, free) = prover
        .estimate_transaction(&bytes, &keys, &at(None))
        .unwrap();
    let need = free.estimate.scratch_bytes;
    assert!(need > 0, "64 MiB keeps nothing on the device: {free:?}");
    assert_eq!(free.estimate.scratch_limit_bytes, 0);
    assert!(free
        .per_location
        .iter()
        .all(|(_, _, a)| a.scratch_limit_bytes == 0));

    // Refused by the plan, the proof that needs most named, before any work.
    for limit in [1, need / 2, need - 1] {
        let e = prover
            .estimate_transaction(&bytes, &keys, &at(Some(limit)))
            .unwrap_err();
        assert_eq!(e.kind, Kind::ScratchLimit, "limit {limit}: {e}");
        assert!(e.what.contains("midnight/zswap/spend"), "{}", e.what);
    }
    let began = Arc::new(Mutex::new(false));
    let seen = began.clone();
    let e = prover
        .prove_transaction_seeded(
            &bytes,
            &keys,
            &at(Some(need / 2)).on_progress(move |p| {
                if p.phase == Phase::Prove {
                    *seen.lock().unwrap() = true;
                }
            }),
            42,
        )
        .err()
        .unwrap();
    assert_eq!(e.kind, Kind::ScratchLimit, "{e}");
    assert!(
        !*began.lock().unwrap(),
        "the plan refused it: no proof began"
    );
    assert!(leftovers().is_empty(), "{:?}", leftovers());

    // A scratch ceiling that holds: each proof gets its share, 0 is none.
    let limit = need + (8 << 20);
    let (_, held) = prover
        .estimate_transaction(&bytes, &keys, &at(Some(limit)))
        .unwrap();
    assert_eq!(held.estimate.scratch_limit_bytes, limit);
    assert_eq!(held.estimate.scratch_bytes, need);
    assert!(held
        .per_location
        .iter()
        .all(|(_, _, a)| a.scratch_limit_bytes == limit / held.concurrency as u64));
    let (_, zero) = prover
        .estimate_transaction(&bytes, &keys, &at(Some(0)))
        .unwrap();
    assert_eq!(zero.estimate, free.estimate);

    // A proof that outgrows its share (a test's hook) fails with the
    // scratch ceiling's kind and leaves nothing; the prover is whole afterwards and
    // what it makes under a scratch ceiling that holds is accepted by the ledger.
    let mut outgrown = at(Some(limit));
    outgrown.scratch_run_limit_bytes = Some(1 << 20);
    let e = prover
        .prove_transaction_seeded(&bytes, &keys, &outgrown, 42)
        .err()
        .unwrap();
    assert_eq!(e.kind, Kind::ScratchLimit, "{e}");
    assert!(e.what.contains("scratch ceiling"), "{}", e.what);
    assert!(leftovers().is_empty(), "{:?}", leftovers());
    let proved = prover
        .prove_transaction_seeded(&bytes, &keys, &at(Some(limit)), 42)
        .unwrap();
    let proven = deserialize_proven(&proved.bytes).unwrap();
    fixture.state.assert_apply(&proven, fixture.strictness);
    assert!(leftovers().is_empty(), "{:?}", leftovers());
}

/// The same scratch ceiling on the current line (`context_v3`: the dApp's ZKIR 3
/// circuit): found, at the least memory budget the mixed transaction fits, a
/// plan whose `count` proof puts scratch on the device, then held to a
/// share smaller than that.
#[test]
fn the_scratch_ceiling_holds_the_current_line() {
    let fixture = build("contract-call");
    let bytes = fixture.bytes();
    let keys: SuppliedKeys = fixture
        .external
        .iter()
        .cloned()
        .map(|(location, m)| (location, m.into()))
        .collect();
    let scratch = tempfile::tempdir().unwrap();
    let prover = prover(&scratch, 1);
    let mut found = None;
    for mib in [24u64, 32, 40, 48, 64, 80, 96, 128] {
        let plan =
            prover.estimate_transaction(&bytes, &keys, &Options::default().total_bytes(mib << 20));
        let Ok((_, plan)) = plan else { continue };
        let count = plan
            .per_location
            .iter()
            .find(|(l, _, _)| l == "count")
            .map(|(_, _, a)| a.scratch_device_bytes)
            .unwrap_or(0);
        eprintln!(
            "contract-call at {mib} MiB: {} at once, scratch on the device {} KiB (count {} KiB)",
            plan.concurrency,
            plan.estimate.scratch_bytes >> 10,
            count >> 10
        );
        if count > 0 {
            found = Some((mib, count, plan));
            break;
        }
    }
    let Some((mib, count, plan)) = found else {
        eprintln!(
            "SKIPPING: the count circuit's scratch stays in memory at every memory budget that fits"
        );
        return;
    };
    let at = |limit: Option<u64>| {
        let o = Options::default().total_bytes(mib << 20);
        match limit {
            Some(l) => o.scratch_limit_bytes(l),
            None => o,
        }
    };
    // The plan admits it under a scratch ceiling that holds, and refuses one that
    // does not.
    let limit = plan.estimate.scratch_bytes + (8 << 20);
    assert!(prover
        .estimate_transaction(&bytes, &keys, &at(Some(limit)))
        .is_ok());
    let e = prover
        .estimate_transaction(&bytes, &keys, &at(Some(plan.estimate.scratch_bytes / 2)))
        .unwrap_err();
    assert_eq!(e.kind, Kind::ScratchLimit, "{e}");
    // A share smaller than `count`'s prediction while it runs: its own blob
    // refuses, with the scratch ceiling's kind.
    let mut outgrown = at(Some(limit));
    outgrown.scratch_run_limit_bytes = Some((count / 2).max(1));
    let e = prover
        .prove_transaction_seeded(&bytes, &keys, &outgrown, 42)
        .err()
        .unwrap();
    assert_eq!(e.kind, Kind::ScratchLimit, "{e}");
    let left: Vec<_> = std::fs::read_dir(scratch.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".scratch"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}
