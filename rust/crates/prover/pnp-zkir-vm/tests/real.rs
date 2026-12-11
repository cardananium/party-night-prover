//! The deployed circuits, with our witness.
//!
//! This is the end-to-end gate of the witness interpreter: a REAL `zswap/spend`
//! and `zswap/output` preimage — built by `midnight-zswap` 8.1.0, the crate the
//! deployed ledger uses, with real coin keys and a real Merkle path — run
//! through OUR interpreter, proved with the SHIPPED prover key through the
//! published 0.7 stdlib prover, and accepted by the SHIPPED verifier key.
//!
//! Two detectors per circuit:
//!
//! * **C11** — our `pi_skips` equal upstream's, observed through the public
//!   `Zkir::check`, which runs upstream's `preprocess`.
//! * **C10** — the legacy stdlib prover takes a `Preprocessed` directly. We
//!   hand it ours. If `memory` disagreed with the in-circuit builder at any
//!   cell, synthesis fails a constraint before a proof exists; if `pis`
//!   disagreed, the verifier rejects. A negative control flips one cell and
//!   demands rejection, so a green C10 cannot be vacuous.
//!
//! Nothing here goes through `IrSource::prove`. That is the point.

mod common;

use std::{borrow::Cow, io::Cursor};

use common::{block_on, prove_unchecked, CacheParams};
use midnight_coin_structure::{
    coin::{Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo},
    transfer::Recipient,
};
use midnight_serialize::tagged_deserialize;
use midnight_storage::db::InMemoryDB;
use midnight_transient_crypto::{
    curve::Fr,
    merkle_tree::MerkleTree,
    proofs::{KeyLocation, ProofPreimage, ProverKey, Resolver, VerifierKey, Zkir, PARAMS_VERIFIER},
};
use midnight_zkir::IrSource;
use midnight_zswap::{Input, Output};
use pnp_zk_params::CacheResolver;
use pnp_zkir_vm::Preprocessed;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

struct Deployed {
    ir: IrSource,
    pk: ProverKey<IrSource>,
    vk: VerifierKey,
}

fn deployed(loc: &'static str) -> Option<Deployed> {
    let r = CacheResolver::default();
    let m = block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc)))).ok()??;
    Some(Deployed {
        ir: IrSource::load_from_tagged(Cursor::new(&m.ir_source)).expect("IR"),
        pk: IrSource::load_prover_key_from_tagged(Cursor::new(&m.prover_key)).expect("prover key"),
        vk: tagged_deserialize(&mut &m.verifier_key[..]).expect("verifier key"),
    })
}

/// A real coin, a real tree with it in, and the two preimages a wallet would
/// produce to spend it and to create it. Straight from zswap's own test recipe.
fn zswap_preimages() -> (ProofPreimage, ProofPreimage) {
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let qcoin = QualifiedCoinInfo {
        value: 1_000,
        type_: Default::default(),
        nonce: rng.r#gen(),
        mt_index: 0,
    };
    let coin = CoinInfo::from(&qcoin);
    let recipient = Recipient::Contract(Default::default());
    let tree = MerkleTree::<(), InMemoryDB>::blank(32)
        .try_update_hash(0, coin.commitment(&recipient).0, ())
        .expect("fresh tree")
        .rehash();
    let inp = Input::new_contract_owned(&mut rng, &qcoin, None, Default::default(), &tree)
        .expect("spend preimage");
    let out =
        Output::<_, InMemoryDB>::new_contract_owned(&mut rng, &coin, None, Default::default())
            .expect("output preimage");
    ((*inp.proof).clone(), (*out.proof).clone())
}

fn gate(loc: &'static str, preimage: &ProofPreimage) {
    let Some(d) = deployed(loc) else {
        // A gate that passes because the artefacts were absent is worse than no
        // gate. Skipping is opt-in and loud, the same shape as PNP_ALLOW_NO_GPU.
        if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
            eprintln!("{loc}: not in the zk-params cache; skipped by PNP_ALLOW_NO_ARTEFACTS");
            return;
        }
        panic!(
            "{loc}: not in {} — fetch the proof server's artefacts, or set \
             PNP_ALLOW_NO_ARTEFACTS=1 to skip this gate deliberately",
            pnp_zk_params::cache_dir().display()
        );
    };
    assert_eq!(preimage.key_location.0, loc);

    // C11: same verdict, same skip map as upstream's own preprocess.
    let ours = pnp_zkir_vm::preprocess(&d.ir, preimage).expect("our run accepts the preimage");
    let theirs = d.ir.check(preimage).expect("upstream accepts the preimage");
    assert_eq!(
        ours.pi_skips, theirs,
        "{loc}: pi_skips differ from upstream"
    );
    assert_eq!(
        ours.pis.len(),
        preimage.public_transcript_inputs.len()
            + 1
            + usize::from(d.ir.do_communications_commitment),
        "{loc}: public input count"
    );

    // C10: our witness, the shipped prover key, the shipped verifier key.
    let pis: Vec<Fr> = ours.pis.iter().copied().map(Fr).collect();
    let proof = block_on(prove_unchecked(
        &d.ir,
        ChaCha20Rng::from_seed([42; 32]),
        &CacheParams,
        d.pk.clone(),
        ours.clone(),
    ))
    .expect("proving from our witness");
    d.vk.verify(&PARAMS_VERIFIER, &proof, pis.iter().copied())
        .expect("the shipped verifier key accepts a proof from our witness");

    // Negative control: one wrong cell in OUR witness must not verify. The
    // interesting index is the last one — the earlier cells are the raw inputs
    // and an early cell often participates in nothing a constraint checks.
    let mut bad = Preprocessed {
        memory: ours.memory.clone(),
        pis: ours.pis.clone(),
        pi_skips: ours.pi_skips.clone(),
        binding_input: ours.binding_input,
        comm_comm: ours.comm_comm,
    };
    let last = bad.memory.len() - 1;
    bad.memory[last] += Fr::from(1u64).0;
    let rejected = block_on(prove_unchecked(
        &d.ir,
        ChaCha20Rng::from_seed([42; 32]),
        &CacheParams,
        d.pk.clone(),
        bad,
    ))
    .and_then(|p| {
        d.vk.verify(&PARAMS_VERIFIER, &p, pis.iter().copied())
            .map_err(|e| anyhow::anyhow!("{e:?}"))
    });
    assert!(
        rejected.is_err(),
        "{loc}: a corrupted witness produced an accepted proof"
    );
}

#[test]
fn zswap_spend_from_our_witness_is_accepted_by_the_shipped_verifier() {
    let (spend, _) = zswap_preimages();
    gate("midnight/zswap/spend", &spend);
}

#[test]
fn zswap_output_from_our_witness_is_accepted_by_the_shipped_verifier() {
    let (_, output) = zswap_preimages();
    gate("midnight/zswap/output", &output);
}

/// The third deployed circuit. A Dust UTXO can only be minted through the
/// ledger's own state machine, so this uses the ledger's test state — the same
/// recipe as `midnight-ledger`'s `dust::tests::test_proof_size`.
#[test]
fn dust_spend_from_our_witness_is_accepted_by_the_shipped_verifier() {
    use midnight_ledger::test_utilities::TestState;
    use rand::rngs::StdRng;
    // The ledger's test resolver reads CONTRACT keys from this directory and
    // treats a missing file as "no such key". A Dust spend needs none, so an
    // empty directory is the honest value; the dust artefacts themselves come
    // from the same zk-params cache the other two gates use.
    if std::env::var_os("MIDNIGHT_LEDGER_TEST_STATIC_DIR").is_none() {
        let dir = std::env::temp_dir().join("pnp-zkir-vm-empty-static");
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("MIDNIGHT_LEDGER_TEST_STATIC_DIR", &dir);
    }
    let mut rng = StdRng::seed_from_u64(0x42);
    let mut state = TestState::<InMemoryDB>::new(&mut rng);
    block_on(state.give_fee_token(&mut rng, 1));
    let utxo = state.dust.utxos().next().expect("one dust utxo");
    let spend = state
        .dust
        .spend(&state.dust_key, &utxo, 42, state.time)
        .expect("dust spend")
        .1;
    gate("midnight/dust/spend", &spend.proof);
}
