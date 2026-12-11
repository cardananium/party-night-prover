// Copyright (C) Midnight Foundation
// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// The function `balanced` is adapted from midnight-ledger 8.1.0 (src/test_utilities.rs,
// TestState::balance_tx, the dust loop), Apache-2.0,
// https://github.com/midnightntwrk/midnight-ledger. Modified: a fee margin is
// added to the computed fee. See NOTICE.

//! The transaction fixtures: unproven ledger
//! transactions built by `midnight-ledger 8.1.0`'s own test utilities with
//! fixed seeds, and the state each one was built against.
//!
//! A wallet does not have one proof, it has a transaction, and the ledger
//! walks that transaction in an order that decides the bytes
//! (`Transaction::prove`, `midnight-ledger` `src/prove.rs:150`). Everything
//! `pnp-tx` will be held to is built here, once, from seeds:
//!
//! | fixture | shape | proofs (walk order) |
//! | --- | --- | --- |
//! | `shielded-transfer` | guaranteed: 1 spend, 2 outputs (one to a second wallet, one change); a dust intent for the fee | `dust/spend`, `zswap/spend`, `zswap/output` ×2 |
//! | `fallible-transfer` | guaranteed: 1 spend, 1 output; fallible segment 1: 1 spend, 1 output; the dust intent | `dust/spend`, 2×(`zswap/spend`, `zswap/output`) |
//! | `contract-call` | intent 1: one call of the `count` circuit (an **external** key, [`EXTERNAL_LOCATION`]); the dust intent | `count`, `dust/spend` |
//! | `claim-rewards` | `Transaction::ClaimRewards`, signed with the night key | none |
//! | `empty-offer` | guaranteed: an offer with no inputs, outputs or transients; the dust intent | `dust/spend` |
//! | `guaranteed-only` | guaranteed: 1 spend, 1 output; no intent at all (applied with `enforce_balancing = false`) | `zswap/spend`, `zswap/output` |
//!
//! The dust intent is the ledger's own (`TestState::balance_tx`, segment
//! `0xFEED`), so the fee is what the ledger computes, not a number chosen
//! here. `S = Signature` throughout — the wallet's kind — which is why the
//! claim is signed and not `()`.
//!
//! # Determinism
//!
//! One `StdRng::seed_from_u64(seed)` per fixture drives every draw: the
//! test state's keys, the coins' nonces, the Merkle path, the binding
//! randomness, the dust shuffle, the signature. The persistent maps the
//! ledger uses (`storage::storage::HashMap`) are content-addressed, so the
//! serialised bytes are a function of the seed alone;
//! `pnp-conformance/tests/tx_goldens.rs` asserts the rebuilt bytes equal the
//! committed ones (`PNP_REGEN=1` overwrites).
//!
//! # The external key
//!
//! The ledger's packaged tests need compiled Compact contracts that are not
//! in the crates.io package, so the contract fixture calls a circuit
//! written here as ZKIR: [`count_ir`] declares the transcript of a
//! `Counter.increment(1)` as public inputs, one `PiSkip` per op as Compact
//! does, over a communications commitment and one private witness (a
//! boolean asserted true). Its [`ProvingKeyMaterial`] is **upstream's**
//! keygen (`Zkir::keygen`: `setup_vk`/`setup_pk` of the 0.7.1 zk-stdlib
//! over the SRS cache) serialised exactly as a `.prover`/`.verifier`/`.bzkir`
//! triple, because that is the only format upstream's `ProofPreimage::prove`
//! and our `read_pk` both consume; `pnp-keygen` emits our own `Key`, which
//! is not an interchange format. Keygen is deterministic, so the material is
//! rebuilt at test time and its SHA-256s are pinned beside the fixtures
//! rather than committing a multi-megabyte key.
//!
//! # No runtime
//!
//! Nothing here needs tokio: the ledger's async surface (`give_fee_token`,
//! `balance_tx`, `Transaction::prove`) is driven by `pollster::block_on`.
//! `give_fee_token` goes through `test_resolver`, which requires
//! `MIDNIGHT_LEDGER_TEST_STATIC_DIR`; [`build`] points it at an empty
//! directory when it is unset, as `pnp-prover/tests/proofs.rs` does.

use std::{
    borrow::Cow,
    collections::HashMap as StdHashMap,
    io,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};

use midnight_base_crypto::signatures::Signature;
use midnight_coin_structure::coin::{Info as CoinInfo, ShieldedTokenType, UserAddress};
use midnight_ledger::{
    construct::{partition_transcripts, ContractCallPrototype, PreTranscript},
    structure::{
        ClaimKind, ClaimRewardsTransaction, ContractDeploy, OutputInstructionUnshielded,
        ProofMarker, ProofPreimageMarker, SystemTransaction, Transaction, INITIAL_PARAMETERS,
    },
    test_utilities::{test_intents, TestState},
    verify::WellFormedStrictness,
};
use midnight_onchain_runtime::{
    context::QueryContext,
    ops::{Key, Op},
    result_mode::ResultModeVerify,
    state::{ContractOperation, ContractState, StateValue},
    transcript::Transcript,
};
use midnight_serialize::{tagged_deserialize, tagged_serialize};
use midnight_storage::{arena::Sp, db::InMemoryDB, storage::HashMap};
use midnight_transient_crypto::{
    commitment::PedersenRandomness,
    proofs::{
        KeyLocation, ParamsProver, ParamsProverProvider, ProvingKeyMaterial, VerifierKey, Zkir,
    },
    repr::FieldRepr,
};
use midnight_zkir::{Instruction, IrSource};
use midnight_zswap::{keys::SecretKeys, Offer, Output};
use rand::{rngs::StdRng, Rng, SeedableRng};

/// The cost model `Transaction::prove` prices noops with — re-exported so a
/// caller of the walk needs no `onchain-runtime` dependency of its own.
pub use midnight_onchain_runtime::cost_model::{CostModel, INITIAL_COST_MODEL};

/// An unproven transaction as a wallet hands it to the prover.
pub type Unproven = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
/// The proven transaction `Transaction::prove` returns for it.
pub type Proven = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;

/// The fixtures, in the order the gate walks them.
pub const NAMES: [&str; 6] = [
    "shielded-transfer",
    "fallible-transfer",
    "contract-call",
    "claim-rewards",
    "empty-offer",
    "guaranteed-only",
];

/// The contract fixture's key location: the entry point's name, as
/// `midnight-js` and the ledger's `serialize_request_body` key a dApp's
/// circuits (not under `midnight/`, so no built-in resolver claims it).
pub const EXTERNAL_LOCATION: &str = "count";

/// The network every fixture is built for (the ledger's test network).
pub const NETWORK: &str = "local-test";

/// The builder's seed for a fixture: `StdRng::seed_from_u64` of this drives
/// every draw in [`build`].
pub fn seed_of(name: &str) -> u64 {
    match name {
        "shielded-transfer" => 0x1601,
        "fallible-transfer" => 0x1602,
        "contract-call" => 0x1603,
        "claim-rewards" => 0x1604,
        "empty-offer" => 0x1605,
        "guaranteed-only" => 0x1606,
        _ => panic!("{name}: not a transaction fixture"),
    }
}

/// One fixture: the unproven transaction, the state it is valid against,
/// and how strictly the ledger should judge it.
pub struct Fixture {
    pub name: &'static str,
    /// The builder's seed (not the prover's).
    pub seed: u64,
    /// The ledger and local wallet state the transaction was built from —
    /// apply the proven transaction here (`TestState::assert_apply`).
    pub state: TestState<InMemoryDB>,
    pub tx: Unproven,
    /// `WellFormedStrictness::default()` except for `guaranteed-only`, which
    /// carries no fee and is applied with `enforce_balancing = false`.
    pub strictness: WellFormedStrictness,
    /// The key material the dApp would supply (`Resolver.external_resolver`):
    /// `count` for `contract-call`, nothing for the rest.
    pub external: Vec<(String, ProvingKeyMaterial)>,
}

impl Fixture {
    /// `tagged_serialize(tx)`: the bytes `fixtures/tx/<name>.unproven` holds.
    pub fn bytes(&self) -> Vec<u8> {
        serialize(&self.tx)
    }
}

/// `tagged_serialize` of an unproven transaction.
pub fn serialize(tx: &Unproven) -> Vec<u8> {
    let mut out = Vec::new();
    tagged_serialize(tx, &mut out).expect("in-memory serialisation");
    out
}

/// The inverse of [`serialize`].
pub fn deserialize(bytes: &[u8]) -> io::Result<Unproven> {
    tagged_deserialize(&mut &bytes[..])
}

/// `tagged_serialize` of a proven transaction — what `goldens/tx.txt` hashes.
pub fn serialize_proven(tx: &Proven) -> Vec<u8> {
    let mut out = Vec::new();
    tagged_serialize(tx, &mut out).expect("in-memory serialisation");
    out
}

/// The inverse of [`serialize_proven`].
pub fn deserialize_proven(bytes: &[u8]) -> io::Result<Proven> {
    tagged_deserialize(&mut &bytes[..])
}

/// `test_resolver` (reached through `give_fee_token`'s reward claim) insists
/// on `MIDNIGHT_LEDGER_TEST_STATIC_DIR`; nothing in these fixtures reads a
/// file under it (the built-in keys come from the zk-params cache and the
/// external one from [`external_material`]), so an empty directory
/// satisfies it.
pub fn ensure_static_dir() {
    if std::env::var_os("MIDNIGHT_LEDGER_TEST_STATIC_DIR").is_none() {
        let dir = std::env::temp_dir().join("pnp-tx-empty-static");
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::env::set_var("MIDNIGHT_LEDGER_TEST_STATIC_DIR", &dir);
    }
}

/// The SRS from the zk-params cache (`MIDNIGHT_PP`, else the XDG cache), one
/// `ParamsProver` per `k`, read once. No network: a missing file is an error
/// by name, exactly as `FetchMode::Synchronous` would report it.
#[derive(Default)]
pub struct CacheParams {
    loaded: Mutex<StdHashMap<u8, ParamsProver>>,
}

impl CacheParams {
    /// `<cache>/bls_midnight_2p<k>`.
    pub fn path(k: u8) -> PathBuf {
        pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}"))
    }

    /// The parameters for `k`, read on first use.
    pub fn get(&self, k: u8) -> io::Result<ParamsProver> {
        if let Some(p) = self.loaded.lock().unwrap().get(&k) {
            return Ok(p.clone());
        }
        let path = Self::path(k);
        let file = std::fs::File::open(&path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("{}: {e} (ci/fetch-artefacts.sh)", path.display()),
            )
        })?;
        let params = ParamsProver::read(io::BufReader::new(file))?;
        self.loaded.lock().unwrap().insert(k, params.clone());
        Ok(params)
    }
}

impl ParamsProverProvider for CacheParams {
    async fn get_params(&self, k: u8) -> io::Result<ParamsProver> {
        self.get(k)
    }
}

// ---- the external circuit ----------------------------------------------------

/// The ZKIR of the `count` circuit for a given public transcript: the
/// program's ops as public inputs (`LoadImm` + `DeclarePubInput` per field of
/// `op.field_repr`, then one `PiSkip { guard: None, count }` per op — the
/// grouping `ContractCall::prove` consumes one entry of per op), a
/// communications commitment over no inputs and no outputs (the call's
/// `input` and `output` are `()`), and one private witness: a boolean the
/// circuit constrains and asserts. `ContractCall::public_inputs` is
/// `[binding_input, communication_commitment, field_repr(ops)…]`, which is
/// exactly the statement `IrSource::preprocess` assembles from this.
pub fn count_ir(program: &[Op<ResultModeVerify, InMemoryDB>]) -> IrSource {
    count_ir_padded(program, COUNT_PAD)
}

/// How many Poseidon rounds [`count_ir`] chains after its witness check to
/// give the circuit a production-shaped `k`: a bare transcript check is
/// k=6, and the paged prover is exercised from k=12 up (the deployed circuits
/// are k=13..15). Measured by `tests::count_circuit_k_by_pad`: pad 0 → k=6,
/// 8 → 8, 16 → 9, 32 → 10, 48 → 11, 96 → 12.
pub const COUNT_PAD: u32 = 96;

/// [`count_ir`] with `pad` chained `TransientHash`es of the witness (each
/// hashes the previous result with the witness bit; the results are
/// unconstrained rows, which is all the padding needs to be).
pub fn count_ir_padded(program: &[Op<ResultModeVerify, InMemoryDB>], pad: u32) -> IrSource {
    let mut ins = vec![
        Instruction::PrivateInput { guard: None }, // mem[0]
        Instruction::ConstrainToBoolean { var: 0 },
        Instruction::Assert { cond: 0 },
    ];
    let mut next: u32 = 1;
    let mut last: u32 = 0;
    for _ in 0..pad {
        ins.push(Instruction::TransientHash {
            inputs: vec![last, 0],
        });
        last = next;
        next += 1;
    }
    for op in program {
        let mut fields = Vec::new();
        op.field_repr(&mut fields);
        for f in &fields {
            ins.push(Instruction::LoadImm {
                imm: midnight_transient_crypto_v3::curve::Fr::from_le_bytes(&f.as_le_bytes())
                    .expect("the scalar encodings agree"),
            });
            ins.push(Instruction::DeclarePubInput { var: next });
            next += 1;
        }
        ins.push(Instruction::PiSkip {
            guard: None,
            count: fields.len() as u32,
        });
    }
    IrSource {
        version: midnight_zkir::IrMinorVersion::V0,
        num_inputs: 0,
        do_communications_commitment: true,
        instructions: Arc::new(ins),
    }
}

/// The program of the contract fixture's call: `Counter.increment(1)` on
/// cell `0` of the contract state (`Counter_increment!([key!(0u8)], false,
/// 1u64)` of the ledger's program fragments, written out).
pub fn count_program() -> Vec<Op<ResultModeVerify, InMemoryDB>> {
    vec![
        Op::Idx {
            cached: false,
            push_path: true,
            path: vec![Key::Value(0u8.into())].into(),
        },
        Op::Addi { immediate: 1 },
        Op::Ins { cached: true, n: 1 },
    ]
}

/// The contract's initial state: one counter at `0`, the `count` operation
/// carrying `vk`.
pub fn count_contract(vk: VerifierKey) -> ContractState<InMemoryDB> {
    ContractState::new(
        StateValue::Array(vec![StateValue::Cell(Sp::new(0u64.into()))].into()),
        HashMap::new().insert(
            EXTERNAL_LOCATION.as_bytes().into(),
            ContractOperation::new(Some(vk)),
        ),
        Default::default(),
    )
}

/// The `count` circuit's key material, keygen'd once per process with
/// upstream's `Zkir::keygen` over the SRS cache and serialised as the
/// `.prover` / `.verifier` / `.bzkir` triple (`tagged_serialize` of
/// `ProverKey<IrSource>`, `VerifierKey`, `IrSource`). Deterministic: the
/// gate pins its SHA-256s. `Err` names the missing SRS.
pub fn external_material() -> Result<&'static ProvingKeyMaterial, String> {
    static MATERIAL: OnceLock<Result<ProvingKeyMaterial, String>> = OnceLock::new();
    MATERIAL
        .get_or_init(|| {
            let ir = count_ir(&count_transcript_program());
            let params = CacheParams::default();
            let (pk, vk) = pollster::block_on(ir.keygen(&params))
                .map_err(|e| format!("count: keygen: {e}"))?;
            let ser = |what: &str, f: &mut dyn FnMut(&mut Vec<u8>) -> io::Result<()>| {
                let mut out = Vec::new();
                f(&mut out).map_err(|e| format!("count: serialise {what}: {e}"))?;
                Ok::<_, String>(out)
            };
            Ok(ProvingKeyMaterial {
                prover_key: ser("prover key", &mut |o| {
                    IrSource::serialize_stdlib_v1_prover_key_to_tagged(ir.version, &pk, o)
                })?,
                verifier_key: ser("verifier key", &mut |o| tagged_serialize(&vk, o))?,
                ir_source: ser("ir", &mut |o| ir.serialize_to_tagged(o))?,
            })
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Write the `count` material as the `.prover` / `.verifier` / `.bzkir`
/// triple a host resolves from a directory (`<dir>/count.prover`, …), the
/// layout of the zk-params cache and of a dApp's zkConfig.
pub fn write_external_material(dir: &std::path::Path) -> Result<(), String> {
    let m = external_material()?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (ext, bytes) in [
        ("prover", &m.prover_key),
        ("verifier", &m.verifier_key),
        ("bzkir", &m.ir_source),
    ] {
        let path = dir.join(format!("{EXTERNAL_LOCATION}.{ext}"));
        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// The `count` circuit's `k` (upstream's `Zkir::k`: `MidnightCircuit::min_k`).
pub fn external_k() -> u8 {
    count_ir(&count_transcript_program()).k()
}

/// The ops the ledger's transcript of [`count_program`] carries after
/// `partition_transcripts` — the program the circuit must declare. Built
/// against a blank counter, which is what the fixture's contract holds when
/// the call is made.
fn count_transcript_program() -> Vec<Op<ResultModeVerify, InMemoryDB>> {
    // `partition_transcripts` does not alter this program (no checkpoints, no
    // calls, no branches), but it is the ledger's transcript that decides the
    // statement, so ask it rather than assume.
    let contract = count_contract_without_key();
    let deploy = ContractDeploy::new(&mut StdRng::seed_from_u64(0), contract.clone());
    let addr = deploy.address();
    let pair = partition_transcripts(
        &[PreTranscript {
            context: QueryContext::new(contract.data, addr),
            program: count_program(),
            comm_comm: None,
        }],
        &INITIAL_PARAMETERS,
    )
    .expect("the counter program partitions")
    .remove(0);
    let guaranteed: Transcript<InMemoryDB> = pair.0.expect("a guaranteed transcript");
    assert!(pair.1.is_none(), "the counter program has no fallible part");
    guaranteed.program.iter_deref().cloned().collect()
}

fn count_contract_without_key() -> ContractState<InMemoryDB> {
    ContractState::new(
        StateValue::Array(vec![StateValue::Cell(Sp::new(0u64.into()))].into()),
        HashMap::new().insert(
            EXTERNAL_LOCATION.as_bytes().into(),
            ContractOperation::new(None),
        ),
        Default::default(),
    )
}

// ---- the builders --------------------------------------------------------------

/// The shielded token every fixture moves (the ledger tests' default).
fn token() -> ShieldedTokenType {
    ShieldedTokenType(Default::default())
}

/// A test state with dust to pay fees: the dust registration, one NIGHT
/// reward, and the clock run forward to the generation cap
/// (`TestState::give_fee_token`).
fn funded_state(rng: &mut StdRng) -> TestState<InMemoryDB> {
    ensure_static_dir();
    let mut state = TestState::<InMemoryDB>::new(rng);
    pollster::block_on(state.give_fee_token(rng, 1));
    state
}

/// A shielded coin of `value` to the state's wallet.
fn shielded_coin(state: &mut TestState<InMemoryDB>, rng: &mut StdRng, value: u128) {
    state.rewards_shielded(rng, token(), value);
}

/// The wallet's coins, oldest first, as `balance_tx` would pick them.
fn coins(state: &TestState<InMemoryDB>) -> Vec<midnight_coin_structure::coin::QualifiedInfo> {
    state.zswap.coins.iter().map(|(_, c)| *c).collect()
}

/// An output of `value` to `keys` in `segment`.
fn output_to(
    rng: &mut StdRng,
    keys: &SecretKeys,
    value: u128,
    segment: u16,
) -> Output<midnight_transient_crypto::proofs::ProofPreimage, InMemoryDB> {
    let coin = CoinInfo {
        nonce: rng.r#gen(),
        value,
        type_: token(),
    };
    Output::new(
        rng,
        &coin,
        Some(segment),
        &keys.coin_public_key(),
        Some(keys.enc_public_key()),
    )
    .expect("output creation")
}

/// The fee margin over the ledger's unproven estimate, in parts per
/// thousand. `Transaction::fees` on a `ProofPreimageMarker` transaction
/// sizes it as `erase_proofs()` plus the bare proof sizes
/// (`<()>::estimated_tx_size`), which undercounts the `ProofVersioned`
/// framing of each real proof: 9 bytes on the shielded transfer, 4.5·10^11
/// specks at the initial prices, and the ledger refuses the proven
/// transaction as `BalanceCheckOverspend`. The ledger's own tests do not
/// see this because `balance_tx::<ProofMarker>` prices a `mock_prove`, whose
/// proofs are framed exactly. 1 % covers it many times over; the surplus is
/// simply paid.
pub const FEE_MARGIN_PER_MILLE: u128 = 10;

/// The ledger's balancing (`TestState::balance_tx`'s dust loop, verbatim
/// but for [`FEE_MARGIN_PER_MILLE`]): the dust fee intent at segment
/// `0xFEED`, spending the wallet's dust UTXOs in a seeded shuffle, grown
/// until the merged transaction balances. Every offer here balances its
/// shielded tokens by construction, so only dust is ever short.
fn balanced(state: &mut TestState<InMemoryDB>, rng: &mut StdRng, tx: Unproven) -> Unproven {
    use midnight_coin_structure::coin::TokenType;
    use midnight_ledger::dust::{DustActions, DustOutput};
    use midnight_ledger::structure::Intent;
    use rand::seq::SliceRandom;
    let params = state.ledger.parameters.clone();
    let fee_of = |t: &Unproven| -> u128 {
        let f = t
            .fees(&params, false)
            .expect("fees of an unproven transaction");
        f + f * FEE_MARGIN_PER_MILLE / 1000
    };
    let mut merged = tx.clone();
    let old_dust = state.dust.clone();
    let mut last_dust: u128 = 0;
    while let Some(mut dust) = merged
        .balance(Some(fee_of(&merged)))
        .expect("balance")
        .get(&(TokenType::Dust, 0))
        .and_then(|bal| (*bal < 0).then_some((-*bal) as u128))
    {
        dust += last_dust;
        last_dust = dust;
        let mut spends = midnight_storage::storage::Array::new();
        let mut utxos = old_dust.utxos().collect::<Vec<_>>();
        utxos.shuffle(rng);
        for qdo in utxos {
            if dust == 0 {
                break;
            }
            let gen_info = old_dust.generation_info(&qdo).expect("generation info");
            let value = DustOutput::from(qdo).updated_value(&gen_info, state.time, &params.dust);
            let v_fee = u128::min(value, dust);
            dust = dust.saturating_sub(value);
            let (new_dust, spend) = state
                .dust
                .spend(&state.dust_key, &qdo, v_fee, state.time)
                .expect("dust spend");
            state.dust = new_dust;
            spends = spends.push(spend);
        }
        assert!(dust == 0, "the wallet's dust does not cover the fee");
        let mut intent = Intent::empty(rng, state.time);
        intent.dust_actions = Some(Sp::new(DustActions {
            spends,
            registrations: vec![].into(),
            ctime: state.time,
        }));
        let fee_tx: Unproven =
            Transaction::from_intents(NETWORK, HashMap::new().insert(0xFEED, intent));
        merged = tx.merge(&fee_tx).expect("merge the fee intent");
    }
    merged
}

fn standard(
    guaranteed: Option<Offer<midnight_transient_crypto::proofs::ProofPreimage, InMemoryDB>>,
    fallible: HashMap<
        u16,
        Offer<midnight_transient_crypto::proofs::ProofPreimage, InMemoryDB>,
        InMemoryDB,
    >,
) -> Unproven {
    Transaction::new(NETWORK, HashMap::new(), guaranteed, fallible)
}

/// Build a fixture from its seed. Panics on an unknown name or a missing
/// artefact (the SRS for the external key); everything else is deterministic.
pub fn build(name: &str) -> Fixture {
    let name: &'static str = NAMES
        .iter()
        .copied()
        .find(|n| *n == name)
        .unwrap_or_else(|| panic!("{name}: not a transaction fixture"));
    let seed = seed_of(name);
    let mut rng = StdRng::seed_from_u64(seed);
    let mut strictness = WellFormedStrictness::default();
    let mut external = Vec::new();
    let (state, tx) = match name {
        "shielded-transfer" => {
            let mut state = funded_state(&mut rng);
            shielded_coin(&mut state, &mut rng, 100_000_000);
            let bob = SecretKeys::from_rng_seed(&mut rng);
            let coin = coins(&state)[0];
            let (next, input) = state
                .zswap
                .spend(&mut rng, &state.zswap_keys, &coin, Some(0))
                .expect("spend");
            state.zswap = next;
            let to_bob = output_to(&mut rng, &bob, 30_000_000, 0);
            let change = output_to(&mut rng, &state.zswap_keys, 70_000_000, 0);
            let offer = Offer {
                inputs: vec![input].into(),
                outputs: vec![to_bob, change].into(),
                transient: vec![].into(),
                deltas: vec![].into(),
            };
            let tx = balanced(&mut state, &mut rng, standard(Some(offer), HashMap::new()));
            (state, tx)
        }
        "fallible-transfer" => {
            let mut state = funded_state(&mut rng);
            shielded_coin(&mut state, &mut rng, 100_000_000);
            shielded_coin(&mut state, &mut rng, 50_000_000);
            let bob = SecretKeys::from_rng_seed(&mut rng);
            let cs = coins(&state);
            let (a, b) = if cs[0].value == 100_000_000 {
                (cs[0], cs[1])
            } else {
                (cs[1], cs[0])
            };
            let (next, input_a) = state
                .zswap
                .spend(&mut rng, &state.zswap_keys, &a, Some(0))
                .expect("spend");
            state.zswap = next;
            let (next, input_b) = state
                .zswap
                .spend(&mut rng, &state.zswap_keys, &b, Some(1))
                .expect("spend");
            state.zswap = next;
            let guaranteed = Offer {
                inputs: vec![input_a].into(),
                outputs: vec![output_to(&mut rng, &bob, 100_000_000, 0)].into(),
                transient: vec![].into(),
                deltas: vec![].into(),
            };
            let fallible = Offer {
                inputs: vec![input_b].into(),
                outputs: vec![output_to(&mut rng, &state.zswap_keys, 50_000_000, 1)].into(),
                transient: vec![].into(),
                deltas: vec![].into(),
            };
            let tx = balanced(
                &mut state,
                &mut rng,
                standard(Some(guaranteed), HashMap::new().insert(1, fallible)),
            );
            (state, tx)
        }
        "contract-call" => {
            let material = external_material().unwrap_or_else(|e| panic!("{e}"));
            let vk: VerifierKey = tagged_deserialize(&mut &material.verifier_key[..])
                .expect("the count verifier key");
            external.push((EXTERNAL_LOCATION.to_string(), material.clone()));
            let mut state = funded_state(&mut rng);
            // Deploy the contract (no proofs; fee-free as the ledger's own tests do it).
            let deploy = ContractDeploy::new(&mut rng, count_contract(vk));
            let addr = deploy.address();
            let deploy_tx: Unproven = Transaction::from_intents(
                NETWORK,
                test_intents(&mut rng, Vec::new(), Vec::new(), vec![deploy], state.time),
            );
            let mut unbalanced = WellFormedStrictness::default();
            unbalanced.enforce_balancing = false;
            state.assert_apply(&deploy_tx, unbalanced);
            // The call.
            let transcripts = partition_transcripts(
                &[PreTranscript {
                    context: QueryContext::new(
                        state.ledger.index(addr).expect("deployed").data,
                        addr,
                    ),
                    program: count_program(),
                    comm_comm: None,
                }],
                &INITIAL_PARAMETERS,
            )
            .expect("the counter program partitions")
            .remove(0);
            {
                let declared = count_transcript_program();
                let got: Vec<_> = transcripts
                    .0
                    .as_ref()
                    .expect("guaranteed")
                    .program
                    .iter_deref()
                    .cloned()
                    .collect();
                assert!(
                    got == declared && transcripts.1.is_none(),
                    "the call's transcript is not the one the count circuit declares"
                );
            }
            let call = ContractCallPrototype {
                address: addr,
                entry_point: EXTERNAL_LOCATION.as_bytes().into(),
                op: ContractOperation::new(Some(
                    tagged_deserialize(&mut &material.verifier_key[..]).expect("vk"),
                )),
                guaranteed_public_transcript: transcripts.0,
                fallible_public_transcript: transcripts.1,
                private_transcript_outputs: vec![true.into()],
                input: ().into(),
                output: ().into(),
                communication_commitment_rand: rng.r#gen(),
                key_location: KeyLocation(Cow::Borrowed(EXTERNAL_LOCATION)),
            };
            let tx: Unproven = Transaction::from_intents(
                NETWORK,
                test_intents(&mut rng, vec![call], Vec::new(), Vec::new(), state.time),
            );
            let tx = balanced(&mut state, &mut rng, tx);
            (state, tx)
        }
        "claim-rewards" => {
            let mut state = funded_state(&mut rng);
            let amount = u128::max(1_000_000, state.ledger.parameters.min_claimable_rewards());
            let address = UserAddress::from(state.night_key.verifying_key());
            state
                .apply_system_tx(&SystemTransaction::DistributeReserve(amount))
                .expect("distribute reserve");
            state
                .apply_system_tx(&SystemTransaction::DistributeNight(
                    ClaimKind::Reward,
                    vec![OutputInstructionUnshielded {
                        amount,
                        target_address: address,
                        nonce: rng.r#gen(),
                    }],
                ))
                .expect("distribute night");
            let unsigned: ClaimRewardsTransaction<(), InMemoryDB> = ClaimRewardsTransaction {
                network_id: NETWORK.into(),
                value: amount,
                owner: state.night_key.verifying_key(),
                nonce: rng.r#gen(),
                signature: (),
                kind: ClaimKind::Reward,
            };
            let signature = state.night_key.sign(&mut rng, &unsigned.data_to_sign());
            let tx: Unproven = Transaction::ClaimRewards(unsigned.add_signature(signature));
            (state, tx)
        }
        "empty-offer" => {
            let mut state = funded_state(&mut rng);
            let offer = Offer {
                inputs: vec![].into(),
                outputs: vec![].into(),
                transient: vec![].into(),
                deltas: vec![].into(),
            };
            let tx = balanced(&mut state, &mut rng, standard(Some(offer), HashMap::new()));
            (state, tx)
        }
        "guaranteed-only" => {
            let mut state = funded_state(&mut rng);
            shielded_coin(&mut state, &mut rng, 100_000_000);
            let coin = coins(&state)[0];
            let (next, input) = state
                .zswap
                .spend(&mut rng, &state.zswap_keys, &coin, Some(0))
                .expect("spend");
            state.zswap = next;
            let offer = Offer {
                inputs: vec![input].into(),
                outputs: vec![output_to(&mut rng, &state.zswap_keys, 100_000_000, 0)].into(),
                transient: vec![].into(),
                deltas: vec![].into(),
            };
            strictness.enforce_balancing = false;
            (state, standard(Some(offer), HashMap::new()))
        }
        _ => unreachable!(),
    };
    Fixture {
        name,
        seed,
        state,
        tx,
        strictness,
        external,
    }
}

/// The shape of a transaction, as data: what the table in the module
/// documentation says, checkable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    /// `Transaction::ClaimRewards`.
    pub claim: bool,
    /// Intent segments, ascending.
    pub intents: Vec<u16>,
    /// Contract calls across the intents.
    pub calls: usize,
    /// Dust spends across the intents.
    pub dust_spends: usize,
    /// The guaranteed offer's `(inputs, outputs, transients)`, if present.
    pub guaranteed: Option<(usize, usize, usize)>,
    /// Each fallible offer's `(segment, inputs, outputs, transients)`, ascending.
    pub fallible: Vec<(u16, usize, usize, usize)>,
}

/// The [`Shape`] of an unproven transaction.
pub fn shape(tx: &Unproven) -> Shape {
    use midnight_ledger::structure::ContractAction;
    let Transaction::Standard(stx) = tx else {
        return Shape {
            claim: true,
            intents: Vec::new(),
            calls: 0,
            dust_spends: 0,
            guaranteed: None,
            fallible: Vec::new(),
        };
    };
    let mut intents: Vec<u16> = stx.intents.iter().map(|kv| *kv.0).collect();
    intents.sort();
    let mut calls = 0;
    let mut dust_spends = 0;
    for kv in stx.intents.iter() {
        calls +=
            kv.1.actions
                .iter_deref()
                .filter(|a| matches!(a, ContractAction::Call(_)))
                .count();
        dust_spends +=
            kv.1.dust_actions
                .as_ref()
                .map(|d| d.spends.len())
                .unwrap_or(0);
    }
    let guaranteed = stx
        .guaranteed_coins
        .as_ref()
        .map(|o| (o.inputs.len(), o.outputs.len(), o.transient.len()));
    let mut fallible: Vec<_> = stx
        .fallible_coins
        .iter()
        .map(|kv| {
            (
                *kv.0,
                kv.1.inputs.len(),
                kv.1.outputs.len(),
                kv.1.transient.len(),
            )
        })
        .collect();
    fallible.sort();
    Shape {
        claim: false,
        intents,
        calls,
        dust_spends,
        guaranteed,
        fallible,
    }
}

/// The shape each fixture is built to have — what [`shape`] must report
/// for it (the gate asserts this).
pub fn expected_shape(name: &str) -> Shape {
    let none = Shape {
        claim: false,
        intents: Vec::new(),
        calls: 0,
        dust_spends: 0,
        guaranteed: None,
        fallible: Vec::new(),
    };
    match name {
        "shielded-transfer" => Shape {
            intents: vec![0xFEED],
            dust_spends: 1,
            guaranteed: Some((1, 2, 0)),
            ..none
        },
        "fallible-transfer" => Shape {
            intents: vec![0xFEED],
            dust_spends: 1,
            guaranteed: Some((1, 1, 0)),
            fallible: vec![(1, 1, 1, 0)],
            ..none
        },
        "contract-call" => Shape {
            intents: vec![1, 0xFEED],
            calls: 1,
            dust_spends: 1,
            ..none
        },
        "claim-rewards" => Shape {
            claim: true,
            ..none
        },
        "empty-offer" => Shape {
            intents: vec![0xFEED],
            dust_spends: 1,
            guaranteed: Some((0, 0, 0)),
            ..none
        },
        "guaranteed-only" => Shape {
            guaranteed: Some((1, 1, 0)),
            ..none
        },
        _ => panic!("{name}: not a transaction fixture"),
    }
}

/// The preimages of an unproven transaction in *construction* order —
/// intents (calls, then dust spends) by segment, the guaranteed offer's
/// inputs, outputs and transients, then each fallible offer's — with their
/// key locations. Not the walk (that is `pnp-conformance::tx::describe`),
/// but what a caller can count without proving: `len()` is the number of
/// proofs.
pub fn preimages(tx: &Unproven) -> Vec<(String, midnight_transient_crypto::proofs::ProofPreimage)> {
    use midnight_ledger::structure::{ContractAction, ProofPreimageVersioned};
    let mut out = Vec::new();
    let Transaction::Standard(stx) = tx else {
        return out;
    };
    let mut segs: Vec<_> = stx.intents.iter().map(|kv| (*kv.0, kv.1.clone())).collect();
    segs.sort_by_key(|(s, _)| *s);
    for (_, intent) in segs {
        for action in intent.actions.iter_deref() {
            if let ContractAction::Call(call) = action {
                #[allow(irrefutable_let_patterns)]
                let ProofPreimageVersioned::V2(p) = &call.proof
                else {
                    unreachable!("ProofPreimageVersioned has one variant in 8.1.0")
                };
                out.push((p.key_location.0.to_string(), (**p).clone()));
            }
        }
        if let Some(da) = intent.dust_actions.as_ref() {
            for spend in da.spends.iter_deref() {
                out.push((spend.proof.key_location.0.to_string(), spend.proof.clone()));
            }
        }
    }
    let mut offers: Vec<_> = stx
        .guaranteed_coins
        .iter()
        .map(|o| (0u16, (**o).clone()))
        .collect();
    let mut fallible: Vec<_> = stx
        .fallible_coins
        .iter()
        .map(|kv| (*kv.0, (*kv.1).clone()))
        .collect();
    fallible.sort_by_key(|(s, _)| *s);
    offers.extend(fallible);
    for (_, offer) in offers {
        for i in offer.inputs.iter_deref() {
            out.push((i.proof.key_location.0.to_string(), (*i.proof).clone()));
        }
        for o in offer.outputs.iter_deref() {
            out.push((o.proof.key_location.0.to_string(), (*o.proof).clone()));
        }
        for t in offer.transient.iter_deref() {
            out.push((
                t.proof_input.key_location.0.to_string(),
                (*t.proof_input).clone(),
            ));
            out.push((
                t.proof_output.key_location.0.to_string(),
                (*t.proof_output).clone(),
            ));
        }
    }
    out
}

/// The three deployed circuits' preimages, from the recipes the network's own
/// code runs: zswap through midnight-zswap 8.1.0 (`ChaCha20Rng` seeded
/// `[7; 32]`), dust through the ledger's test state (`StdRng` seeded `0x42`).
/// No proving and no SRS; deterministic. `(fixture name, tagged_serialize of
/// the `ProofPreimage`)`, in [`crate::deployed::CIRCUITS`] order — what the
/// fixture cache's `conformance/deployed/<name>.preimage` holds
/// (`pnp-conformance`'s `fixtures` example writes them,
/// `fixtures/deployed/manifest.txt` pins them).
pub fn deployed_preimages() -> Vec<(&'static str, Vec<u8>)> {
    use midnight_coin_structure::{coin::QualifiedInfo as QualifiedCoinInfo, transfer::Recipient};
    use midnight_transient_crypto::merkle_tree::MerkleTree;
    use midnight_zswap::Input;
    use rand_chacha::ChaCha20Rng;

    ensure_static_dir();
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let qcoin = QualifiedCoinInfo {
        value: 1_000,
        type_: Default::default(),
        nonce: rng.r#gen(),
        mt_index: 0,
    };
    let coin = CoinInfo::from(&qcoin);
    let tree = MerkleTree::<(), InMemoryDB>::blank(32)
        .try_update_hash(
            0,
            coin.commitment(&Recipient::Contract(Default::default())).0,
            (),
        )
        .expect("a one-leaf tree")
        .rehash();
    let spend = (*Input::new_contract_owned(&mut rng, &qcoin, None, Default::default(), &tree)
        .expect("the zswap spend recipe")
        .proof)
        .clone();
    let output =
        (*Output::<_, InMemoryDB>::new_contract_owned(&mut rng, &coin, None, Default::default())
            .expect("the zswap output recipe")
            .proof)
            .clone();
    let dust = {
        let mut rng = StdRng::seed_from_u64(0x42);
        let mut state = TestState::<InMemoryDB>::new(&mut rng);
        pollster::block_on(state.give_fee_token(&mut rng, 1));
        let utxo = state.dust.utxos().next().expect("a dust utxo");
        state
            .dust
            .spend(&state.dust_key, &utxo, 42, state.time)
            .expect("the dust spend recipe")
            .1
            .proof
    };
    let ser = |p: &midnight_transient_crypto::proofs::ProofPreimage| {
        let mut out = Vec::new();
        tagged_serialize(p, &mut out).expect("in-memory serialisation");
        out
    };
    vec![
        ("dust-spend", ser(&dust)),
        ("zswap-output", ser(&output)),
        ("zswap-spend", ser(&spend)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pad that puts `count` in the deployed circuits' range: printed
    /// so the choice of [`COUNT_PAD`] is a measurement, not a guess.
    #[test]
    fn count_circuit_k_by_pad() {
        let program = count_program();
        for pad in [0u32, 8, 16, 32, 48, 64, 96] {
            let ir = count_ir_padded(&program, pad);
            eprintln!(
                "count: pad {pad:3} -> k={} ({} instructions)",
                ir.k(),
                ir.instructions.len()
            );
        }
        assert!(
            external_k() >= 10,
            "the padded count circuit should be k >= 10, got {}",
            external_k()
        );
    }
}
