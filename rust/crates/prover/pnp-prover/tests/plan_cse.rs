//! The compiled gate plans of the deployed circuits: common-subexpression
//! elimination halves them (931 -> 474 ops at zswap/spend), and the counts
//! are pinned so a change to the compiler shows up here before it shows up
//! in a stage table.

use pnp_prover::core::Plan;

fn deployed(loc: &'static str) -> Option<pnp_ir::Circuit<midnight_curves_v1::Fq>> {
    use midnight_proofs_v1::utils::SerdeFormat;
    use midnight_serialize::{Deserializable, Serializable};
    use midnight_transient_crypto::proofs::{KeyLocation, ProverKey, Resolver, Zkir};
    use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
    use midnight_zkir::IrSource;
    use std::borrow::Cow;
    use std::io::Read;
    let r = pnp_zk_params::CacheResolver::default();
    let Some(m) = pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc)))).expect("io")
    else {
        if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
            eprintln!("{loc}: not in the zk-params cache; skipped by PNP_ALLOW_NO_ARTEFACTS");
            return None;
        }
        panic!("{loc}: not in {}", pnp_zk_params::cache_dir().display());
    };
    let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source)).unwrap();
    let pk_wrapper: ProverKey<IrSource> =
        IrSource::load_prover_key_from_tagged(std::io::Cursor::new(&m.prover_key)).unwrap();
    let mut framed = Vec::new();
    Serializable::serialize(&pk_wrapper, &mut framed).unwrap();
    let gz = <Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0).unwrap();
    let mut payload = Vec::new();
    flate2::read::GzDecoder::new(&gz[..])
        .read_to_end(&mut payload)
        .unwrap();
    let mut cursor = &payload[2..];
    let _rel = <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();
    let key = pnp_keygen::v1::read_pk::<_, MidnightCircuit<'static, IrSource>>(
        &mut cursor,
        SerdeFormat::RawBytesUnchecked,
        ir.used_chips(),
    )
    .unwrap();
    Some(key.circuit)
}

fn counts(loc: &'static str) -> Option<(usize, usize, usize)> {
    let cs = deployed(loc)?;
    let refs: Vec<&pnp_ir::Expr<_>> = cs.gates.iter().flat_map(|g| g.polys.iter()).collect();
    let plan = Plan::compile(&refs);
    let (arith, muls) = plan.arithmetic();
    Some((plan.ops.len(), arith, muls))
}

#[test]
fn the_pinned_counts_hold() {
    // zswap/spend: 931 -> 474 ops (an earlier measurement gave the same 931 ->
    // 474), 227 -> 174 multiplications, 468 -> 372 arithmetic ops per row on
    // the gate plan. A compiler change that moves them must move these numbers
    // too, on purpose.
    let Some((ops, _, muls)) = counts("midnight/zswap/spend") else {
        return;
    };
    assert_eq!(
        (ops, muls),
        (PINNED_OPS, PINNED_MULS),
        "zswap/spend gate plan changed shape"
    );
}
const PINNED_OPS: usize = 474;
const PINNED_MULS: usize = 174;
