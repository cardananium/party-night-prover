//! The same relation, compiled against both prover lines.
//!
//! `src/relation.rs` is one file. It is `include!`d twice — once into [`v1`],
//! where `dep::*` points at midnight-proofs 0.7.1 / curves 0.2.0 / circuits
//! 6.1.0 / zk-stdlib 1.1.0, and once into [`v2`], where it points at 0.8.2 /
//! 0.3.1 / 7.2.4 / 2.3.5.
//!
//! That matters for the claim being made. "We proved the same circuit on both
//! lines and got different bytes" is only interesting if the circuit really is
//! the same; two hand-maintained copies would make the difference in bytes
//! unattributable. Here the only per-line source is the three shims below.
//!
//! # What actually differs between the two zk-stdlib APIs
//!
//! Exactly three things, and they are the whole reason a shim exists at all:
//!
//! 1. `Relation` grew an associated `type Error` in 2.3.5
//!    (`midnight-zk-stdlib-2.3.5/src/lib.rs:1803`); 1.1.0 has none and
//!    hard-codes `plonk::Error` (`midnight-zk-stdlib-1.1.0/src/lib.rs:1572`).
//!    Binding it to `plonk::Error` makes every method signature identical.
//! 2. `optimal_k` exists only in 2.3.5
//!    (`midnight-zk-stdlib-2.3.5/src/lib.rs:2130`). 1.1.0 spells the same
//!    search as `MidnightCircuit::from_relation(r).min_k()`
//!    (`midnight-zk-stdlib-1.1.0/src/lib.rs:1238` and `:1299`).
//! 3. `cost_model` takes an explicit `k` in 2.3.5 and does not in 1.1.0.

/// midnight-proofs 0.7.1 — the stack `ledger-8.1.0` resolves, i.e. what a
/// ledger-8 verifier accepts.
pub mod v1 {
    /// This line's crates, under names the shared source can use.
    pub(crate) mod dep {
        pub use midnight_circuits_v1 as circuits;
        pub use midnight_curves_v1 as curves;
        pub use midnight_proofs_v1 as proofs;
        pub use midnight_zk_stdlib_v1 as stdlib;
        pub use pnp_keygen::v1 as keygen;
        pub use pnp_prover::v1 as prover;
    }

    /// 1.1.0's `Relation` has no associated error type.
    macro_rules! line_error_assoc {
        () => {};
    }

    /// 1.1.0 has no free `optimal_k`; the same search lives on
    /// `MidnightCircuit`.
    /// 1.1.0's `MidnightCircuit::new` takes `max_bit_len`, which `setup_vk`
    /// chose and `MidnightVK` carries privately; it is read back from the
    /// key's bytes (`[arch][max_bit_len][nb_pi u32][vk]`).
    fn line_circuit<'a, R: dep::stdlib::Relation>(
        relation: &'a R,
        _k: u32,
        max_bit_len: u8,
        instance: dep::proofs::circuit::Value<R::Instance>,
        witness: dep::proofs::circuit::Value<R::Witness>,
    ) -> dep::stdlib::MidnightCircuit<'a, R> {
        dep::stdlib::MidnightCircuit::new(relation, instance, witness, Some(max_bit_len))
    }
    fn line_optimal_k<R: dep::stdlib::Relation>(relation: &R) -> u32 {
        dep::stdlib::MidnightCircuit::from_relation(relation).min_k()
    }

    fn line_cost_model<R: dep::stdlib::Relation>(relation: &R) -> String {
        format!("{:?}", dep::stdlib::cost_model(relation))
    }

    include!("relation.rs");
}

/// midnight-proofs 0.8.2 — the stack `ledger-9.x` adds alongside 0.7, and the
/// one the repo's committed goldens were produced on.
pub mod v2 {
    /// This line's crates, under names the shared source can use.
    pub(crate) mod dep {
        pub use midnight_circuits as circuits;
        pub use midnight_curves as curves;
        pub use midnight_proofs as proofs;
        pub use midnight_zk_stdlib as stdlib;
        pub use pnp_keygen::v2 as keygen;
        pub use pnp_prover::v2 as prover;
    }

    /// 2.3.5's `Relation` carries the error type; `plonk::Error` keeps every
    /// signature in the shared source the same as on the 0.7 line.
    macro_rules! line_error_assoc {
        () => {
            type Error = Error;
        };
    }

    /// 2.3.5's `MidnightCircuit::new` takes `k`; `max_bit_len` is derived.
    fn line_circuit<'a, R: dep::stdlib::Relation>(
        relation: &'a R,
        k: u32,
        _max_bit_len: u8,
        instance: dep::proofs::circuit::Value<R::Instance>,
        witness: dep::proofs::circuit::Value<R::Witness>,
    ) -> dep::stdlib::MidnightCircuit<'a, R> {
        dep::stdlib::MidnightCircuit::new(relation, instance, witness, Some(k))
    }
    fn line_optimal_k<R: dep::stdlib::Relation>(relation: &R) -> u32 {
        dep::stdlib::optimal_k(relation)
    }

    fn line_cost_model<R: dep::stdlib::Relation>(relation: &R) -> String {
        format!("{:?}", dep::stdlib::cost_model(relation, None))
    }

    include!("relation.rs");
}
