//! Validate an externally produced transaction against its fixture's ledger state.
//! Usage: verify <fixture-name> <proven-transaction-file>
use pnp_ledger9_fixtures::{build, deserialize_proven, NAMES};

fn main() {
    let mut arguments = std::env::args_os().skip(1);
    let name = arguments
        .next()
        .and_then(|name| name.into_string().ok())
        .expect("verify <fixture-name> <proven-transaction-file>");
    assert!(
        NAMES.contains(&name.as_str()),
        "unknown ledger9 fixture: {name}"
    );
    let path = arguments
        .next()
        .expect("verify <fixture-name> <proven-transaction-file>");
    assert!(
        arguments.next().is_none(),
        "verify expects exactly two arguments"
    );
    let bytes = std::fs::read(&path).expect("read the proven transaction");
    let proven = deserialize_proven(&bytes).expect("decode a proven ledger9 transaction");
    let mut fixture = build(&name);
    fixture.state.assert_apply(&proven, fixture.strictness);
    println!(
        "ledger9 {name}: accepted {} proven transaction bytes",
        bytes.len()
    );
}
