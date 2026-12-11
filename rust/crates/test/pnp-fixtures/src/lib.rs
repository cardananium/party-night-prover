//! The Midnight-derived test fixtures: where they live and what a test does
//! when one is missing.
//!
//! The repository keeps no Midnight bytes. Every fixture made from Midnight
//! material (the ledger's transactions and preimages, keys made over the
//! network's SRS, the proof server's exchanges) is generated into a cache
//! outside the tree by `ci/fetch-fixtures.sh`, and checked there against the
//! pins the repository does keep:
//!
//! | set | made by | pins |
//! | --- | --- | --- |
//! | `conformance/tx` | `pnp-conformance`'s `fixtures` example (ledger 8 builders) | `pnp-conformance/fixtures/tx/manifest.txt` |
//! | `conformance/deployed` | the same example (the ledger's preimage recipes) | `pnp-conformance/fixtures/deployed/manifest.txt` |
//! | `conformance/wire` | `pin-wire` against `midnightntwrk/proof-server:8.1.0` | `pnp-conformance/fixtures/wire/manifest.txt` |
//! | `conformance/wire-9.0.2` | `pin-wire --ledger 9` against `midnightntwrk/proof-server:9.0.2` | `pnp-conformance/fixtures/wire-9.0.2/manifest.txt` |
//! | `ledger9` | `pnp-ledger9-fixtures`' `generate` example | `pnp-ledger9-fixtures/fixtures/manifest.json` |
//!
//! The cache is [`root`]: `PNP_FIXTURES`, else
//! `$XDG_CACHE_HOME/party-night/fixtures`, else `~/.cache/party-night/fixtures`
//! (the zk-params cache's rule, with this project's name). A set's files sit
//! under `<root>/<set>/` at the paths its pins name.
//!
//! A missing fixture is never a silent pass: [`path`] and [`read`] print
//! `skipped: …` and return `None`, and under `PNP_REQUIRE_FIXTURES=1` (CI)
//! they panic instead. A cached file that does not hash to its pin is treated
//! as missing, by name.

use std::{collections::BTreeMap, fmt::Display, path::PathBuf, sync::OnceLock};

use sha2::{Digest, Sha256};

/// The environment variable naming the cache directory.
pub const ENV_DIR: &str = "PNP_FIXTURES";
/// The environment variable that turns a missing fixture into a failure.
pub const ENV_REQUIRE: &str = "PNP_REQUIRE_FIXTURES";

/// The ledger 8 transaction fixtures: six `.unproven` and the `count` dApp key's IR and verifier key.
pub const CONFORMANCE_TX: &str = "conformance/tx";
/// The three deployed circuits' preimages (ledger 8 recipes).
pub const CONFORMANCE_DEPLOYED: &str = "conformance/deployed";
/// proof-server 8.1.0's exchanges.
pub const WIRE_8: &str = "conformance/wire";
/// proof-server 9.0.2's exchanges.
pub const WIRE_9: &str = "conformance/wire-9.0.2";
/// The ledger 9 transaction fixtures and the `count` ZKIR 3 key triple.
pub const LEDGER9: &str = "ledger9";

/// Every set, in the order `ci/fetch-fixtures.sh` makes them.
pub const SETS: [&str; 5] = [
    CONFORMANCE_TX,
    CONFORMANCE_DEPLOYED,
    LEDGER9,
    WIRE_8,
    WIRE_9,
];

/// The cache directory: `PNP_FIXTURES`, then `$XDG_CACHE_HOME/party-night/fixtures`,
/// then `$HOME/.cache/party-night/fixtures`.
pub fn root() -> PathBuf {
    if let Some(p) = std::env::var_os(ENV_DIR).filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(p) = std::env::var_os("XDG_CACHE_HOME").filter(|p| !p.is_empty()) {
        return PathBuf::from(p).join("party-night").join("fixtures");
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
        .join(".cache")
        .join("party-night")
        .join("fixtures")
}

/// Where a set's files sit in the cache.
pub fn dir(set: &str) -> PathBuf {
    root().join(set)
}

/// Whether a missing fixture fails (`PNP_REQUIRE_FIXTURES` set to anything but `0` or empty).
pub fn required() -> bool {
    std::env::var_os(ENV_REQUIRE).is_some_and(|v| !v.is_empty() && v != "0")
}

/// The rule for a fixture a test cannot have: a panic under
/// `PNP_REQUIRE_FIXTURES`, else a `skipped:` line on stderr.
pub fn absent(what: impl Display) {
    let msg = format!(
        "{what}; ci/fetch-fixtures.sh makes the Midnight-derived fixtures in {} ({ENV_DIR} moves it)",
        root().display()
    );
    if required() {
        panic!("{msg} ({ENV_REQUIRE} is set: a missing fixture fails)");
    }
    eprintln!("skipped: {msg}");
}

/// The repository's pins for a set, as text compiled into this crate: they
/// are this repository's own files (sizes and digests, no fixture bytes), so a
/// binary that checks a fixture against them needs no path at run time, and a
/// measurement build for a phone carries no path of the machine that built it.
fn pins_text(set: &str) -> &'static str {
    match set {
        CONFORMANCE_TX => include_str!("../../pnp-conformance/fixtures/tx/manifest.txt"),
        CONFORMANCE_DEPLOYED => {
            include_str!("../../pnp-conformance/fixtures/deployed/manifest.txt")
        }
        WIRE_8 => include_str!("../../pnp-conformance/fixtures/wire/manifest.txt"),
        WIRE_9 => include_str!("../../pnp-conformance/fixtures/wire-9.0.2/manifest.txt"),
        LEDGER9 => include_str!("../../pnp-ledger9-fixtures/fixtures/manifest.json"),
        other => panic!("unknown fixture set {other}"),
    }
}

/// One pinned file: its size and SHA-256, or `None` where the bytes are one
/// sample of a server's randomness (a proof, a timestamp) and only exist,
/// not repeat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub bytes: Option<u64>,
    pub sha256: Option<String>,
}

/// Whether a wire exchange's response is one sample rather than a function of
/// the request: `/health` and `/ready` carry a timestamp, a 200 from `/prove`
/// or `/prove-tx` a proof made from the server's `OsRng`.
pub fn wire_sample(route: &str, status: u16) -> bool {
    matches!(route, "/health" | "/" | "/ready")
        || (status == 200 && matches!(route, "/prove" | "/prove-tx"))
}

/// Parse a set's pins into `path -> Pin`. The three formats the repository
/// keeps: `path bytes sha256` lines (the ledger 8 sets), the wire manifest
/// (`stem route method status content-type req-bytes resp-bytes sha256(req)
/// sha256(resp)`, a `.req` file only for a non-empty request) and the ledger 9
/// generator's JSON.
pub fn parse_pins(set: &str, text: &str) -> BTreeMap<String, Pin> {
    let mut out = BTreeMap::new();
    let lines = || {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
    };
    match set {
        WIRE_8 | WIRE_9 => {
            for l in lines() {
                let f: Vec<&str> = l.split_whitespace().collect();
                let [stem, route, _method, status, _ct, req_len, resp_len, req_sha, resp_sha] =
                    f[..]
                else {
                    continue;
                };
                let (Ok(status), Ok(req_len), Ok(resp_len)) = (
                    status.parse::<u16>(),
                    req_len.parse::<u64>(),
                    resp_len.parse::<u64>(),
                ) else {
                    continue;
                };
                if req_len > 0 {
                    out.insert(
                        format!("{stem}.req"),
                        Pin {
                            bytes: Some(req_len),
                            sha256: Some(req_sha.into()),
                        },
                    );
                }
                let sample = wire_sample(route, status);
                out.insert(
                    format!("{stem}.resp"),
                    Pin {
                        // A timestamp's width can change; a proof's cannot.
                        bytes: (!sample || matches!(route, "/prove" | "/prove-tx"))
                            .then_some(resp_len),
                        sha256: (!sample).then(|| resp_sha.into()),
                    },
                );
            }
        }
        LEDGER9 => {
            let v: serde_json::Value =
                serde_json::from_str(text).unwrap_or_else(|e| panic!("{set} pins: {e}"));
            let mut add = |r: &serde_json::Value| {
                if let (Some(p), Some(b), Some(h)) = (
                    r["path"].as_str(),
                    r["bytes"].as_u64(),
                    r["sha256"].as_str(),
                ) {
                    out.insert(
                        p.into(),
                        Pin {
                            bytes: Some(b),
                            sha256: Some(h.into()),
                        },
                    );
                }
            };
            for r in v["transactions"].as_array().into_iter().flatten() {
                add(r);
            }
            for c in v["externalCircuits"].as_array().into_iter().flatten() {
                for r in c["files"].as_array().into_iter().flatten() {
                    add(r);
                }
            }
        }
        _ => {
            for l in lines() {
                let f: Vec<&str> = l.split_whitespace().collect();
                if let [p, b, h] = f[..] {
                    if let Ok(b) = b.parse::<u64>() {
                        out.insert(
                            p.into(),
                            Pin {
                                bytes: Some(b),
                                sha256: Some(h.into()),
                            },
                        );
                    }
                }
            }
        }
    }
    out
}

/// A set's pins, parsed on first use, each set on its own.
pub fn pins(set: &str) -> &'static BTreeMap<String, Pin> {
    static PINS: [OnceLock<BTreeMap<String, Pin>>; 5] = [const { OnceLock::new() }; 5];
    let i = SETS
        .iter()
        .position(|s| *s == set)
        .unwrap_or_else(|| panic!("unknown fixture set {set}"));
    PINS[i].get_or_init(|| parse_pins(set, pins_text(set)))
}

/// Hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Why `bytes` is not the pinned file `rel` of `set`, if it is not.
pub fn mismatch(set: &str, rel: &str, bytes: &[u8]) -> Option<String> {
    let pin = pins(set).get(rel)?;
    if let Some(n) = pin.bytes {
        if n != bytes.len() as u64 {
            return Some(format!("{} bytes, pinned {n}", bytes.len()));
        }
    }
    match &pin.sha256 {
        Some(h) if *h != sha256_hex(bytes) => {
            Some(format!("sha256 {}, pinned {h}", sha256_hex(bytes)))
        }
        _ => None,
    }
}

/// Whether the cache holds `rel` of `set`, without a word either way.
pub fn have(set: &str, rel: &str) -> bool {
    dir(set).join(rel).is_file()
}

/// The cached file `rel` of `set`, if it is there; else the missing-fixture
/// rule ([`absent`]) and `None`. Existence only: [`read`] checks the pin.
pub fn path(set: &str, rel: &str) -> Option<PathBuf> {
    let p = dir(set).join(rel);
    if p.is_file() {
        Some(p)
    } else {
        absent(format_args!("fixture {set}/{rel} is not in the cache"));
        None
    }
}

/// The cached set's directory when every file the test names is there; else
/// the missing-fixture rule for the first one that is not.
pub fn require(set: &str, files: &[&str]) -> Option<PathBuf> {
    for f in files {
        path(set, f)?;
    }
    Some(dir(set))
}

/// The cached set's directory when every file its pins name is there; else
/// the missing-fixture rule for the first one that is not. Existence only:
/// `ci/fetch-fixtures.sh` checked the bytes when it made the set, and
/// [`read`] or [`mismatch`] check them again where a test reads them.
pub fn require_set(set: &str) -> Option<PathBuf> {
    let d = dir(set);
    for rel in pins(set).keys() {
        if !d.join(rel).is_file() {
            absent(format_args!("fixture {set}/{rel} is not in the cache"));
            return None;
        }
    }
    Some(d)
}

/// The bytes of the cached file `rel` of `set`, checked against its pin; a
/// missing file, or one that is not the pinned bytes, is the missing-fixture
/// rule and `None`.
pub fn read(set: &str, rel: &str) -> Option<Vec<u8>> {
    let p = path(set, rel)?;
    let bytes = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    if let Some(why) = mismatch(set, rel, &bytes) {
        absent(format_args!(
            "fixture {set}/{rel} in the cache is not the pinned file ({why})"
        ));
        return None;
    }
    Some(bytes)
}

/// For a build script that embeds a set's files in a binary that must carry
/// them without a filesystem (a measurement library on a phone): when every
/// file named in `files` is in the cache and is the pinned bytes, copy them
/// into `OUT_DIR` and write `<OUT_DIR>/<rs>` with one constant per file,
/// `pub const <IDENT>: &[u8] = include_bytes!(…);`, else the same constants
/// empty. The caller reads the constants and falls back to [`read`] at run
/// time when they are empty, so a build made before the cache existed still
/// works on the host. Returns whether the set was embedded.
///
/// Cargo reruns the script when `PNP_FIXTURES`, `XDG_CACHE_HOME` or `HOME`
/// changes, when the pins change, and when the set's directory changes. The
/// set's directory is watched even when it does not exist: Cargo counts a
/// missing watched path as stale and reruns this (cheap) script on every
/// build until the set appears, so a cache made after a build without one is
/// embedded by the next build. A cache that does not exist means nothing is
/// embedded, and nothing is created.
pub fn embed_for_build(set: &str, files: &[(&str, &str)], rs: &str) -> bool {
    println!("cargo:rerun-if-env-changed={ENV_DIR}");
    println!("cargo:rerun-if-env-changed=XDG_CACHE_HOME");
    println!("cargo:rerun-if-env-changed=HOME");
    // The pins are compiled into this crate: a change to them rebuilds the
    // build script, which runs again.
    let dir = dir(set);
    println!("cargo:rerun-if-changed={}", dir.display());
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR: a build script"));
    let found: Option<Vec<Vec<u8>>> = files
        .iter()
        .map(|(rel, _)| {
            let bytes = std::fs::read(dir.join(rel)).ok()?;
            mismatch(set, rel, &bytes).is_none().then_some(bytes)
        })
        .collect();
    let mut text = format!("// {set}: written by pnp_fixtures::embed_for_build\n");
    for (i, (rel, ident)) in files.iter().enumerate() {
        match &found {
            Some(all) => {
                // Named after the generated file, so two sets embedded by one
                // build script never share a copy.
                let path = out.join(format!("{}-{i}.bin", rs.trim_end_matches(".rs")));
                std::fs::write(&path, &all[i]).expect("write into OUT_DIR");
                text.push_str(&format!(
                    "/// `{set}/{rel}`, embedded from the fixture cache.\npub const {ident}: &[u8] = include_bytes!({:?});\n",
                    path.display().to_string()
                ));
            }
            None => text.push_str(&format!(
                "/// `{set}/{rel}`: not in the fixture cache when this was built.\npub const {ident}: &[u8] = &[];\n"
            )),
        }
    }
    std::fs::write(out.join(rs), text).expect("write into OUT_DIR");
    found.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_set_has_pins_the_parser_reads() {
        for set in SETS {
            let n = pins(set).len();
            assert!(n > 0, "{set}: no pins");
        }
        assert_eq!(pins(CONFORMANCE_TX).len(), 8);
        assert_eq!(pins(CONFORMANCE_DEPLOYED).len(), 3);
        assert_eq!(pins(LEDGER9).len(), 9);
    }

    #[test]
    fn wire_samples_are_unpinned_and_requests_pinned() {
        let p = pins(WIRE_8);
        let prove = &p["prove-zswap-spend.resp"];
        assert_eq!(prove.sha256, None, "a /prove 200 body is one sample");
        assert_eq!(prove.bytes, Some(4860), "but its length is the proof's");
        assert!(p["prove-zswap-spend.req"].sha256.is_some());
        assert!(
            p["prove-unknown-key.resp"].sha256.is_some(),
            "a refusal repeats"
        );
        assert!(p["health.resp"].bytes.is_none());
        assert!(
            !p.contains_key("health.req"),
            "an empty request has no file"
        );
    }

    #[test]
    fn the_root_follows_the_environment_rule() {
        // Only the shape: the environment is the process's.
        let r = root();
        assert!(
            std::env::var_os(ENV_DIR).is_some() || r.ends_with("party-night/fixtures"),
            "{}",
            r.display()
        );
    }
}
