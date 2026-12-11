//! The manifest: what a network's artefacts are, where they sit in the
//! bucket, how long they are and what they hash to.
//!
//! One JSON file per network under `manifests/`, embedded at build time and
//! parsed once. The digests were **computed** from the files in
//! `~/.cache/midnight/zk-params` (the proof server's cache) and every one of
//! them equals the pin upstream carries for the same file — the SRS in
//! `midnight-base-crypto 1.0.0` `src/data_provider.rs` (`EXPECTED_DATA`),
//! the keys in `midnight-ledger 8.1.0` `static/dust/*.sha256` and
//! `midnight-zswap 8.1.0` `static/*.sha256`. A file that was not in the
//! cache would be listed here as unpinned (no `sha256`), never guessed;
//! every file is pinned.
//!
//! The loader's twin (`packages/core/src/manifests.mjs`) is generated from the
//! same JSON by `manifests/to-mjs.mjs` and pinned to it by
//! `e2e/node/tests/artefacts.test.mjs`.

use std::{collections::BTreeMap, sync::OnceLock};

use serde::Deserialize;

use crate::Error;

/// The manifests this crate ships, by network name: `testnet-02` (the
/// ledger-8 line: `ledger-8.1.0` behind `proof-server-8.1.0`, whose cache is
/// what these digests were taken from) and `ledger-9`.
/// A second network is a second JSON file and one line here.
const MANIFESTS: &[(&str, &str)] = &[
    ("testnet-02", include_str!("../manifests/testnet-02.json")),
    ("ledger-9", include_str!("../manifests/ledger-9.json")),
];

/// The networks with a manifest.
pub const NETWORKS: &[&str] = &["testnet-02", "ledger-9"];

/// The bucket the proof server's own fetch script uses;
/// `MIDNIGHT_PARAM_SOURCE` overrides it in
/// [`crate::HttpSource::bucket`].
pub const BUCKET: &str = "https://midnight-s3-fileshare-dev-eu-west-1.s3.eu-west-1.amazonaws.com";

/// One file in the bucket: its path under the base URL (and under the cache
/// directory), its exact length and its SHA-256.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Entry {
    /// `bls_midnight_2p13`, `zswap/9/spend.prover`, …
    pub path: String,
    /// The file's length in bytes.
    pub bytes: u64,
    /// The pinned digest, lower-case hex; `None` for a file the pin run did
    /// not have (unpinned: the fetcher refuses to fetch it).
    #[serde(default)]
    pub sha256: Option<String>,
}

impl Entry {
    /// The pinned digest as bytes, or `None` when unpinned.
    pub fn digest(&self) -> Option<[u8; 32]> {
        let hex = self.sha256.as_deref()?;
        let mut out = [0u8; 32];
        if hex.len() != 64 {
            return None;
        }
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(out)
    }

    /// Whether the fetcher may fetch this file: a pinned digest is the
    /// only thing that makes a download trustworthy.
    pub fn pinned(&self) -> bool {
        self.digest().is_some()
    }
}

/// An SRS file: `bls_midnight_2p<k>`, `4 + 2·2^k·96 + 384` bytes.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct SrsEntry {
    pub k: u32,
    #[serde(flatten)]
    pub file: Entry,
}

/// A deployed circuit's three files, by key location.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct KeyEntry {
    /// `midnight/zswap/spend`, … — what a `ProofPreimage` names.
    pub location: String,
    /// The circuit's `k`, when the key was read (the three the network
    /// proves with; `zswap/sign` is published and not proved with — and
    /// carries none).
    #[serde(default)]
    pub k: Option<u32>,
    /// `prover`, `verifier`, `bzkir`.
    pub files: BTreeMap<String, Entry>,
}

impl KeyEntry {
    /// The `.prover` file.
    pub fn prover(&self) -> &Entry {
        &self.files["prover"]
    }
    /// The `.verifier` file.
    pub fn verifier(&self) -> &Entry {
        &self.files["verifier"]
    }
    /// The `.bzkir` file.
    pub fn ir(&self) -> &Entry {
        &self.files["bzkir"]
    }
    /// The three, prover first.
    pub fn entries(&self) -> [&Entry; 3] {
        [self.prover(), self.verifier(), self.ir()]
    }
}

/// A network's artefacts.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub network: String,
    /// The ledger line these keys are for (`8.1.0` or `9`).
    pub ledger: String,
    /// The artefact generation in the bucket paths (`zswap/9/…`).
    pub generation: u32,
    /// The base URL the paths are relative to.
    pub bucket: String,
    /// Where and when the digests were taken.
    pub pinned: String,
    pub srs: Vec<SrsEntry>,
    pub keys: Vec<KeyEntry>,
}

impl Manifest {
    /// The manifest of `network`, or [`Error::UnknownNetwork`].
    pub fn for_network(network: &str) -> Result<&'static Manifest, Error> {
        static PARSED: OnceLock<Vec<(&'static str, Manifest)>> = OnceLock::new();
        let all = PARSED.get_or_init(|| {
            MANIFESTS
                .iter()
                .map(|(name, json)| {
                    (
                        *name,
                        serde_json::from_str::<Manifest>(json)
                            .expect("an embedded manifest parses"),
                    )
                })
                .collect()
        });
        all.iter()
            .find(|(name, _)| *name == network)
            .map(|(_, m)| m)
            .ok_or_else(|| Error::UnknownNetwork(network.to_string()))
    }

    /// The SRS for `k`, or `None` when the manifest does not list it.
    pub fn srs(&self, k: u32) -> Option<&SrsEntry> {
        self.srs.iter().find(|s| s.k == k)
    }

    /// The key files of `location`, or `None` outside the deployed set.
    pub fn key(&self, location: &str) -> Option<&KeyEntry> {
        self.keys.iter().find(|k| k.location == location)
    }

    /// The manifest's entry for a bucket `path`, whichever table it is in.
    pub fn entry(&self, path: &str) -> Option<&Entry> {
        self.srs
            .iter()
            .map(|s| &s.file)
            .chain(self.keys.iter().flat_map(|k| k.files.values()))
            .find(|e| e.path == path)
    }

    /// Every entry, SRS ascending by `k` then the keys in manifest order.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.srs
            .iter()
            .map(|s| &s.file)
            .chain(self.keys.iter().flat_map(|k| k.entries()))
    }

    /// The locations the network proves with (those with a `k`).
    pub fn proving_locations(&self) -> impl Iterator<Item = &KeyEntry> {
        self.keys.iter().filter(|k| k.k.is_some())
    }

    /// What a transaction of the deployed shapes needs: the keys of every
    /// proving location and the SRS of each of their `k`s.
    pub fn deployed_set(&self) -> Vec<&Entry> {
        let mut out = Vec::new();
        let mut ks: Vec<u32> = self.proving_locations().filter_map(|k| k.k).collect();
        ks.sort_unstable();
        ks.dedup();
        for k in ks {
            if let Some(s) = self.srs(k) {
                out.push(&s.file);
            }
        }
        for key in self.proving_locations() {
            out.extend(key.entries());
        }
        out
    }
}

/// The SRS file length upstream's format implies: a `u32` k, `g` and
/// `g_lagrange` as `2^k` uncompressed G1
/// points each, two uncompressed G2 points.
pub const fn srs_bytes(k: u32) -> u64 {
    4 + 2 * (1u64 << k) * 96 + 384
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manifest_parses_and_every_entry_is_pinned() {
        let m = Manifest::for_network("testnet-02").unwrap();
        assert_eq!(m.ledger, "8.1.0");
        assert_eq!(m.generation, 9);
        assert_eq!(m.bucket, BUCKET);
        assert_eq!(
            m.srs.iter().map(|s| s.k).collect::<Vec<_>>(),
            (3..=25).collect::<Vec<_>>(),
            "every SRS a circuit's k can name (the 0.8 line takes 3..=25), as midnight-base-crypto pins them"
        );
        for s in &m.srs {
            assert_eq!(s.file.path, format!("bls_midnight_2p{}", s.k));
            assert_eq!(s.file.bytes, srs_bytes(s.k), "{}", s.file.path);
            assert!(s.file.pinned(), "{} is unpinned", s.file.path);
        }
        assert_eq!(m.keys.len(), 4);
        for key in &m.keys {
            assert_eq!(key.files.len(), 3, "{}", key.location);
            for e in key.entries() {
                assert!(e.pinned(), "{} is unpinned", e.path);
                assert!(
                    e.path
                        .starts_with(&format!("{}/9/", key.location.split('/').nth(1).unwrap())),
                    "{}",
                    e.path
                );
            }
        }
        assert_eq!(m.key("midnight/dust/spend").unwrap().k, Some(13));
        assert_eq!(m.key("midnight/zswap/output").unwrap().k, Some(14));
        assert_eq!(m.key("midnight/zswap/spend").unwrap().k, Some(15));
        assert_eq!(m.key("midnight/zswap/sign").unwrap().k, None);
        assert!(m.key("midnight/nothing").is_none());
        // 3 SRS + 3 × 3 key files.
        assert_eq!(m.deployed_set().len(), 12);
        assert!(matches!(
            Manifest::for_network("mainnet"),
            Err(Error::UnknownNetwork(_))
        ));
    }

    #[test]
    fn digests_decode() {
        let m = Manifest::for_network("testnet-02").unwrap();
        let e = m.entry("bls_midnight_2p13").unwrap();
        assert_eq!(e.digest().unwrap()[..4], [0xd3, 0x32, 0x49, 0x10]);
        let un = Entry {
            path: "x".into(),
            bytes: 1,
            sha256: Some("zz".into()),
        };
        assert!(un.digest().is_none() && !un.pinned());
    }

    #[test]
    fn ledger9_keeps_shared_srs_and_pins_generation10_builtin_keys() {
        let old = Manifest::for_network("testnet-02").unwrap();
        let new = Manifest::for_network("ledger-9").unwrap();
        assert_eq!(new.ledger, "9");
        assert_eq!(new.generation, 10);
        assert_eq!(new.bucket, "https://srs.midnight.network");
        assert_eq!(new.srs, old.srs, "ledger eras use the same published SRS");
        assert_eq!(new.deployed_set().len(), 12);
        for key in &new.keys {
            let family = key.location.split('/').nth(1).unwrap();
            for entry in key.entries() {
                assert!(entry.pinned(), "{}", entry.path);
                assert!(entry.path.starts_with(&format!("{family}/10/")));
            }
            let previous = old.key(&key.location).unwrap();
            assert_eq!(key.k, previous.k);
            if family == "zswap" {
                for (entry, previous) in key.entries().into_iter().zip(previous.entries()) {
                    assert_eq!(entry.sha256, previous.sha256, "unchanged zswap circuit");
                    assert_eq!(entry.bytes, previous.bytes);
                }
            }
        }
        let dust = new.key("midnight/dust/spend").unwrap();
        assert_eq!(dust.k, Some(13));
        assert_eq!(dust.prover().bytes, 2_175_878);
        assert_eq!(
            dust.prover().sha256.as_deref(),
            Some("3dff9f54add761350ad02621a425d67fe3d656c8145fef8ef147870489ffdc81")
        );
        assert_ne!(
            dust.prover().sha256,
            old.key(&dust.location).unwrap().prover().sha256
        );
    }
}
