//! Explicit key ownership: at most one prepared key per module. Release before
//! preparing a different key. This bounds retained cache memory without hidden
//! eviction, and monotonically increasing IDs reject stale handles.
use super::{err, lock, quotient, run_journalled, INPUT};
use pnp_conformance::prepared::PreparedProof;
use std::sync::Mutex;

struct Keys {
    next: i32,
    live: Option<(i32, PreparedProof)>,
}
static SRS_CACHE: Mutex<Option<pnp_keygen::v2::SrsCache>> = Mutex::new(None);

static KEYS: Mutex<Keys> = Mutex::new(Keys {
    next: 1,
    live: None,
});

fn prepare(build: impl FnOnce() -> Option<PreparedProof>) -> i32 {
    let mut keys = lock(&KEYS);
    if keys.live.is_some() || keys.next == i32::MAX {
        return err::KEY_LIMIT;
    }
    let Some(key) = build() else {
        return err::BAD_WITNESS;
    };
    let id = keys.next;
    keys.next += 1;
    keys.live = Some((id, key));
    id
}

/// Deterministic test-only setup, preserving the committed conformance seeds.
#[no_mangle]
pub extern "C" fn pnpw_prepare_golden(witness_bytes: u32, seed: f64) -> i32 {
    prepare(|| PreparedProof::golden(witness_bytes, seed as u64, quotient()))
}

/// Consume the SRS input buffer, decode it once and retain its circuit key.
/// No full-sized Rust copy is made; the raw buffer is freed before proving.
#[no_mangle]
pub extern "C" fn pnpw_prepare_srs(srs_len: u32, witness_bytes: u32, seed: f64) -> i32 {
    let input = std::mem::take(&mut *lock(&INPUT));
    if srs_len as usize > input.len() {
        return err::BAD_JSON;
    }
    prepare(|| {
        let mut cache = lock(&SRS_CACHE);
        if let Some(cache) = cache.as_mut() {
            PreparedProof::with_srs_cached(
                witness_bytes,
                seed as u64,
                &input[..srs_len as usize],
                quotient(),
                cache,
            )
            .ok()
        } else {
            PreparedProof::with_srs(
                witness_bytes,
                seed as u64,
                &input[..srs_len as usize],
                quotient(),
            )
        }
    })
}

#[no_mangle]
pub extern "C" fn pnpw_prepared_release(handle: i32) -> i32 {
    let mut keys = lock(&KEYS);
    if keys.live.as_ref().map(|(id, _)| *id) != Some(handle) {
        return err::BAD_HANDLE;
    }
    keys.live = None;
    super::release_gpu_bases();
    0
}

#[no_mangle]
pub extern "C" fn pnpw_prove_prepared_golden(
    handle: i32,
    seed: f64,
    tx: u32,
    step: u32,
    t_ms: f64,
) -> i32 {
    let keys = lock(&KEYS);
    let Some((id, key)) = &keys.live else {
        return err::BAD_HANDLE;
    };
    if *id != handle {
        return err::BAD_HANDLE;
    }
    run_journalled(
        key.witness_bytes() as u32,
        seed as u64,
        tx,
        step as u8,
        key.k() as u16,
        t_ms,
        || Some(key.prove_golden(seed as u64)),
    )
}

/// Input is exactly `[32 bytes of proof randomness][witness]`. The caller must
/// provide fresh cryptographic randomness for every non-test proof.
#[no_mangle]
pub extern "C" fn pnpw_prove_prepared(
    handle: i32,
    input_len: u32,
    tx: u32,
    step: u32,
    t_ms: f64,
) -> i32 {
    let keys = lock(&KEYS);
    let Some((id, key)) = &keys.live else {
        return err::BAD_HANDLE;
    };
    if *id != handle {
        return err::BAD_HANDLE;
    }
    let input = lock(&INPUT);
    if input_len as usize != 32 + key.witness_bytes() || input.len() < input_len as usize {
        return err::BAD_WITNESS;
    }
    let randomness: [u8; 32] = input[..32].try_into().unwrap();
    run_journalled(
        key.witness_bytes() as u32,
        0,
        tx,
        step as u8,
        key.k() as u16,
        t_ms,
        || key.prove(&input[32..input_len as usize], randomness),
    )
}

/// Configure retained decoded SRS storage while no prepared key is live.
/// This bounds table storage; source bytes and downsize scratch are separate.
#[no_mangle]
pub extern "C" fn pnpw_srs_cache_configure(bytes: u32) -> i32 {
    let keys = lock(&KEYS);
    if keys.live.is_some() {
        return err::KEY_LIMIT;
    }
    *lock(&SRS_CACHE) = (bytes > 0).then(|| pnp_keygen::v2::SrsCache::new(bytes as u64));
    0
}

#[no_mangle]
pub extern "C" fn pnpw_srs_cache_trim() {
    if let Some(cache) = lock(&SRS_CACHE).as_mut() {
        cache.trim();
    }
}

#[no_mangle]
pub extern "C" fn pnpw_srs_cache_stats() {
    let cache = lock(&SRS_CACHE);
    super::publish(match cache.as_ref() {
        Some(c) => serde_json::json!({"retainedBytes":c.retained_bytes(),
            "liveBytes":c.live_bytes(), "hits":c.counts().0, "misses":c.counts().1})
        .to_string(),
        None => "null".to_owned(),
    });
}

#[no_mangle]
pub extern "C" fn pnpw_diagnostics_enable(enabled: u32) {
    pnp_prover::diagnostics::clear();
    pnp_prover::diagnostics::set_enabled(enabled != 0);
}

#[no_mangle]
pub extern "C" fn pnpw_diagnostics_take() {
    let samples: Vec<_> = pnp_prover::diagnostics::take()
        .into_iter()
        .map(|s| {
            serde_json::json!({"proofId":s.proof_id,"stage":s.stage,"liveBytes":s.live_bytes,
            "allocatorPeakBytes":s.allocator_peak_bytes,"linearBytes":s.linear_bytes,
            "processBytes":s.process_bytes,"processPeakBytes":s.process_peak_bytes})
        })
        .collect();
    super::publish(serde_json::to_string(&samples).unwrap());
}
