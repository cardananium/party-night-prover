//! Optional application-owned pipeline cache. Corrupt/stale/oversized files
//! are ignored; cache I/O never prevents a backend from being constructed.

use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const MAGIC: &[u8; 8] = b"PNPVKC01";
const HEADER: usize = 80;
const MAX_BYTES: u64 = 64 << 20;

#[derive(Debug, Clone)]
pub struct PipelineCacheConfig {
    /// File inside the application's cache directory. No global path is assumed.
    pub path: PathBuf,
    /// Maximum serialized file size, bounded additionally to 64 MiB.
    pub max_bytes: u64,
}

impl PipelineCacheConfig {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_bytes: 16 << 20,
        }
    }
    pub(crate) fn limit(&self) -> usize {
        self.max_bytes.min(MAX_BYTES) as usize
    }
    pub(crate) fn payload_limit(&self) -> usize {
        self.limit().saturating_sub(HEADER)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PipelineCacheStats {
    /// Bytes accepted as initial cache data, not a claim of compiler cache hits.
    pub loaded_bytes: u64,
    pub saved_bytes: u64,
    pub rejected: bool,
    pub io_failed: bool,
}

pub(crate) fn validate_payload(data: &[u8], vendor: u32, device: u32, uuid: &[u8; 16]) -> bool {
    data.len() >= 32
        && data[..4] == 32u32.to_le_bytes()
        && data[4..8] == 1u32.to_le_bytes()
        && data[8..12] == vendor.to_le_bytes()
        && data[12..16] == device.to_le_bytes()
        && &data[16..32] == uuid
}

fn decode(bytes: &[u8], key: &[u8; 32], limit: usize) -> Option<Vec<u8>> {
    if bytes.len() < HEADER || bytes.len() > limit || &bytes[..8] != MAGIC || &bytes[8..40] != key {
        return None;
    }
    let length = u64::from_le_bytes(bytes[40..48].try_into().ok()?);
    let payload = &bytes[HEADER..];
    if length != payload.len() as u64 || bytes[48..80] != Sha256::digest(payload)[..] {
        return None;
    }
    Some(payload.to_vec())
}

pub(crate) fn load(
    config: &PipelineCacheConfig,
    key: &[u8; 32],
) -> std::io::Result<Option<Vec<u8>>> {
    let file = match std::fs::File::open(&config.path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() || file.metadata()?.len() > config.limit() as u64 {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take(config.limit() as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(decode(&bytes, key, config.limit()))
}

pub(crate) fn save(
    config: &PipelineCacheConfig,
    key: &[u8; 32],
    payload: &[u8],
) -> std::io::Result<bool> {
    if payload.len() > config.payload_limit() || config.limit() < HEADER {
        return Ok(false);
    }
    let Some(parent) = config.path.parent() else {
        return Ok(false);
    };
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let Some(name) = config.path.file_name() else {
        return Ok(false);
    };
    let tmp = parent.join(format!(
        "{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(MAGIC)?;
        file.write_all(key)?;
        file.write_all(&(payload.len() as u64).to_le_bytes())?;
        file.write_all(&Sha256::digest(payload))?;
        file.write_all(payload)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &config.path)?;
        Ok(true)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cache_rejects_stale_truncated_corrupt_and_oversized_data() {
        let key = [7; 32];
        let payload = vec![9; 100];
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&key);
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&Sha256::digest(&payload));
        bytes.extend_from_slice(&payload);
        assert_eq!(decode(&bytes, &key, 200), Some(payload));
        assert!(decode(&bytes, &[8; 32], 200).is_none());
        assert!(decode(&bytes[..79], &key, 200).is_none());
        assert!(decode(&bytes, &key, 100).is_none());
        bytes[90] ^= 1;
        assert!(decode(&bytes, &key, 200).is_none());
    }
    #[test]
    fn vulkan_header_is_validated_before_calling_driver() {
        let mut data = Vec::new();
        for n in [32u32, 1, 11, 22] {
            data.extend_from_slice(&n.to_le_bytes());
        }
        data.extend_from_slice(&[4; 16]);
        assert!(validate_payload(&data, 11, 22, &[4; 16]));
        assert!(!validate_payload(&data, 11, 23, &[4; 16]));
        assert!(!validate_payload(&data, 11, 22, &[5; 16]));
        assert!(!validate_payload(&data[..31], 11, 22, &[4; 16]));
    }
}
