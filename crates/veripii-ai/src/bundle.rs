use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};
use thiserror::Error;

pub const TRAILER_MAGIC: &[u8; 16] = b"VERIPII_MODEL_V1";
const TRAILER_LEN: usize = 32 + 8 + 16;

#[derive(Debug, Error)]
pub enum BundleError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SHA-256 checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("invalid appended payload format")]
    InvalidFormat,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, BundleError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    let expected_norm = expected_hex.trim().to_ascii_lowercase();
    if !constant_time_eq(actual.as_bytes(), expected_norm.as_bytes()) {
        return Err(BundleError::ChecksumMismatch {
            expected: expected_norm,
            actual,
        });
    }
    Ok(actual)
}

pub fn append_model_payload(binary_path: &Path, weights: &[u8]) -> Result<String, BundleError> {
    let mut hasher = Sha256::new();
    hasher.update(weights);
    let digest: [u8; 32] = hasher.finalize().into();

    let mut file = OpenOptions::new().append(true).open(binary_path)?;
    file.write_all(weights)?;
    file.write_all(&digest)?;
    file.write_all(&(weights.len() as u64).to_le_bytes())?;
    file.write_all(TRAILER_MAGIC)?;
    file.flush()?;

    Ok(hex::encode(digest))
}

pub fn read_appended_payload(binary_path: &Path) -> Result<Option<Vec<u8>>, BundleError> {
    let mut file = File::open(binary_path)?;
    let total_len = file.metadata()?.len() as usize;
    if total_len < TRAILER_LEN {
        return Ok(None);
    }

    file.seek(SeekFrom::End(-(TRAILER_LEN as i64)))?;
    let mut trailer = [0u8; TRAILER_LEN];
    file.read_exact(&mut trailer)?;

    if &trailer[40..56] != TRAILER_MAGIC {
        return Ok(None);
    }

    let expected_digest = &trailer[0..32];
    let payload_len = u64::from_le_bytes(trailer[32..40].try_into().unwrap()) as usize;
    if payload_len + TRAILER_LEN > total_len {
        return Err(BundleError::InvalidFormat);
    }

    let payload_offset = total_len - TRAILER_LEN - payload_len;
    file.seek(SeekFrom::Start(payload_offset as u64))?;
    let mut payload = vec![0u8; payload_len];
    file.read_exact(&mut payload)?;

    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let actual_digest: [u8; 32] = hasher.finalize().into();

    if !constant_time_eq(&actual_digest, expected_digest) {
        return Err(BundleError::ChecksumMismatch {
            expected: hex::encode(expected_digest),
            actual: hex::encode(actual_digest),
        });
    }

    Ok(Some(payload))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn verify_file_sha256_accepts_valid_and_rejects_tampered() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"model-weights-data").unwrap();
        let expected = sha256_hex(b"model-weights-data");

        assert_eq!(verify_file_sha256(tmp.path(), &expected).unwrap(), expected);
        assert!(matches!(
            verify_file_sha256(tmp.path(), &"0".repeat(64)),
            Err(BundleError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn append_and_read_payload_detects_corruption() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"ELF_BINARY_STUB").unwrap();
        assert!(read_appended_payload(tmp.path()).unwrap().is_none());

        let weights = b"ONNX_INT8_WEIGHTS_BLOB";
        append_model_payload(tmp.path(), weights).unwrap();
        let loaded = read_appended_payload(tmp.path()).unwrap().unwrap();
        assert_eq!(loaded, weights);

        // Повреждаем 1 байт внутри payload
        let mut file = OpenOptions::new().write(true).open(tmp.path()).unwrap();
        file.seek(SeekFrom::Start(16)).unwrap();
        file.write_all(b"X").unwrap();
        assert!(matches!(
            read_appended_payload(tmp.path()),
            Err(BundleError::ChecksumMismatch { .. })
        ));
    }
}
