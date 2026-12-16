use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};
use thiserror::Error;

pub const TRAILER_MAGIC: &[u8; 16] = b"VERIPII_MODEL_V1";
const TRAILER_START_MAGIC: &[u8; 16] = b"VPII_M_FRAME_V1\0";
pub const MAX_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;
const TRAILER_LEN: usize = 16 + 32 + 8 + 16;
const TAIL_SCAN_WINDOW: usize = 4096;

#[derive(Debug, Error)]
pub enum BundleError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SHA-256 checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("invalid appended payload format")]
    InvalidFormat,
    #[error("model payload size {size} bytes exceeds maximum {limit} bytes")]
    PayloadTooLarge { size: u64, limit: u64 },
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

fn check_payload_len(len: u64) -> Result<(), BundleError> {
    if len > MAX_PAYLOAD_BYTES {
        return Err(BundleError::PayloadTooLarge {
            size: len,
            limit: MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

pub fn append_model_payload(binary_path: &Path, weights: &[u8]) -> Result<String, BundleError> {
    check_payload_len(weights.len() as u64)?;
    let mut hasher = Sha256::new();
    hasher.update(weights);
    let digest: [u8; 32] = hasher.finalize().into();

    let mut file = OpenOptions::new().append(true).open(binary_path)?;
    file.write_all(weights)?;
    file.write_all(TRAILER_START_MAGIC)?;
    file.write_all(&digest)?;
    file.write_all(&(weights.len() as u64).to_le_bytes())?;
    file.write_all(TRAILER_MAGIC)?;
    file.flush()?;

    Ok(hex::encode(digest))
}

pub fn read_appended_payload(binary_path: &Path) -> Result<Option<Vec<u8>>, BundleError> {
    let mut file = File::open(binary_path)?;
    let total_len = file.metadata()?.len();
    let trailer_len = TRAILER_LEN as u64;
    if total_len < trailer_len {
        return Ok(None);
    }

    let scan_len = total_len.min(TAIL_SCAN_WINDOW as u64) as usize;
    file.seek(SeekFrom::End(-(scan_len as i64)))?;
    let mut tail = vec![0u8; scan_len];
    file.read_exact(&mut tail)?;

    let trailer_start_in_tail = scan_len - TRAILER_LEN;
    let trailer = &tail[trailer_start_in_tail..];
    let has_start = &trailer[0..16] == TRAILER_START_MAGIC;
    let has_end = &trailer[56..72] == TRAILER_MAGIC;

    if has_start ^ has_end {
        return Err(BundleError::InvalidFormat);
    }

    if !(has_start && has_end) {
        // Detect trailing bytes appended after a valid framed trailer.
        if tail[..tail.len() - 1]
            .windows(TRAILER_LEN)
            .any(|w| &w[0..16] == TRAILER_START_MAGIC && &w[56..72] == TRAILER_MAGIC)
        {
            return Err(BundleError::InvalidFormat);
        }
        return Ok(None);
    }

    let expected_digest = &trailer[16..48];
    let payload_len = u64::from_le_bytes(trailer[48..56].try_into().unwrap());
    if payload_len > total_len - trailer_len {
        return Err(BundleError::InvalidFormat);
    }
    check_payload_len(payload_len)?;
    let payload_len_usize = usize::try_from(payload_len).map_err(|_| BundleError::InvalidFormat)?;

    let payload_offset = total_len - trailer_len - payload_len;
    file.seek(SeekFrom::Start(payload_offset))?;
    let mut payload = vec![0u8; payload_len_usize];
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
        // Flipping the last byte of TRAILER_MAGIC must fail closed, not return Ok(None).
        let total = tmp.as_file().metadata().unwrap().len();
        file.seek(SeekFrom::Start(total - 1)).unwrap();
        file.write_all(b"X").unwrap();
        assert!(matches!(
            read_appended_payload(tmp.path()),
            Err(BundleError::InvalidFormat)
        ));
    }

    #[test]
    fn read_appended_payload_rejects_trailing_bytes_after_trailer() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"ELF_BINARY_STUB").unwrap();
        append_model_payload(tmp.path(), b"ONNX_INT8_WEIGHTS_BLOB").unwrap();

        let mut file = OpenOptions::new().append(true).open(tmp.path()).unwrap();
        file.write_all(b"\x00").unwrap();
        assert!(matches!(
            read_appended_payload(tmp.path()),
            Err(BundleError::InvalidFormat)
        ));
    }

    #[test]
    fn read_appended_payload_rejects_overflowing_length() {
        let mut tmp = NamedTempFile::new().unwrap();
        let mut trailer = [0u8; TRAILER_LEN];
        trailer[0..16].copy_from_slice(TRAILER_START_MAGIC);
        // u64::MAX would overflow `payload_len + TRAILER_LEN` without checked bounds.
        trailer[48..56].copy_from_slice(&u64::MAX.to_le_bytes());
        trailer[56..72].copy_from_slice(TRAILER_MAGIC);
        tmp.write_all(&trailer).unwrap();
        assert!(matches!(
            read_appended_payload(tmp.path()),
            Err(BundleError::InvalidFormat)
        ));
    }

    #[test]
    fn payload_limit_is_enforced_for_read_and_pack() {
        assert!(matches!(
            check_payload_len(MAX_PAYLOAD_BYTES + 1),
            Err(BundleError::PayloadTooLarge { size, limit })
                if size == MAX_PAYLOAD_BYTES + 1 && limit == MAX_PAYLOAD_BYTES
        ));
        assert!(check_payload_len(MAX_PAYLOAD_BYTES).is_ok());

        // Sparse file with a valid trailer claiming MAX_PAYLOAD_BYTES + 1 bytes.
        let mut tmp = NamedTempFile::new().unwrap();
        let oversized = MAX_PAYLOAD_BYTES + 1;
        tmp.as_file().set_len(oversized).unwrap();
        tmp.seek(SeekFrom::End(0)).unwrap();
        let mut trailer = [0u8; TRAILER_LEN];
        trailer[0..16].copy_from_slice(TRAILER_START_MAGIC);
        trailer[48..56].copy_from_slice(&oversized.to_le_bytes());
        trailer[56..72].copy_from_slice(TRAILER_MAGIC);
        tmp.write_all(&trailer).unwrap();
        assert!(matches!(
            read_appended_payload(tmp.path()),
            Err(BundleError::PayloadTooLarge { size, limit })
                if size == oversized && limit == MAX_PAYLOAD_BYTES
        ));
    }
}
