use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};
use thiserror::Error;

pub const TRAILER_MAGIC: &[u8; 16] = b"VERIPII_MODEL_V1";
const TRAILER_START_MASKED: [u8; 16] = [
    b'V' ^ 0x5a,
    b'P' ^ 0x5a,
    b'I' ^ 0x5a,
    b'I' ^ 0x5a,
    b'_' ^ 0x5a,
    b'M' ^ 0x5a,
    b'_' ^ 0x5a,
    b'F' ^ 0x5a,
    b'R' ^ 0x5a,
    b'A' ^ 0x5a,
    b'M' ^ 0x5a,
    b'E' ^ 0x5a,
    b'_' ^ 0x5a,
    b'V' ^ 0x5a,
    b'1' ^ 0x5a,
    0x5a,
];
pub const MAX_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;
const TRAILER_LEN: usize = 16 + 32 + 8 + 16;

/// Constructs the 16-byte start-frame marker at runtime so its literal bytes
/// do not appear in `.rodata` of an unpacked `veripii` binary.
fn trailer_start_magic() -> [u8; 16] {
    let key = std::hint::black_box(0x5au8);
    let mut out = [0u8; 16];
    for (dst, &src) in out.iter_mut().zip(TRAILER_START_MASKED.iter()) {
        *dst = src ^ key;
    }
    out
}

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

    let start_magic = trailer_start_magic();
    let mut file = OpenOptions::new().append(true).open(binary_path)?;
    file.write_all(weights)?;
    file.write_all(&start_magic)?;
    file.write_all(&digest)?;
    file.write_all(&(weights.len() as u64).to_le_bytes())?;
    file.write_all(TRAILER_MAGIC)?;
    file.flush()?;

    Ok(hex::encode(digest))
}

fn file_contains_marker(file: &mut File, marker: &[u8; 16]) -> Result<bool, BundleError> {
    file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; 64 * 1024 + marker.len()];
    let mut carry = 0usize;
    loop {
        let n = file.read(&mut buf[carry..])?;
        if n == 0 {
            return Ok(false);
        }
        let filled = carry + n;
        if buf[..filled].windows(marker.len()).any(|w| w == marker) {
            return Ok(true);
        }
        let keep = marker.len() - 1;
        if filled >= keep {
            buf.copy_within(filled - keep..filled, 0);
            carry = keep;
        } else {
            carry = filled;
        }
    }
}

pub fn read_appended_payload(binary_path: &Path) -> Result<Option<Vec<u8>>, BundleError> {
    let mut file = File::open(binary_path)?;
    let total_len = file.metadata()?.len();
    let start_magic = trailer_start_magic();
    let trailer_len = TRAILER_LEN as u64;

    if total_len >= trailer_len {
        file.seek(SeekFrom::End(-(TRAILER_LEN as i64)))?;
        let mut trailer = [0u8; TRAILER_LEN];
        file.read_exact(&mut trailer)?;

        let has_start = trailer[0..16] == start_magic;
        let has_end = &trailer[56..72] == TRAILER_MAGIC;

        if has_start && has_end {
            let expected_digest = &trailer[16..48];
            let payload_len = u64::from_le_bytes(trailer[48..56].try_into().unwrap());
            if payload_len > total_len - trailer_len {
                return Err(BundleError::InvalidFormat);
            }
            check_payload_len(payload_len)?;
            let payload_len_usize =
                usize::try_from(payload_len).map_err(|_| BundleError::InvalidFormat)?;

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

            return Ok(Some(payload));
        }

        if has_start || has_end {
            return Err(BundleError::InvalidFormat);
        }
    }

    if file_contains_marker(&mut file, &start_magic)? {
        return Err(BundleError::InvalidFormat);
    }

    Ok(None)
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
    fn read_appended_payload_rejects_trailing_bytes_and_truncation() {
        for extra_len in [1usize, 4024, 4025, 8192] {
            let mut tmp = NamedTempFile::new().unwrap();
            tmp.write_all(b"ELF_BINARY_STUB").unwrap();
            append_model_payload(tmp.path(), b"ONNX_INT8_WEIGHTS_BLOB").unwrap();

            let mut file = OpenOptions::new().append(true).open(tmp.path()).unwrap();
            file.write_all(&vec![0x00u8; extra_len]).unwrap();
            assert!(
                matches!(
                    read_appended_payload(tmp.path()),
                    Err(BundleError::InvalidFormat)
                ),
                "expected InvalidFormat for +{extra_len} trailing bytes"
            );
        }

        // Truncating the last 1 byte shifts both markers and must still fail closed.
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"ELF_BINARY_STUB").unwrap();
        append_model_payload(tmp.path(), b"ONNX_INT8_WEIGHTS_BLOB").unwrap();
        let len = tmp.as_file().metadata().unwrap().len();
        tmp.as_file().set_len(len - 1).unwrap();
        assert!(matches!(
            read_appended_payload(tmp.path()),
            Err(BundleError::InvalidFormat)
        ));
    }

    #[test]
    fn read_appended_payload_rejects_overflowing_length() {
        let mut tmp = NamedTempFile::new().unwrap();
        let mut trailer = [0u8; TRAILER_LEN];
        trailer[0..16].copy_from_slice(&trailer_start_magic());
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
        trailer[0..16].copy_from_slice(&trailer_start_magic());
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
