use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};
use thiserror::Error;

pub const TRAILER_MAGIC: &[u8; 16] = b"VERIPII_MODEL_V1";
pub const MAX_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;

const HEADER_LEN: usize = 16 + 8;
const TRAILER_LEN: usize = 32 + 8 + 16;
const FRAMING_LEN: u64 = (HEADER_LEN + TRAILER_LEN) as u64;

const MASK_KEY: u8 = 0x5a;

/// Reserved 32-byte slot embedded in every compiled `veripii` binary.
/// `veripii models pack` patches this slot in the output copy to mark the
/// binary as packed so any truncation—even down to 1 byte after the original
/// executable—fails closed instead of falling back to `builtin`.
#[used]
static PACK_STATE_SLOT: [u8; 32] = *b"VERIPII_PACK_SLOT_V1_UNPACKED___";

const UNPACKED_SLOT_MASKED: [u8; 32] = [
    b'V' ^ MASK_KEY,
    b'E' ^ MASK_KEY,
    b'R' ^ MASK_KEY,
    b'I' ^ MASK_KEY,
    b'P' ^ MASK_KEY,
    b'I' ^ MASK_KEY,
    b'I' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'P' ^ MASK_KEY,
    b'A' ^ MASK_KEY,
    b'C' ^ MASK_KEY,
    b'K' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'S' ^ MASK_KEY,
    b'L' ^ MASK_KEY,
    b'O' ^ MASK_KEY,
    b'T' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'V' ^ MASK_KEY,
    b'1' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'U' ^ MASK_KEY,
    b'N' ^ MASK_KEY,
    b'P' ^ MASK_KEY,
    b'A' ^ MASK_KEY,
    b'C' ^ MASK_KEY,
    b'K' ^ MASK_KEY,
    b'E' ^ MASK_KEY,
    b'D' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
];

const PACKED_SLOT_MASKED: [u8; 24] = [
    b'V' ^ MASK_KEY,
    b'E' ^ MASK_KEY,
    b'R' ^ MASK_KEY,
    b'I' ^ MASK_KEY,
    b'P' ^ MASK_KEY,
    b'I' ^ MASK_KEY,
    b'I' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'P' ^ MASK_KEY,
    b'A' ^ MASK_KEY,
    b'C' ^ MASK_KEY,
    b'K' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'S' ^ MASK_KEY,
    b'L' ^ MASK_KEY,
    b'O' ^ MASK_KEY,
    b'T' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'V' ^ MASK_KEY,
    b'1' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'P' ^ MASK_KEY,
    b'K' ^ MASK_KEY,
    b'D' ^ MASK_KEY,
];

const START_MAGIC_MASKED: [u8; 16] = [
    b'V' ^ MASK_KEY,
    b'P' ^ MASK_KEY,
    b'I' ^ MASK_KEY,
    b'I' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'M' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'S' ^ MASK_KEY,
    b'T' ^ MASK_KEY,
    b'A' ^ MASK_KEY,
    b'R' ^ MASK_KEY,
    b'T' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'V' ^ MASK_KEY,
    b'2' ^ MASK_KEY,
    MASK_KEY,
];

const END_MAGIC_MASKED: [u8; 16] = [
    b'V' ^ MASK_KEY,
    b'P' ^ MASK_KEY,
    b'I' ^ MASK_KEY,
    b'I' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'M' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'E' ^ MASK_KEY,
    b'N' ^ MASK_KEY,
    b'D' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'_' ^ MASK_KEY,
    b'V' ^ MASK_KEY,
    b'2' ^ MASK_KEY,
    MASK_KEY,
];

fn unmask<const N: usize>(masked: &[u8; N]) -> [u8; N] {
    let key = std::hint::black_box(MASK_KEY);
    let mut out = [0u8; N];
    for (dst, &src) in out.iter_mut().zip(masked.iter()) {
        *dst = src ^ key;
    }
    out
}

fn unpacked_slot_magic() -> [u8; 32] {
    unmask(&UNPACKED_SLOT_MASKED)
}

fn packed_slot_magic() -> [u8; 24] {
    unmask(&PACKED_SLOT_MASKED)
}

/// Constructs the 16-byte start-frame marker at runtime so its literal bytes
/// do not appear in `.rodata` of an unpacked `veripii` binary.
fn start_magic() -> [u8; 16] {
    unmask(&START_MAGIC_MASKED)
}

/// Constructs the 16-byte end-frame marker at runtime so its literal bytes
/// do not appear in `.rodata` of an unpacked `veripii` binary.
fn end_magic() -> [u8; 16] {
    unmask(&END_MAGIC_MASKED)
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

pub fn patch_pack_state_slot(binary_path: &Path) -> Result<bool, BundleError> {
    std::hint::black_box(&PACK_STATE_SLOT);
    let start = start_magic();
    let end = end_magic();
    let packed = packed_slot_magic();
    let unpacked = unpacked_slot_magic();

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(binary_path)?;
    let original_len = file.metadata()?.len();

    if file_contains_any_marker(&mut file, &[&packed, &start, &end])? {
        return Err(BundleError::InvalidFormat);
    }

    if let Some(slot_offset) = find_marker_offset(&mut file, &unpacked)? {
        file.seek(SeekFrom::Start(slot_offset))?;
        file.write_all(&packed)?;
        file.write_all(&original_len.to_le_bytes())?;
        file.flush()?;
        return Ok(true);
    }
    Ok(false)
}

pub fn append_framed_payload(binary_path: &Path, weights: &[u8]) -> Result<String, BundleError> {
    check_payload_len(weights.len() as u64)?;
    let mut hasher = Sha256::new();
    hasher.update(weights);
    let digest: [u8; 32] = hasher.finalize().into();

    let start = start_magic();
    let end = end_magic();

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(binary_path)?;
    if file_contains_any_marker(&mut file, &[&start, &end])? {
        return Err(BundleError::InvalidFormat);
    }

    file.seek(SeekFrom::End(0))?;
    let payload_len_bytes = (weights.len() as u64).to_le_bytes();
    file.write_all(&start)?;
    file.write_all(&payload_len_bytes)?;
    file.write_all(weights)?;
    file.write_all(&digest)?;
    file.write_all(&payload_len_bytes)?;
    file.write_all(&end)?;
    file.flush()?;

    Ok(hex::encode(digest))
}

pub fn append_model_payload(binary_path: &Path, weights: &[u8]) -> Result<String, BundleError> {
    check_payload_len(weights.len() as u64)?;
    let _ = patch_pack_state_slot(binary_path)?;
    append_framed_payload(binary_path, weights)
}

fn find_marker_offset(file: &mut File, marker: &[u8]) -> Result<Option<u64>, BundleError> {
    if marker.is_empty() {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; 64 * 1024 + marker.len()];
    let mut carry = 0usize;
    let mut base_offset = 0u64;
    loop {
        let n = file.read(&mut buf[carry..])?;
        if n == 0 {
            return Ok(None);
        }
        let filled = carry + n;
        let slice = &buf[..filled];
        let mut idx = 0usize;
        while let Some(rel) = slice[idx..].iter().position(|&b| b == marker[0]) {
            let pos = idx + rel;
            if slice[pos..].starts_with(marker) {
                return Ok(Some(base_offset + pos as u64));
            }
            idx = pos + 1;
        }
        let keep = marker.len() - 1;
        if filled >= keep {
            let advance = filled - keep;
            buf.copy_within(advance..filled, 0);
            carry = keep;
            base_offset += advance as u64;
        } else {
            carry = filled;
        }
    }
}

fn file_contains_any_marker(file: &mut File, markers: &[&[u8]]) -> Result<bool, BundleError> {
    let max_len = markers.iter().map(|m| m.len()).max().unwrap_or(0);
    if max_len == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; 64 * 1024 + max_len];
    let mut carry = 0usize;
    loop {
        let n = file.read(&mut buf[carry..])?;
        if n == 0 {
            return Ok(false);
        }
        let filled = carry + n;
        let slice = &buf[..filled];
        let mut idx = 0usize;
        while let Some(rel) = slice[idx..].iter().position(|&b| b == b'V') {
            let pos = idx + rel;
            for &marker in markers {
                if slice[pos..].starts_with(marker) {
                    return Ok(true);
                }
            }
            idx = pos + 1;
        }
        let keep = max_len - 1;
        if filled >= keep {
            buf.copy_within(filled - keep..filled, 0);
            carry = keep;
        } else {
            carry = filled;
        }
    }
}

pub fn read_appended_payload(binary_path: &Path) -> Result<Option<Vec<u8>>, BundleError> {
    std::hint::black_box(&PACK_STATE_SLOT);
    let mut file = File::open(binary_path)?;
    let total_len = file.metadata()?.len();
    let start = start_magic();
    let end = end_magic();
    let packed = packed_slot_magic();

    if total_len >= FRAMING_LEN {
        file.seek(SeekFrom::End(-(TRAILER_LEN as i64)))?;
        let mut trailer = [0u8; TRAILER_LEN];
        file.read_exact(&mut trailer)?;

        if trailer[40..56] == end {
            let expected_digest = &trailer[0..32];
            let trailer_len = u64::from_le_bytes(trailer[32..40].try_into().unwrap());
            if trailer_len > total_len - FRAMING_LEN {
                return Err(BundleError::InvalidFormat);
            }

            let header_offset = total_len - FRAMING_LEN - trailer_len;
            file.seek(SeekFrom::Start(header_offset))?;
            let mut header = [0u8; HEADER_LEN];
            file.read_exact(&mut header)?;

            if header[0..16] != start {
                return Err(BundleError::InvalidFormat);
            }
            let header_len = u64::from_le_bytes(header[16..24].try_into().unwrap());
            if header_len != trailer_len {
                return Err(BundleError::InvalidFormat);
            }

            check_payload_len(trailer_len)?;
            let payload_len_usize =
                usize::try_from(trailer_len).map_err(|_| BundleError::InvalidFormat)?;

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
    }

    if file_contains_any_marker(&mut file, &[&packed, &start, &end])? {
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

    fn write_stub_with_slot(prefix: &[u8], suffix: &[u8]) -> NamedTempFile {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(prefix).unwrap();
        tmp.write_all(&unpacked_slot_magic()).unwrap();
        tmp.write_all(suffix).unwrap();
        tmp.flush().unwrap();
        tmp
    }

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
    fn unpacked_binary_with_slot_returns_none_and_packed_roundtrips() {
        let tmp = write_stub_with_slot(b"ELF_HEADER_", b"_ELF_FOOTER");
        assert!(read_appended_payload(tmp.path()).unwrap().is_none());

        let weights = b"ONNX_INT8_WEIGHTS_BLOB";
        append_model_payload(tmp.path(), weights).unwrap();
        let loaded = read_appended_payload(tmp.path()).unwrap().unwrap();
        assert_eq!(loaded, weights);

        // Double-packing must be rejected.
        assert!(matches!(
            append_model_payload(tmp.path(), weights),
            Err(BundleError::InvalidFormat)
        ));
    }

    #[test]
    fn append_and_read_payload_detects_corruption() {
        let tmp = write_stub_with_slot(b"ELF_BINARY_STUB_", b"_TAIL");
        let exe_len = tmp.as_file().metadata().unwrap().len();
        assert!(read_appended_payload(tmp.path()).unwrap().is_none());

        let weights = b"ONNX_INT8_WEIGHTS_BLOB";
        append_model_payload(tmp.path(), weights).unwrap();
        let loaded = read_appended_payload(tmp.path()).unwrap().unwrap();
        assert_eq!(loaded, weights);

        // Corrupt 1 byte inside payload
        let mut file = OpenOptions::new().write(true).open(tmp.path()).unwrap();
        file.seek(SeekFrom::Start(exe_len + HEADER_LEN as u64 + 3))
            .unwrap();
        file.write_all(b"Z").unwrap();
        assert!(matches!(
            read_appended_payload(tmp.path()),
            Err(BundleError::ChecksumMismatch { .. })
        ));

        // Flipping the last byte of END_MAGIC must fail closed, not return Ok(None).
        let total = tmp.as_file().metadata().unwrap().len();
        file.seek(SeekFrom::Start(total - 1)).unwrap();
        file.write_all(b"X").unwrap();
        assert!(matches!(
            read_appended_payload(tmp.path()),
            Err(BundleError::InvalidFormat)
        ));
    }

    #[test]
    fn read_appended_payload_rejects_trailing_bytes_and_all_truncations() {
        let weights = vec![0xABu8; 2048];
        for extra_len in [1usize, 4024, 4025, 8192] {
            let tmp = write_stub_with_slot(b"ELF_BINARY_STUB_", b"_TAIL");
            append_model_payload(tmp.path(), &weights).unwrap();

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

        // Truncations from the end: -1, -15, -16, -56, -57, -58, -71, -72, -73, -1024.
        for cut in [1u64, 15, 16, 56, 57, 58, 71, 72, 73, 1024] {
            let tmp = write_stub_with_slot(b"ELF_BINARY_STUB_", b"_TAIL");
            append_model_payload(tmp.path(), &weights).unwrap();
            let total = tmp.as_file().metadata().unwrap().len();
            tmp.as_file().set_len(total - cut).unwrap();
            assert!(
                matches!(
                    read_appended_payload(tmp.path()),
                    Err(BundleError::InvalidFormat)
                ),
                "expected InvalidFormat for -{cut} truncation"
            );
        }

        // Truncations inside the header (including 1st byte after original_exe_len and field
        // boundaries) and inside weights must also fail closed.
        let base_tmp = write_stub_with_slot(b"ELF_BINARY_STUB_", b"_TAIL");
        let exe_len = base_tmp.as_file().metadata().unwrap().len();
        for offset_after_exe in [0u64, 1, 8, 15, 16, 17, 23, 24, 25, 512] {
            let tmp = write_stub_with_slot(b"ELF_BINARY_STUB_", b"_TAIL");
            append_model_payload(tmp.path(), &weights).unwrap();
            tmp.as_file().set_len(exe_len + offset_after_exe).unwrap();
            assert!(
                matches!(
                    read_appended_payload(tmp.path()),
                    Err(BundleError::InvalidFormat)
                ),
                "expected InvalidFormat when truncated to exe_len + {offset_after_exe}"
            );
        }

        // Even on a raw stub without PACK_STATE_SLOT, -57/-58/-72/-73/-1024 fail closed
        // because START_MAGIC is written before the weights.
        for cut in [1u64, 56, 57, 58, 71, 72, 73, 1024] {
            let mut raw = NamedTempFile::new().unwrap();
            raw.write_all(b"RAW_STUB_NO_SLOT").unwrap();
            append_model_payload(raw.path(), &weights).unwrap();
            let total = raw.as_file().metadata().unwrap().len();
            raw.as_file().set_len(total - cut).unwrap();
            assert!(
                matches!(
                    read_appended_payload(raw.path()),
                    Err(BundleError::InvalidFormat)
                ),
                "expected InvalidFormat on raw stub for -{cut} truncation"
            );
        }
    }

    #[test]
    fn read_appended_payload_rejects_overflowing_length() {
        let mut tmp = NamedTempFile::new().unwrap();
        let mut frame = [0u8; HEADER_LEN + TRAILER_LEN];
        frame[0..16].copy_from_slice(&start_magic());
        // u64::MAX would overflow `payload_len + FRAMING_LEN` without checked bounds.
        frame[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        frame[HEADER_LEN + 32..HEADER_LEN + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        frame[HEADER_LEN + 40..HEADER_LEN + 56].copy_from_slice(&end_magic());
        tmp.write_all(&frame).unwrap();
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

        // Sparse file with a valid header + trailer claiming MAX_PAYLOAD_BYTES + 1 bytes.
        let mut tmp = NamedTempFile::new().unwrap();
        let oversized = MAX_PAYLOAD_BYTES + 1;
        let mut header = [0u8; HEADER_LEN];
        header[0..16].copy_from_slice(&start_magic());
        header[16..24].copy_from_slice(&oversized.to_le_bytes());
        tmp.write_all(&header).unwrap();

        tmp.as_file()
            .set_len(HEADER_LEN as u64 + oversized)
            .unwrap();
        tmp.seek(SeekFrom::End(0)).unwrap();

        let mut trailer = [0u8; TRAILER_LEN];
        trailer[32..40].copy_from_slice(&oversized.to_le_bytes());
        trailer[40..56].copy_from_slice(&end_magic());
        tmp.write_all(&trailer).unwrap();
        assert!(matches!(
            read_appended_payload(tmp.path()),
            Err(BundleError::PayloadTooLarge { size, limit })
                if size == oversized && limit == MAX_PAYLOAD_BYTES
        ));
    }
}
