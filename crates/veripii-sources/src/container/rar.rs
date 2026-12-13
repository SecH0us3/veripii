//! RAR (1.5-4.x and RAR 5) archive reader in memory using `rar-reader`.
//!
//! Enforces entry count, unpacked byte budget, compression ratio, and decoder
//! memory limits without writing anything to disk.

use std::io::Cursor;
use std::path::Path;

use rar_reader::{Archive, Error as RarError, LimitKind, Limits, Unsupported};
use zeroize::Zeroizing;

use super::{
    MAX_ENTRIES, MAX_RATIO, MAX_UNPACKED_BYTES, RATIO_FLOOR_BYTES, Reason, Walker,
    is_ignored_entry, join,
};

pub(super) const RAR4_MAGIC: &[u8] = b"Rar!\x1A\x07\x00";
pub(super) const RAR5_MAGIC: &[u8] = b"Rar!\x1A\x07\x01\x00";

fn classify_error(err: &RarError) -> Reason {
    match err {
        RarError::Unsupported(Unsupported::EncryptedData | Unsupported::EncryptedHeaders) => {
            "encrypted"
        }
        RarError::Unsupported(_) => "unsupported",
        RarError::Limit(LimitKind::Ratio) => "limit_ratio",
        RarError::Limit(LimitKind::Entries) => "limit_entries",
        RarError::Limit(_) => "limit_size",
        _ => "corrupt",
    }
}

impl Walker {
    pub(super) fn rar(&mut self, path: &Path, bytes: &[u8], depth: usize) -> Result<(), Reason> {
        let limits = {
            let mut l = Limits::default();
            l.max_memory = 256 << 20;
            l.max_entry_size = self.bytes_left.min(MAX_UNPACKED_BYTES);
            l.max_total_size = self.bytes_left;
            l.max_ratio = MAX_RATIO;
            l.ratio_floor = RATIO_FLOOR_BYTES;
            l.max_entries = MAX_ENTRIES as u32;
            l.max_volumes = 1;
            l.sfx_search = 0;
            l
        };

        let mut archive =
            Archive::with_limits(Cursor::new(bytes), limits).map_err(|e| classify_error(&e))?;

        let count = archive.entries().len();
        for idx in 0..count {
            if self.exhausted {
                break;
            }
            let (name, is_file, encrypted, declared_size) = {
                let entry = &archive.entries()[idx];
                (
                    entry.name.clone(),
                    entry.is_file(),
                    entry.encrypted,
                    entry.size,
                )
            };
            if !is_file {
                continue;
            }
            if is_ignored_entry(&name) {
                continue;
            }
            if !self.take_entry(path) {
                break;
            }
            let inner = join(path, &name);
            if encrypted {
                self.skip(&inner, "encrypted");
                continue;
            }
            if declared_size > self.bytes_left {
                self.skip(&inner, "limit_size");
                continue;
            }
            let mut data = Zeroizing::new(Vec::new());
            match archive.extract(idx, &mut *data) {
                Ok(_) => {
                    if let Err(reason) = self.charge(data.len()) {
                        self.skip(&inner, reason);
                    } else {
                        self.entry(inner, data, depth);
                    }
                }
                Err(err) => {
                    self.skip(&inner, classify_error(&err));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::expand;
    use veripii_core::ScanUnit;

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn push_vint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut byte = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }

    fn rar5_block(kind: u64, flags: u64, data_size: Option<u64>, body: &[u8]) -> Vec<u8> {
        let mut hdr = Vec::new();
        push_vint(&mut hdr, kind);
        push_vint(&mut hdr, flags);
        if let Some(ds) = data_size {
            push_vint(&mut hdr, ds);
        }
        hdr.extend_from_slice(body);

        let mut size_plus_hdr = Vec::new();
        push_vint(&mut size_plus_hdr, hdr.len() as u64);
        size_plus_hdr.extend_from_slice(&hdr);

        let c = crc32(&size_plus_hdr);
        let mut block = c.to_le_bytes().to_vec();
        block.extend_from_slice(&size_plus_hdr);
        block
    }

    fn build_rar5_stored(name: &str, payload: &[u8], encrypted_flag: bool) -> Vec<u8> {
        let mut rar = RAR5_MAGIC.to_vec();
        // Main header (type 1, flags 0, archive_flags 0)
        rar.extend_from_slice(&rar5_block(1, 0, None, &[0]));

        // File header (type 2, flag 0x02 = data present)
        let mut fbody = Vec::new();
        let mut fflags = 0x04u64; // CRC32 present
        if encrypted_flag {
            // Extra area flag in header flags not needed for file_flags?
            // Note: in RAR5, encryption is an extra record (type 1), not a file flag.
            fflags |= 0;
        }
        push_vint(&mut fbody, fflags);
        push_vint(&mut fbody, payload.len() as u64); // unpacked size
        push_vint(&mut fbody, 0); // attributes
        fbody.extend_from_slice(&crc32(payload).to_le_bytes()); // data CRC32
        push_vint(&mut fbody, 0); // compression info: method 0 (stored), v0
        push_vint(&mut fbody, 1); // host OS: Unix
        push_vint(&mut fbody, name.len() as u64);
        fbody.extend_from_slice(name.as_bytes());

        rar.extend_from_slice(&rar5_block(2, 0x02, Some(payload.len() as u64), &fbody));
        rar.extend_from_slice(payload);

        // End of archive (type 5, flags 0, end_flags 0)
        rar.extend_from_slice(&rar5_block(5, 0, None, &[0]));
        rar
    }

    #[test]
    fn extracts_stored_file_from_rar5_archive() {
        let pan = concat!("45320151", "12830366");
        let csv = format!("card\n{pan}\n");
        let rar = build_rar5_stored("dump.csv", csv.as_bytes(), false);
        let units = expand(Path::new("backup.rar"), None, &rar);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::BinaryArtifact {
                detected_kind: veripii_core::BinaryKind::Archive,
                ..
            }
        )));
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, content, .. }
                if location.path == Path::new("backup.rar!/dump.csv")
                    && String::from_utf8_lossy(content).contains(pan)
        )));
    }

    #[test]
    fn corrupt_rar_is_reported_as_skipped_corrupt() {
        let mut bad = RAR5_MAGIC.to_vec();
        bad.extend_from_slice(&[0xFF; 24]);
        let units = expand(Path::new("broken.rar"), None, &bad);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { reason, .. } if reason == "corrupt"
        )));
    }

    #[test]
    fn rar5_encrypted_header_is_reported_as_skipped_encrypted() {
        // RAR5 Encryption header (block type = 4)
        let mut rar = RAR5_MAGIC.to_vec();
        let mut enc_body = Vec::new();
        push_vint(&mut enc_body, 0); // enc version (AES-256)
        push_vint(&mut enc_body, 0); // enc flags
        enc_body.push(15); // kdf count
        enc_body.extend_from_slice(&[0u8; 16]); // salt
        rar.extend_from_slice(&rar5_block(4, 0, None, &enc_body));
        let units = expand(Path::new("secret.rar"), None, &rar);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { reason, .. } if reason == "encrypted"
        )));
    }
}
