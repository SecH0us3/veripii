//! 7z archive reader in memory using `sevenz-rust2`.
//!
//! Enforces entry count, unpacked byte budget, compression ratio, and decoder
//! memory limits without writing anything to disk.

use std::io::Cursor;
use std::path::Path;

use sevenz_rust2::{ArchiveReader, EntryDecision, Error as SevenZError, Password};
use zeroize::Zeroizing;

use super::{MAX_RATIO, RATIO_FLOOR_BYTES, Reason, Walker, is_ignored_entry, join};

pub(super) const MAGIC: &[u8] = b"7z\xBC\xAF\x27\x1C";

/// Cap per-decoder dictionary/header memory at 256 MiB.
const SEVENZ_MEM_LIMIT_KB: usize = 256 * 1024;

fn classify_error(err: &SevenZError) -> Reason {
    match err {
        SevenZError::PasswordRequired | SevenZError::MaybeBadPassword(_) => "encrypted",
        SevenZError::UnsupportedCompressionMethod(m) if m.contains("AES") => "encrypted",
        SevenZError::UnsupportedCompressionMethod(_) | SevenZError::Unsupported(_) => "unsupported",
        SevenZError::MaxMemLimited { .. } | SevenZError::TotalSizeLimitExceeded { .. } => {
            "limit_size"
        }
        SevenZError::EntryLimitExceeded { .. } => "limit_entries",
        _ => "corrupt",
    }
}

impl Walker {
    pub(super) fn sevenz(&mut self, path: &Path, bytes: &[u8], depth: usize) -> Result<(), Reason> {
        let mut reader = ArchiveReader::new_with_memory_limit(
            Cursor::new(bytes),
            Password::empty(),
            SEVENZ_MEM_LIMIT_KB,
        )
        .map_err(|e| classify_error(&e))?;

        // Packed byte budget for ratio checks: total archive size is a safe upper
        // bound on the compressed stream backing any block.
        let archive_packed = bytes.len() as u64;
        let by_ratio = archive_packed
            .saturating_mul(MAX_RATIO)
            .max(RATIO_FLOOR_BYTES);

        let mut pending: Vec<(std::path::PathBuf, Zeroizing<Vec<u8>>)> = Vec::new();
        let mut block_err: Option<(std::path::PathBuf, Reason)> = None;
        let mut ignored_bytes_left = by_ratio.min(self.bytes_left);
        let mut ignored_entries_left = super::MAX_ENTRIES.saturating_mul(4);

        // Decode entries block-by-block while enforcing Walker's entry and byte budgets.
        let iter_res = reader.for_each_entries_with_decision(|entry, stream| {
            if self.exhausted || block_err.is_some() {
                return Ok(EntryDecision::Stop);
            }
            if entry.is_directory() {
                return Ok(EntryDecision::Continue);
            }
            let name = entry.name();
            if is_ignored_entry(name) {
                if ignored_entries_left == 0 {
                    block_err = Some((join(path, name), "limit_entries"));
                    return Ok(EntryDecision::Stop);
                }
                ignored_entries_left -= 1;
                if entry.size() > ignored_bytes_left {
                    let reason = if by_ratio <= self.bytes_left {
                        "limit_ratio"
                    } else {
                        "limit_size"
                    };
                    block_err = Some((join(path, name), reason));
                    return Ok(EntryDecision::Stop);
                }
                let Ok(drained) = std::io::copy(
                    &mut std::io::Read::take(stream, ignored_bytes_left + 1),
                    &mut std::io::sink(),
                ) else {
                    block_err = Some((join(path, name), "corrupt"));
                    return Ok(EntryDecision::Stop);
                };
                if drained > ignored_bytes_left {
                    let reason = if by_ratio <= self.bytes_left {
                        "limit_ratio"
                    } else {
                        "limit_size"
                    };
                    block_err = Some((join(path, name), reason));
                    return Ok(EntryDecision::Stop);
                }
                ignored_bytes_left -= drained;
                return Ok(EntryDecision::Continue);
            }
            if !self.take_entry(path) {
                return Ok(EntryDecision::Stop);
            }
            let inner = join(path, name);
            let allowed = by_ratio.min(self.bytes_left);
            if entry.size() > allowed {
                let reason = if allowed == self.bytes_left {
                    "limit_size"
                } else {
                    "limit_ratio"
                };
                block_err = Some((inner, reason));
                return Ok(EntryDecision::Stop);
            }
            let mut data = Zeroizing::new(Vec::new());
            if std::io::Read::read_to_end(&mut std::io::Read::take(stream, allowed + 1), &mut data)
                .is_err()
            {
                block_err = Some((inner, "corrupt"));
                return Ok(EntryDecision::Stop);
            }
            if data.len() as u64 > allowed {
                let reason = if allowed == self.bytes_left {
                    "limit_size"
                } else {
                    "limit_ratio"
                };
                block_err = Some((inner, reason));
                return Ok(EntryDecision::Stop);
            }
            self.bytes_left -= data.len() as u64;
            pending.push((inner, data));
            Ok(EntryDecision::Continue)
        });

        for (inner, data) in pending {
            self.entry(inner, data, depth);
        }

        if let Some((inner, reason)) = block_err {
            self.skip(&inner, reason);
            return Ok(());
        }

        if let Err(err) = iter_res {
            return Err(classify_error(&err));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::expand;
    use veripii_core::ScanUnit;

    fn build_7z(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        let mut writer = sevenz_rust2::ArchiveWriter::new(&mut out).unwrap();
        for (name, data) in entries {
            let mut entry = sevenz_rust2::ArchiveEntry::new_file(name);
            entry.size = data.len() as u64;
            writer.push_archive_entry(entry, Some(*data)).unwrap();
        }
        writer.finish().unwrap();
        out.into_inner()
    }

    #[test]
    fn extracts_csv_from_7z_archive() {
        let pan = concat!("45320151", "12830366");
        let csv = format!("card\n{pan}\n");
        let archive = build_7z(&[("customers.csv", csv.as_bytes())]);
        let units = expand(Path::new("export.7z"), None, &archive);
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
                if location.path == Path::new("export.7z!/customers.csv")
                    && String::from_utf8_lossy(content).contains(pan)
        )));
    }

    #[test]
    fn extracts_7z_nested_inside_zip() {
        let inner_7z = build_7z(&[("secret.txt", b"alice@acme.com\n")]);
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            zw.start_file("nested.7z", zip::write::SimpleFileOptions::default())
                .unwrap();
            std::io::Write::write_all(&mut zw, &inner_7z).unwrap();
            zw.finish().unwrap();
        }
        let units = expand(Path::new("outer.zip"), None, &zip_buf.into_inner());
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, content, .. }
                if location.path == Path::new("outer.zip!/nested.7z!/secret.txt")
                    && String::from_utf8_lossy(content).contains("alice@acme.com")
        )));
    }

    #[test]
    fn corrupt_7z_is_reported_as_skipped_corrupt() {
        let mut bad = MAGIC.to_vec();
        bad.extend_from_slice(&[0u8; 32]);
        let units = expand(Path::new("broken.7z"), None, &bad);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { reason, .. } if reason == "corrupt"
        )));
    }

    #[test]
    fn oversized_ignored_entry_in_7z_hits_limit_ratio_without_full_unpack() {
        let zeros = vec![0u8; 11 * 1024 * 1024];
        let archive = build_7z(&[("node_modules/bundle.min.js", &zeros)]);
        let units = expand(Path::new("bomb.7z"), None, &archive);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { reason, .. } if reason == "limit_ratio" || reason == "limit_size"
        )));
    }
}
