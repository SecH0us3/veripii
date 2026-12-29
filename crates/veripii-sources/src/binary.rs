use std::path::{Path, PathBuf};

use veripii_core::{BinaryKind, Location, ScanUnit};

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const PGDUMP_MAGIC: &[u8] = b"PGDMP";
const PARQUET_MAGIC: &[u8] = b"PAR1";
const DUCKDB_MAGIC: &[u8] = b"DUCK";
const HPROF_MAGIC: &[u8] = b"JAVA PROFILE 1.0.";
const MINIDUMP_MAGIC: &[u8] = b"MDMP";
const ARROW_MAGIC: &[u8] = b"ARROW1\0\0";
const FEATHER_V1_MAGIC: &[u8] = b"FEA1";
const HDF5_MAGIC: &[u8] = b"\x89HDF\r\n\x1a\n";
const RAR4_MAGIC: &[u8] = b"Rar!\x1A\x07\x00";
const RAR5_MAGIC: &[u8] = b"Rar!\x1A\x07\x01\x00";

fn is_elf_core_dump(head: &[u8]) -> bool {
    if head.len() < 18 || !head.starts_with(b"\x7fELF") {
        return false;
    }
    if !matches!(head[4], 1 | 2) {
        return false;
    }
    let e_type = match head[5] {
        1 => u16::from_le_bytes([head[16], head[17]]),
        2 => u16::from_be_bytes([head[16], head[17]]),
        _ => return false,
    };
    e_type == 4 // ET_CORE
}

/// `REDIS`, four version digits, then an opcode or a value type: a text file
/// that happens to start with `REDIS2024` is not a snapshot.
pub(crate) fn is_redis_rdb_head(head: &[u8]) -> bool {
    head.len() > 9
        && head.starts_with(b"REDIS")
        && head[5..9].iter().all(|b| b.is_ascii_digit())
        && matches!(head[9], 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x15 | 0xF4..=0xFF)
}

pub fn detect_dangerous_binary(path: &Path, head: &[u8]) -> Option<BinaryKind> {
    if head.starts_with(SQLITE_MAGIC) {
        return Some(BinaryKind::SqliteDb);
    }
    if head.starts_with(PGDUMP_MAGIC) {
        return Some(BinaryKind::PgDump);
    }
    if head.starts_with(PARQUET_MAGIC) {
        return Some(BinaryKind::Parquet);
    }
    if head.get(8..12) == Some(DUCKDB_MAGIC)
        || head.starts_with(HPROF_MAGIC)
        || (head.starts_with(MINIDUMP_MAGIC) && head.get(4..6) == Some(&[0x93, 0xA7]))
        || is_elf_core_dump(head)
        || is_redis_rdb_head(head)
        || head.starts_with(ARROW_MAGIC)
        || (head.starts_with(FEATHER_V1_MAGIC) && head.contains(&0))
        || crate::container::avro::is_avro(head)
        || crate::container::orc::is_orc(path, head)
        || crate::container::arrow::is_arrow(path, head)
        || head.starts_with(HDF5_MAGIC)
    {
        return Some(BinaryKind::DatabaseBackup);
    }
    if head.starts_with(RAR4_MAGIC) || head.starts_with(RAR5_MAGIC) {
        return Some(BinaryKind::Archive);
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    if let Some(kind) = infer::get(head) {
        let mime = kind.mime_type();
        if mime == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            || (mime == "application/zip" && ext.as_deref() == Some("xlsx"))
        {
            return Some(BinaryKind::Excel);
        }
        if matches!(
            mime,
            "application/zip"
                | "application/x-tar"
                | "application/gzip"
                | "application/x-7z-compressed"
                | "application/vnd.rar"
                | "application/x-rar-compressed"
        ) && matches!(
            ext.as_deref(),
            Some("zip" | "tar" | "gz" | "tgz" | "7z" | "rar" | "bak" | "dump")
        ) {
            return Some(BinaryKind::Archive);
        }
    }

    if matches!(ext.as_deref(), Some("pkl" | "pickle"))
        && head.len() >= 2
        && head[0] == 0x80
        && (2..=5).contains(&head[1])
    {
        return Some(BinaryKind::DatabaseBackup);
    }

    if !is_probably_binary(head) {
        return None;
    }

    match ext.as_deref() {
        Some("sqlite" | "sqlite3" | "db") => Some(BinaryKind::SqliteDb),
        Some("dump" | "dmp") => Some(BinaryKind::PgDump),
        Some(
            "bak" | "duckdb" | "rdb" | "bson" | "ldb" | "sst" | "pkl" | "pickle" | "arrow"
            | "arrows" | "feather" | "avro" | "orc" | "h5" | "hdf5" | "hprof" | "mdmp",
        ) => Some(BinaryKind::DatabaseBackup),
        Some("xlsx" | "xls") => Some(BinaryKind::Excel),
        Some("parquet") => Some(BinaryKind::Parquet),
        _ => None,
    }
}

pub fn is_probably_binary(head: &[u8]) -> bool {
    let sample = &head[..head.len().min(8192)];
    sample.contains(&0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Utf16Encoding {
    Le,
    Be,
}

pub(crate) fn detect_utf16(head: &[u8]) -> Option<Utf16Encoding> {
    if head.starts_with(&[0xFF, 0xFE]) {
        return Some(Utf16Encoding::Le);
    }
    if head.starts_with(&[0xFE, 0xFF]) {
        return Some(Utf16Encoding::Be);
    }
    if head.len() < 8 {
        return None;
    }
    let pairs = head.len() / 2;
    let mut even_zero = 0usize;
    let mut odd_zero = 0usize;
    for pair in head.as_chunks::<2>().0 {
        if pair[0] == 0 {
            even_zero += 1;
        }
        if pair[1] == 0 {
            odd_zero += 1;
        }
    }
    if odd_zero * 10 >= pairs * 4 && even_zero * 10 <= pairs {
        return Some(Utf16Encoding::Le);
    }
    if even_zero * 10 >= pairs * 4 && odd_zero * 10 <= pairs {
        return Some(Utf16Encoding::Be);
    }
    None
}

pub(crate) fn decode_utf16_bytes(raw: &[u8], enc: Utf16Encoding) -> Option<Vec<u8>> {
    let body = if raw.starts_with(&[0xFF, 0xFE]) || raw.starts_with(&[0xFE, 0xFF]) {
        &raw[2..]
    } else {
        raw
    };
    let units: Vec<u16> = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| match enc {
            Utf16Encoding::Le => u16::from_le_bytes([c[0], c[1]]),
            Utf16Encoding::Be => u16::from_be_bytes([c[0], c[1]]),
        })
        .collect();
    let decoded = String::from_utf16(&units).ok()?;
    Some(decoded.into_bytes())
}

pub(crate) fn extract_csv_header_if_applicable(path: &Path, first_line: &[u8]) -> Option<Vec<u8>> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    let trimmed = first_line
        .strip_suffix(b"\n")
        .unwrap_or(first_line)
        .strip_suffix(b"\r")
        .unwrap_or_else(|| first_line.strip_suffix(b"\n").unwrap_or(first_line));
    if matches!(ext.as_deref(), Some("csv" | "tsv"))
        && (trimmed.contains(&b',') || trimmed.contains(&b'\t') || trimmed.contains(&b';'))
    {
        Some(trimmed.to_vec())
    } else {
        None
    }
}

pub(crate) fn classify_in_memory_blob(
    path: PathBuf,
    commit_oid: Option<String>,
    payload: Vec<u8>,
    max_size_bytes: Option<u64>,
    extract_containers: bool,
) -> Vec<ScanUnit> {
    let container = extract_containers && crate::container::is_container(&path, &payload);
    if container {
        let limit = max_size_bytes.unwrap_or(crate::container::MAX_CONTAINER_BYTES);
        if payload.len() as u64 <= limit {
            let payload = zeroize::Zeroizing::new(payload);
            return crate::container::expand(&path, commit_oid.as_deref(), &payload);
        }
    }
    let unit = classify_plain_blob(path, commit_oid, payload, max_size_bytes);
    // `binary.*` alone would not say that the inside was never read.
    let unread = match &unit {
        ScanUnit::BinaryArtifact { location, .. } if container => Some(ScanUnit::Skipped {
            location: location.clone(),
            reason: "limit_size".to_string(),
        }),
        _ => None,
    };
    std::iter::once(unit).chain(unread).collect()
}

/// One unit for a blob, without looking inside it.
pub(crate) fn classify_plain_blob(
    path: PathBuf,
    commit_oid: Option<String>,
    payload: Vec<u8>,
    max_size_bytes: Option<u64>,
) -> ScanUnit {
    let size = payload.len() as u64;
    let head = &payload[..payload.len().min(8192)];

    if let Some(kind) = detect_dangerous_binary(&path, head) {
        return ScanUnit::BinaryArtifact {
            location: Location {
                path,
                line: None,
                column: None,
                commit_oid,
                is_binary: true,
                container: None,
            },
            detected_kind: kind,
            size_bytes: size,
        };
    }

    if let Some(max_bytes) = max_size_bytes
        && size > max_bytes
    {
        return ScanUnit::Skipped {
            location: Location {
                path,
                line: None,
                column: None,
                commit_oid,
                is_binary: false,
                container: None,
            },
            reason: "too_large".to_string(),
        };
    }

    if let Some(enc) = detect_utf16(head)
        && let Some(utf8) = decode_utf16_bytes(&payload, enc)
    {
        return ScanUnit::Text {
            location: Location {
                path,
                line: None,
                column: None,
                commit_oid,
                is_binary: false,
                container: None,
            },
            content: utf8,
            added_lines: None,
            csv_header: None,
        };
    }

    if is_probably_binary(head) {
        return ScanUnit::Skipped {
            location: Location {
                path,
                line: None,
                column: None,
                commit_oid,
                is_binary: true,
                container: None,
            },
            reason: "binary".to_string(),
        };
    }

    ScanUnit::Text {
        location: Location {
            path,
            line: None,
            column: None,
            commit_oid,
            is_binary: false,
            container: None,
        },
        content: payload,
        added_lines: None,
        csv_header: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sqlite_even_when_renamed_to_bin() {
        let mut buf = b"SQLite format 3\0".to_vec();
        buf.extend_from_slice(&[0u8; 32]);
        assert_eq!(
            detect_dangerous_binary(Path::new("data.bin"), &buf),
            Some(BinaryKind::SqliteDb)
        );
    }

    #[test]
    fn detects_pgdump_and_parquet() {
        assert_eq!(
            detect_dangerous_binary(Path::new("x.bin"), b"PGDMP\x01\x0e"),
            Some(BinaryKind::PgDump)
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("x.bin"), b"PAR1extra"),
            Some(BinaryKind::Parquet)
        );
    }

    #[test]
    fn p1_9_plain_text_bak_db_dump_files_are_not_blocked_as_binary() {
        assert_eq!(
            detect_dangerous_binary(Path::new("notes.bak"), b"hello\n"),
            None
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("notes.db"), b"plain text config\n"),
            None
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("notes.dump"), b"just a text log\n"),
            None
        );
    }

    #[test]
    fn detects_duckdb_header() {
        let mut buf = [0u8; 16];
        buf[8..12].copy_from_slice(b"DUCK");
        assert_eq!(
            detect_dangerous_binary(Path::new("analytics.bin"), &buf),
            Some(BinaryKind::DatabaseBackup)
        );
    }

    #[test]
    fn detects_crash_and_heap_dumps_without_flagging_elf_binaries() {
        assert_eq!(
            detect_dangerous_binary(Path::new("heap.hprof"), b"JAVA PROFILE 1.0.2\0rest"),
            Some(BinaryKind::DatabaseBackup)
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("crash.dmp"), b"MDMP\x93\xa7\x00\x00rest"),
            Some(BinaryKind::DatabaseBackup)
        );
        // 64-bit little-endian ELF core dump (e_type = 4)
        let mut elf_core = [0u8; 24];
        elf_core[0..4].copy_from_slice(b"\x7fELF");
        elf_core[4] = 2; // 64-bit
        elf_core[5] = 1; // little-endian
        elf_core[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
        assert_eq!(
            detect_dangerous_binary(Path::new("core.12345"), &elf_core),
            Some(BinaryKind::DatabaseBackup)
        );
        // Regular ELF executable (e_type = 2) must NOT be flagged as a dump
        let mut elf_exec = elf_core;
        elf_exec[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        assert_eq!(detect_dangerous_binary(Path::new("app"), &elf_exec), None);
    }

    #[test]
    fn detects_dev_db_cache_and_ml_dumps() {
        assert_eq!(
            detect_dangerous_binary(Path::new("dump.rdb"), b"REDIS0011\xff"),
            Some(BinaryKind::DatabaseBackup)
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("features.arrow"), b"ARROW1\0\0rest"),
            Some(BinaryKind::DatabaseBackup)
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("frame.feather"), b"FEA1\0\0\0\0"),
            Some(BinaryKind::DatabaseBackup)
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("weights.h5"), b"\x89HDF\r\n\x1a\nrest"),
            Some(BinaryKind::DatabaseBackup)
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("sample.pkl"), b"\x80\x04\x95\x05\x00"),
            Some(BinaryKind::DatabaseBackup)
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("00001.ldb"), b"\x00\x01leveldb\x00"),
            Some(BinaryKind::DatabaseBackup)
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("00002.sst"), b"\x00\x01rocksdb\x00"),
            Some(BinaryKind::DatabaseBackup)
        );
        for text in [
            b"FEA1: follow up".as_slice(),
            b"REDIS2024 notes",
            b"ORACLE database\n",
            b"ORCHESTRA\n",
        ] {
            assert_eq!(detect_dangerous_binary(Path::new("notes.txt"), text), None);
        }
        // Plain-text files with these extensions should not trigger binary detection.
        for name in ["notes.pkl", "notes.avro", "notes.orc"] {
            assert_eq!(
                detect_dangerous_binary(Path::new(name), b"plain text notes\n"),
                None
            );
        }
        assert_eq!(
            detect_dangerous_binary(Path::new("notes.orc"), b"ORC 12: note\n"),
            None
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("export.avro"), b"Obj\x01\x00\x00"),
            Some(BinaryKind::DatabaseBackup)
        );
        assert_eq!(
            detect_dangerous_binary(Path::new("export.orc"), b"ORC\x00\x01"),
            Some(BinaryKind::DatabaseBackup)
        );
    }
}
