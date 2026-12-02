use std::path::Path;

use veripii_core::BinaryKind;

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const PGDUMP_MAGIC: &[u8] = b"PGDMP";
const PARQUET_MAGIC: &[u8] = b"PAR1";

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
        ) && matches!(
            ext.as_deref(),
            Some("zip" | "tar" | "gz" | "tgz" | "7z" | "bak" | "dump")
        ) {
            return Some(BinaryKind::Archive);
        }
    }

    if !is_probably_binary(head) {
        return None;
    }

    match ext.as_deref() {
        Some("sqlite" | "sqlite3" | "db") => Some(BinaryKind::SqliteDb),
        Some("dump" | "dmp") => Some(BinaryKind::PgDump),
        Some("bak") => Some(BinaryKind::DatabaseBackup),
        Some("xlsx" | "xls") => Some(BinaryKind::Excel),
        Some("parquet") => Some(BinaryKind::Parquet),
        _ => None,
    }
}

pub fn is_probably_binary(head: &[u8]) -> bool {
    let sample = &head[..head.len().min(8192)];
    sample.contains(&0)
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
}
