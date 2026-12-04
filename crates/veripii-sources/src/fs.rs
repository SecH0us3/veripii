use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use ignore::{Walk, WalkBuilder};
use veripii_core::{Location, ScanUnit, Source, SourceError};

use crate::binary::{
    decode_utf16_bytes, detect_dangerous_binary, detect_utf16, extract_csv_header_if_applicable,
    is_probably_binary,
};
use crate::container::{MAX_CONTAINER_BYTES, expand, is_container};

const DEFAULT_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

pub struct FsSource {
    root: PathBuf,
    max_file_size_bytes: u64,
    extract_containers: bool,
}

impl FsSource {
    pub fn new(root: impl Into<PathBuf>, max_file_size_bytes: Option<u64>) -> Self {
        Self {
            root: root.into(),
            max_file_size_bytes: max_file_size_bytes.unwrap_or(DEFAULT_MAX_FILE_BYTES),
            extract_containers: true,
        }
    }

    /// Whether archives and office files are opened (default: yes).
    pub fn extract_containers(mut self, on: bool) -> Self {
        self.extract_containers = on;
        self
    }
}

impl Source for FsSource {
    fn name(&self) -> &'static str {
        "fs"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        if !self.root.exists() {
            return Err(SourceError::Config(format!(
                "path does not exist: {}",
                self.root.display()
            )));
        }

        let root = self.root.clone();
        let walker = WalkBuilder::new(&self.root)
            .hidden(false)
            .follow_links(false)
            .require_git(false)
            .git_ignore(true)
            .git_global(true)
            .git_exclude(true)
            .filter_entry(move |entry| {
                let rel = entry.path().strip_prefix(&root).unwrap_or(entry.path());
                if rel.as_os_str().is_empty() {
                    return true;
                }
                !is_ignored_dir_or_file(rel)
            })
            .build();

        Ok(Box::new(FsStreamIter {
            walker,
            pending: VecDeque::new(),
            max_file_size_bytes: self.max_file_size_bytes,
            extract_containers: self.extract_containers,
        }))
    }
}

struct FsStreamIter {
    walker: Walk,
    pending: VecDeque<Result<ScanUnit, SourceError>>,
    max_file_size_bytes: u64,
    extract_containers: bool,
}

impl Iterator for FsStreamIter {
    type Item = Result<ScanUnit, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(item) = self.pending.pop_front() {
                return Some(item);
            }
            let entry_res = self.walker.next()?;
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => return Some(Err(SourceError::Config(e.to_string()))),
            };
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let path = entry.path().to_path_buf();
            match read_path_units(&path, self.max_file_size_bytes, self.extract_containers) {
                Ok(file_units) => {
                    for u in file_units {
                        self.pending.push_back(Ok(u));
                    }
                }
                Err(e) => return Some(Err(e)),
            }
        }
    }
}

fn read_path_units(
    path: &Path,
    chunk_bytes: u64,
    extract_containers: bool,
) -> Result<Vec<ScanUnit>, SourceError> {
    let meta = std::fs::metadata(path)?;
    let size = meta.len();

    let mut file = File::open(path)?;
    let mut head = [0u8; 8192];
    let n = file.read(&mut head)?;
    let head_slice = &head[..n];

    if extract_containers && is_container(path, head_slice) {
        if size <= MAX_CONTAINER_BYTES {
            let mut bytes = zeroize::Zeroizing::new(head_slice.to_vec());
            (&mut file)
                .take(MAX_CONTAINER_BYTES)
                .read_to_end(&mut bytes)?;
            return Ok(expand(path, None, &bytes));
        }
        let location = Location {
            path: path.to_path_buf(),
            line: None,
            column: None,
            commit_oid: None,
            is_binary: true,
            container: None,
        };
        let mut units = Vec::new();
        if let Some(kind) = detect_dangerous_binary(path, head_slice) {
            units.push(ScanUnit::BinaryArtifact {
                location: location.clone(),
                detected_kind: kind,
                size_bytes: size,
            });
        }
        units.push(ScanUnit::Skipped {
            location,
            reason: "limit_size".to_string(),
        });
        return Ok(units);
    }

    if let Some(kind) = detect_dangerous_binary(path, head_slice) {
        return Ok(vec![ScanUnit::BinaryArtifact {
            location: Location {
                path: path.to_path_buf(),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: true,
                container: None,
            },
            detected_kind: kind,
            size_bytes: size,
        }]);
    }

    if let Some(enc) = detect_utf16(head_slice) {
        let mut raw = Vec::with_capacity(size as usize);
        raw.extend_from_slice(head_slice);
        file.read_to_end(&mut raw)?;
        if let Some(utf8) = decode_utf16_bytes(&raw, enc) {
            return Ok(vec![ScanUnit::Text {
                location: Location {
                    path: path.to_path_buf(),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: utf8,
                added_lines: None,
                csv_header: None,
            }]);
        }
    }

    if is_probably_binary(head_slice) {
        return Ok(vec![ScanUnit::Skipped {
            location: Location {
                path: path.to_path_buf(),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: true,
                container: None,
            },
            reason: "binary".to_string(),
        }]);
    }

    if size <= chunk_bytes {
        let mut content = Vec::with_capacity(size as usize);
        content.extend_from_slice(head_slice);
        file.read_to_end(&mut content)?;
        return Ok(vec![ScanUnit::Text {
            location: Location {
                path: path.to_path_buf(),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content,
            added_lines: None,
            csv_header: None,
        }]);
    }

    // Large text file: stream line-aligned chunks from the beginning so line numbers stay exact
    drop(file);
    let mut reader = BufReader::new(File::open(path)?);
    let limit = (chunk_bytes as usize).max(1024);
    let mut out = Vec::new();
    let mut buf = Vec::with_capacity(limit);
    let mut chunk_start_line: u32 = 1;
    let mut current_line: u32 = 1;
    let mut line_buf = Vec::new();
    let mut csv_header: Option<Vec<u8>> = None;

    loop {
        line_buf.clear();
        let bytes_read = reader.read_until(b'\n', &mut line_buf)?;
        if bytes_read == 0 {
            break;
        }
        if current_line == 1 {
            csv_header = extract_csv_header_if_applicable(path, &line_buf);
        }
        if !buf.is_empty() && buf.len() + line_buf.len() > limit {
            out.push(ScanUnit::Text {
                location: Location {
                    path: path.to_path_buf(),
                    line: Some(chunk_start_line),
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: std::mem::take(&mut buf),
                added_lines: None,
                csv_header: csv_header.clone(),
            });
            chunk_start_line = current_line;
        }
        buf.extend_from_slice(&line_buf);
        current_line = current_line.saturating_add(1);
    }

    if !buf.is_empty() {
        out.push(ScanUnit::Text {
            location: Location {
                path: path.to_path_buf(),
                line: Some(chunk_start_line),
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: buf,
            added_lines: None,
            csv_header,
        });
    }

    Ok(out)
}

pub(crate) fn is_ignored_dir_or_file(path: &Path) -> bool {
    for comp in path.components() {
        if let std::path::Component::Normal(os) = comp
            && let Some(seg) = os.to_str()
            && matches!(
                seg,
                ".git" | "node_modules" | "vendor" | "target" | ".venv" | "__pycache__"
            )
        {
            return true;
        }
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if matches!(
        name,
        "Cargo.lock" | "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "poetry.lock"
    ) {
        return true;
    }
    let name_lower = name.to_ascii_lowercase();
    if name_lower.ends_with(".min.js") || name_lower.ends_with(".min.css") {
        return true;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "map"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "ico"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "mp4"
                | "mp3"
        ) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use veripii_core::BinaryKind;

    use super::*;

    #[test]
    fn fs_source_respects_gitignore_and_detects_binary_dump() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".gitignore"), "ignored.txt\n").unwrap();
        std::fs::write(dir.path().join("ignored.txt"), "4532015112830366").unwrap();
        std::fs::write(dir.path().join("clean.rs"), "fn main() {}\n").unwrap();

        let mut sqlite = b"SQLite format 3\0".to_vec();
        sqlite.extend_from_slice(&[0u8; 32]);
        std::fs::write(dir.path().join("users.bin"), sqlite).unwrap();

        let src = FsSource::new(dir.path(), None);
        let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();

        let has_sqlite = units.iter().any(|u| {
            matches!(
                u,
                ScanUnit::BinaryArtifact {
                    detected_kind: BinaryKind::SqliteDb,
                    ..
                }
            )
        });
        let has_ignored = units.iter().any(|u| match u {
            ScanUnit::Text { location, .. }
            | ScanUnit::GitMessage { location, .. }
            | ScanUnit::DiffLines { location, .. }
            | ScanUnit::BinaryArtifact { location, .. }
            | ScanUnit::Skipped { location, .. } => location.path.ends_with("ignored.txt"),
        });

        assert!(has_sqlite);
        assert!(!has_ignored);
        assert!(is_ignored_dir_or_file(Path::new(
            "bootstrap-reboot.css.map"
        )));
        assert!(is_ignored_dir_or_file(Path::new("app.min.js")));
        assert!(is_ignored_dir_or_file(Path::new("bundle.min.css")));
    }

    #[test]
    fn p1_1_decodes_utf16_le_and_be_and_reads_large_files_in_chunks() {
        let dir = tempdir().unwrap();

        // UTF-16LE with BOM
        let mut utf16_le = vec![0xFF, 0xFE];
        for u in "card=4532015112830366\n".encode_utf16() {
            utf16_le.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(dir.path().join("le.txt"), utf16_le).unwrap();

        // UTF-16BE with BOM
        let mut utf16_be = vec![0xFE, 0xFF];
        for u in "card=4532015112830366\n".encode_utf16() {
            utf16_be.extend_from_slice(&u.to_be_bytes());
        }
        std::fs::write(dir.path().join("be.txt"), utf16_be).unwrap();

        // Large file > max_bytes (use max_bytes = 512, file ~2KB)
        let mut large = String::new();
        for i in 1..=40 {
            large.push_str(&format!("line {i:03}: clean padding text here\n"));
        }
        large.push_str("line 041: card=4532015112830366\n");
        std::fs::write(dir.path().join("large.txt"), &large).unwrap();

        // Non-text binary file -> must emit ScanUnit::Skipped (not silent)
        let mut bin = vec![0x00, 0x01, 0x02, 0x03, 0x00, 0xFF, 0xFE, 0x00];
        bin.extend_from_slice(&[0u8; 64]);
        std::fs::write(dir.path().join("blob.bin"), bin).unwrap();

        let src = FsSource::new(dir.path(), Some(512));
        let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();

        let has_le = units.iter().any(|u| {
            matches!(u, ScanUnit::Text { location, content, .. }
                if location.path.ends_with("le.txt")
                && String::from_utf8_lossy(content).contains("4532015112830366"))
        });
        assert!(has_le, "UTF-16LE file must be decoded and scanned");

        let has_be = units.iter().any(|u| {
            matches!(u, ScanUnit::Text { location, content, .. }
                if location.path.ends_with("be.txt")
                && String::from_utf8_lossy(content).contains("4532015112830366"))
        });
        assert!(has_be, "UTF-16BE file must be decoded and scanned");

        let has_large = units.iter().any(|u| {
            matches!(u, ScanUnit::Text { location, content, .. }
                if location.path.ends_with("large.txt")
                && String::from_utf8_lossy(content).contains("4532015112830366"))
        });
        assert!(
            has_large,
            "large file > max_bytes must be chunked and scanned"
        );

        let has_skipped = units.iter().any(|u| {
            matches!(u, ScanUnit::Skipped { location, reason }
                if location.path.ends_with("blob.bin") && reason == "binary")
        });
        assert!(
            has_skipped,
            "non-text binary file must emit ScanUnit::Skipped"
        );
    }

    #[test]
    fn stage0_item2_scans_root_inside_target_but_skips_nested_target() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("target").join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("app.txt"), "card=4532015112830366\n").unwrap();

        let nested_target = proj.join("target");
        std::fs::create_dir_all(&nested_target).unwrap();
        std::fs::write(nested_target.join("a.txt"), "card=4532015112830366\n").unwrap();

        let src = FsSource::new(&proj, None);
        let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();

        let found_app = units.iter().any(
            |u| matches!(u, ScanUnit::Text { location, .. } if location.path.ends_with("app.txt")),
        );
        let found_nested = units.iter().any(
            |u| matches!(u, ScanUnit::Text { location, .. } if location.path.ends_with("a.txt")),
        );
        assert!(found_app, "must scan files when root is inside target/");
        assert!(!found_nested, "must still skip nested target/ inside root");
    }
}
