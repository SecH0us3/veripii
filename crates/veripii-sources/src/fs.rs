use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use ignore::{Walk, WalkBuilder};
use veripii_core::{Location, ScanUnit, Source, SourceError};

use crate::binary::{
    Utf16Encoding, decode_utf16_bytes, detect_dangerous_binary, detect_utf16,
    extract_csv_header_if_applicable, is_probably_binary,
};
use crate::container::{MAX_CONTAINER_BYTES, expand, is_container, reads_as_text};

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

    fn scan_root(&self) -> Option<&Path> {
        Some(&self.root)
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
            active_utf16: None,
            active_text: None,
            max_file_size_bytes: self.max_file_size_bytes,
            extract_containers: self.extract_containers,
        }))
    }
}

struct ChunkedTextReader {
    path: PathBuf,
    reader: BufReader<File>,
    limit: usize,
    chunk_start_line: u32,
    current_line: u32,
    buf: Vec<u8>,
    line_buf: Vec<u8>,
    csv_header: Option<Vec<u8>>,
    eof: bool,
}

impl ChunkedTextReader {
    fn open(path: PathBuf, chunk_bytes: u64) -> Result<Self, SourceError> {
        let limit = (chunk_bytes as usize).max(1024);
        Ok(Self {
            reader: BufReader::new(File::open(&path)?),
            path,
            limit,
            chunk_start_line: 1,
            current_line: 1,
            buf: Vec::with_capacity(limit.min(1024 * 1024)),
            line_buf: Vec::new(),
            csv_header: None,
            eof: false,
        })
    }

    fn next_chunk(&mut self) -> Option<Result<ScanUnit, SourceError>> {
        if self.eof {
            return None;
        }
        loop {
            self.line_buf.clear();
            let bytes_read = match self.reader.read_until(b'\n', &mut self.line_buf) {
                Ok(n) => n,
                Err(e) => {
                    self.eof = true;
                    return Some(Err(e.into()));
                }
            };
            if bytes_read == 0 {
                self.eof = true;
                if self.buf.is_empty() {
                    return None;
                }
                return Some(Ok(ScanUnit::Text {
                    location: Location {
                        path: self.path.clone(),
                        line: Some(self.chunk_start_line),
                        column: None,
                        commit_oid: None,
                        is_binary: false,
                        container: None,
                    },
                    content: std::mem::take(&mut self.buf),
                    added_lines: None,
                    csv_header: self.csv_header.take(),
                }));
            }
            if self.current_line == 1 {
                self.csv_header = extract_csv_header_if_applicable(&self.path, &self.line_buf);
            }
            if !self.buf.is_empty() && self.buf.len() + self.line_buf.len() > self.limit {
                let unit = ScanUnit::Text {
                    location: Location {
                        path: self.path.clone(),
                        line: Some(self.chunk_start_line),
                        column: None,
                        commit_oid: None,
                        is_binary: false,
                        container: None,
                    },
                    content: std::mem::take(&mut self.buf),
                    added_lines: None,
                    csv_header: self.csv_header.clone(),
                };
                self.chunk_start_line = self.current_line;
                self.buf.extend_from_slice(&self.line_buf);
                self.current_line = self.current_line.saturating_add(1);
                return Some(Ok(unit));
            }
            self.buf.extend_from_slice(&self.line_buf);
            self.current_line = self.current_line.saturating_add(1);
        }
    }
}

struct ChunkedUtf16Reader {
    path: PathBuf,
    reader: BufReader<File>,
    enc: Utf16Encoding,
    limit: usize,
    chunk_start_line: u32,
    current_line: u32,
    buf: Vec<u8>,
    csv_header: Option<Vec<u8>>,
    eof: bool,
}

impl ChunkedUtf16Reader {
    fn open(path: PathBuf, enc: Utf16Encoding, chunk_bytes: u64) -> Result<Self, SourceError> {
        let mut reader = BufReader::new(File::open(&path)?);
        let bom = reader.fill_buf()?;
        if bom.starts_with(&[0xFF, 0xFE]) || bom.starts_with(&[0xFE, 0xFF]) {
            reader.consume(2);
        }
        let limit = (chunk_bytes as usize).max(1024);
        Ok(Self {
            path,
            reader,
            enc,
            limit,
            chunk_start_line: 1,
            current_line: 1,
            buf: Vec::with_capacity(limit.min(1024 * 1024)),
            csv_header: None,
            eof: false,
        })
    }

    fn read_u16(&mut self) -> Result<Option<u16>, SourceError> {
        let mut pair = [0u8; 2];
        let mut got = 0usize;
        while got < 2 {
            let n = self.reader.read(&mut pair[got..])?;
            if n == 0 {
                return Ok(None);
            }
            got += n;
        }
        Ok(Some(match self.enc {
            Utf16Encoding::Le => u16::from_le_bytes(pair),
            Utf16Encoding::Be => u16::from_be_bytes(pair),
        }))
    }

    /// Reads one complete UTF-16 line (up to `\n` or EOF), matching the
    /// whole-line semantics of the UTF-8 chunk reader.
    fn read_utf16_line(&mut self, out: &mut Vec<u8>) -> Result<usize, SourceError> {
        out.clear();
        let mut units = Vec::new();
        while let Some(unit) = self.read_u16()? {
            units.push(unit);
            if unit == b'\n' as u16 {
                break;
            }
        }
        if units.is_empty() {
            return Ok(0);
        }
        let mut buf = [0u8; 4];
        for ch in char::decode_utf16(units) {
            let ch = ch.unwrap_or(char::REPLACEMENT_CHARACTER);
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
        Ok(out.len())
    }

    fn next_chunk(&mut self) -> Option<Result<ScanUnit, SourceError>> {
        if self.eof {
            return None;
        }
        let mut line_buf = Vec::new();
        loop {
            let bytes_read = match self.read_utf16_line(&mut line_buf) {
                Ok(n) => n,
                Err(e) => {
                    self.eof = true;
                    return Some(Err(e));
                }
            };
            if bytes_read == 0 {
                self.eof = true;
                if self.buf.is_empty() {
                    return None;
                }
                return Some(Ok(ScanUnit::Text {
                    location: Location {
                        path: self.path.clone(),
                        line: Some(self.chunk_start_line),
                        column: None,
                        commit_oid: None,
                        is_binary: false,
                        container: None,
                    },
                    content: std::mem::take(&mut self.buf),
                    added_lines: None,
                    csv_header: self.csv_header.take(),
                }));
            }
            if self.current_line == 1 {
                self.csv_header = extract_csv_header_if_applicable(&self.path, &line_buf);
            }
            if !self.buf.is_empty() && self.buf.len() + line_buf.len() > self.limit {
                let unit = ScanUnit::Text {
                    location: Location {
                        path: self.path.clone(),
                        line: Some(self.chunk_start_line),
                        column: None,
                        commit_oid: None,
                        is_binary: false,
                        container: None,
                    },
                    content: std::mem::take(&mut self.buf),
                    added_lines: None,
                    csv_header: self.csv_header.clone(),
                };
                self.chunk_start_line = self.current_line;
                self.buf.extend_from_slice(&line_buf);
                self.current_line = self.current_line.saturating_add(1);
                return Some(Ok(unit));
            }
            self.buf.extend_from_slice(&line_buf);
            self.current_line = self.current_line.saturating_add(1);
        }
    }
}

enum PathReadOutcome {
    Units(Vec<ScanUnit>),
    Utf16Chunked(ChunkedUtf16Reader),
    TextChunked(ChunkedTextReader),
}

struct FsStreamIter {
    walker: Walk,
    pending: VecDeque<Result<ScanUnit, SourceError>>,
    active_utf16: Option<ChunkedUtf16Reader>,
    active_text: Option<ChunkedTextReader>,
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
            if let Some(chunker) = self.active_utf16.as_mut() {
                if let Some(item) = chunker.next_chunk() {
                    return Some(item);
                }
                self.active_utf16 = None;
            }
            if let Some(chunker) = self.active_text.as_mut() {
                if let Some(item) = chunker.next_chunk() {
                    return Some(item);
                }
                self.active_text = None;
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
                Ok(PathReadOutcome::Units(file_units)) => {
                    for u in file_units {
                        self.pending.push_back(Ok(u));
                    }
                }
                Ok(PathReadOutcome::Utf16Chunked(chunker)) => {
                    self.active_utf16 = Some(chunker);
                }
                Ok(PathReadOutcome::TextChunked(chunker)) => {
                    self.active_text = Some(chunker);
                }
                Err(e) => return Some(Err(e)),
            }
        }
    }
}

fn head_is_valid_utf16(head: &[u8], enc: Utf16Encoding) -> bool {
    let body = if head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]) {
        &head[2..]
    } else {
        head
    };
    let mut units: Vec<u16> = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| match enc {
            Utf16Encoding::Le => u16::from_le_bytes([c[0], c[1]]),
            Utf16Encoding::Be => u16::from_be_bytes([c[0], c[1]]),
        })
        .collect();
    // If the 8 KiB probe ended on the high half of a surrogate pair, drop it before checking.
    if units
        .last()
        .is_some_and(|&u| (0xD800..=0xDBFF).contains(&u))
    {
        units.pop();
    }
    String::from_utf16(&units).is_ok()
}

fn read_path_units(
    path: &Path,
    chunk_bytes: u64,
    extract_containers: bool,
) -> Result<PathReadOutcome, SourceError> {
    let meta = std::fs::metadata(path)?;
    let size = meta.len();

    let mut file = File::open(path)?;
    let mut head = [0u8; 8192];
    let n = file.read(&mut head)?;
    let head_slice = &head[..n];

    if extract_containers
        && is_container(path, head_slice)
        && (size <= MAX_CONTAINER_BYTES || !reads_as_text(path, head_slice))
    {
        if size <= MAX_CONTAINER_BYTES {
            let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(size as usize));
            bytes.extend_from_slice(head_slice);
            (&mut file)
                .take(MAX_CONTAINER_BYTES)
                .read_to_end(&mut bytes)?;
            return Ok(PathReadOutcome::Units(expand(path, None, &bytes)));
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
        return Ok(PathReadOutcome::Units(units));
    }

    if let Some(kind) = detect_dangerous_binary(path, head_slice) {
        return Ok(PathReadOutcome::Units(vec![ScanUnit::BinaryArtifact {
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
        }]));
    }

    if let Some(enc) = detect_utf16(head_slice)
        && head_is_valid_utf16(head_slice, enc)
    {
        if size <= chunk_bytes {
            let mut raw = Vec::with_capacity(size as usize);
            raw.extend_from_slice(head_slice);
            (&mut file)
                .take(chunk_bytes.saturating_sub(head_slice.len() as u64) + 1)
                .read_to_end(&mut raw)?;
            if raw.len() as u64 <= chunk_bytes
                && let Some(utf8) = decode_utf16_bytes(&raw, enc)
            {
                return Ok(PathReadOutcome::Units(vec![ScanUnit::Text {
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
                }]));
            }
        }
        drop(file);
        return Ok(PathReadOutcome::Utf16Chunked(ChunkedUtf16Reader::open(
            path.to_path_buf(),
            enc,
            chunk_bytes,
        )?));
    }

    if is_probably_binary(head_slice) {
        return Ok(PathReadOutcome::Units(vec![ScanUnit::Skipped {
            location: Location {
                path: path.to_path_buf(),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: true,
                container: None,
            },
            reason: "binary".to_string(),
        }]));
    }

    if size <= chunk_bytes {
        let mut content = Vec::with_capacity(size as usize);
        content.extend_from_slice(head_slice);
        file.read_to_end(&mut content)?;
        return Ok(PathReadOutcome::Units(vec![ScanUnit::Text {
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
        }]));
    }

    // Large text file: stream line-aligned chunks lazily so peak RAM stays bounded by `chunk_bytes`.
    drop(file);
    Ok(PathReadOutcome::TextChunked(ChunkedTextReader::open(
        path.to_path_buf(),
        chunk_bytes,
    )?))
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
            "map" | "ico" | "woff" | "woff2" | "ttf" | "otf" | "mp3"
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
            | ScanUnit::Correlation { location, .. }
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

    #[test]
    fn large_utf16_file_is_streamed_in_line_aligned_chunks() {
        let dir = tempdir().unwrap();
        let mut raw = vec![0xFF, 0xFE];
        for i in 1..=200 {
            let line = if i == 200 {
                "card=4532015112830366\n".to_string()
            } else {
                format!("line {i:03} padding padding padding padding\n")
            };
            for u in line.encode_utf16() {
                raw.extend_from_slice(&u.to_le_bytes());
            }
        }
        std::fs::write(dir.path().join("big_utf16.txt"), &raw).unwrap();

        let src = FsSource::new(dir.path(), Some(2048));
        let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
        let text_chunks: Vec<_> = units
            .iter()
            .filter_map(|u| match u {
                ScanUnit::Text {
                    location, content, ..
                } if location.path.ends_with("big_utf16.txt") => {
                    Some((location.line, String::from_utf8_lossy(content).into_owned()))
                }
                _ => None,
            })
            .collect();
        assert!(text_chunks.len() > 1, "expected multiple UTF-16 chunks");
        assert!(
            text_chunks
                .iter()
                .any(|(_, c)| c.contains("4532015112830366")),
            "PII at the end of a large UTF-16 file must be scanned"
        );
        assert!(
            !units.iter().any(|u| matches!(u, ScanUnit::Skipped { .. })),
            "large UTF-16 file must not be skipped as too_large"
        );
    }

    #[test]
    fn long_utf16_line_is_kept_whole_without_duplication_or_splitting() {
        let dir = tempdir().unwrap();
        let mut raw = vec![0xFF, 0xFE];
        // One line longer than 1024 bytes: a marker 50 chars before 1024 and a 3 KB
        // contiguous token crossing 1024 must stay intact and appear exactly once.
        let token = "B".repeat(3000);
        let line1 = format!(
            "{} early_marker {} {token}\n",
            "a".repeat(950),
            "c".repeat(30)
        );
        let full = format!("{line1}second-line-marker\n");
        for u in full.encode_utf16() {
            raw.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(dir.path().join("long_utf16.txt"), &raw).unwrap();

        let src = FsSource::new(dir.path(), Some(1024));
        let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
        let chunks: Vec<_> = units
            .iter()
            .filter_map(|u| match u {
                ScanUnit::Text {
                    location, content, ..
                } if location.path.ends_with("long_utf16.txt") => {
                    Some((location.line, String::from_utf8_lossy(content).into_owned()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(chunks.len(), 2, "expected line 1 chunk + line 2 chunk");
        assert_eq!(chunks[0].0, Some(1));
        assert_eq!(chunks[1].0, Some(2));
        let early_count: usize = chunks
            .iter()
            .map(|(_, c)| c.matches("early_marker").count())
            .sum();
        assert_eq!(
            early_count, 1,
            "marker near chunk limit must not be duplicated"
        );
        assert!(
            chunks[0].1.contains(&token),
            "3 KB contiguous token crossing chunk limit must not be split"
        );
        assert!(chunks[1].1.contains("second-line-marker"));
    }
}
