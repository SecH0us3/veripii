use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use veripii_core::{Location, ScanUnit, Source, SourceError};

use crate::binary::{detect_dangerous_binary, is_probably_binary};

const DEFAULT_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

pub struct FsSource {
    root: PathBuf,
    max_file_size_bytes: u64,
}

impl FsSource {
    pub fn new(root: impl Into<PathBuf>, max_file_size_bytes: Option<u64>) -> Self {
        Self {
            root: root.into(),
            max_file_size_bytes: max_file_size_bytes.unwrap_or(DEFAULT_MAX_FILE_BYTES),
        }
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

        let mut units = Vec::new();
        let walker = WalkBuilder::new(&self.root)
            .hidden(false)
            .follow_links(false)
            .require_git(false)
            .git_ignore(true)
            .git_global(true)
            .git_exclude(true)
            .filter_entry(|entry| !is_ignored_dir_or_file(entry.path()))
            .build();

        for entry_res in walker {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    units.push(Err(SourceError::Config(e.to_string())));
                    continue;
                }
            };
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let path = entry.path().to_path_buf();
            match read_path_unit(&path, self.max_file_size_bytes) {
                Ok(Some(unit)) => units.push(Ok(unit)),
                Ok(None) => {}
                Err(e) => units.push(Err(e)),
            }
        }

        Ok(Box::new(units.into_iter()))
    }
}

fn read_path_unit(path: &Path, max_bytes: u64) -> Result<Option<ScanUnit>, SourceError> {
    let meta = std::fs::metadata(path)?;
    let size = meta.len();

    let mut file = File::open(path)?;
    let mut head = [0u8; 8192];
    let n = file.read(&mut head)?;
    let head_slice = &head[..n];

    if let Some(kind) = detect_dangerous_binary(path, head_slice) {
        return Ok(Some(ScanUnit::BinaryArtifact {
            location: Location {
                path: path.to_path_buf(),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: true,
            },
            detected_kind: kind,
            size_bytes: size,
        }));
    }

    if size > max_bytes || is_probably_binary(head_slice) {
        return Ok(None);
    }

    let mut content = Vec::with_capacity(size as usize);
    content.extend_from_slice(head_slice);
    file.read_to_end(&mut content)?;

    Ok(Some(ScanUnit::Text {
        location: Location {
            path: path.to_path_buf(),
            line: None,
            column: None,
            commit_oid: None,
            is_binary: false,
        },
        content,
        added_lines: None,
    }))
}

pub(crate) fn is_ignored_dir_or_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if matches!(
        name,
        ".git" | "node_modules" | "vendor" | "target" | ".venv" | "__pycache__"
    ) {
        return true;
    }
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
            ScanUnit::Text { location, .. } => location.path.ends_with("ignored.txt"),
            ScanUnit::BinaryArtifact { location, .. } => location.path.ends_with("ignored.txt"),
        });

        assert!(has_sqlite);
        assert!(!has_ignored);
        assert!(is_ignored_dir_or_file(Path::new(
            "bootstrap-reboot.css.map"
        )));
        assert!(is_ignored_dir_or_file(Path::new("app.min.js")));
        assert!(is_ignored_dir_or_file(Path::new("bundle.min.css")));
    }
}
