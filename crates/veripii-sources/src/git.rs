use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use veripii_core::{BinaryKind, GitDiffMode, Location, ScanUnit, Source, SourceError};

use crate::binary::{detect_dangerous_binary, is_probably_binary};
use crate::fs::is_ignored_dir_or_file;

pub trait GitBackend: Send + Sync {
    fn verify_commit(&self, repo: &Path, rev: &str) -> Result<String, SourceError>;
    fn merge_base(&self, repo: &Path, base: &str, head: &str) -> Result<String, SourceError>;
    fn log_patches(&self, repo: &Path, range: &str) -> Result<Vec<u8>, SourceError>;
    fn diff_patches(&self, repo: &Path, args: &[&str]) -> Result<Vec<u8>, SourceError>;
}

#[derive(Debug, Default)]
pub struct CliGitBackend;

impl CliGitBackend {
    fn run_git(&self, repo: &Path, args: &[&str]) -> Result<Vec<u8>, SourceError> {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(SourceError::Git(stderr));
        }
        Ok(out.stdout)
    }
}

impl GitBackend for CliGitBackend {
    fn verify_commit(&self, repo: &Path, rev: &str) -> Result<String, SourceError> {
        let target = format!("{rev}^{{commit}}");
        match self.run_git(repo, &["rev-parse", "--verify", &target]) {
            Ok(out) => Ok(String::from_utf8_lossy(&out).trim().to_string()),
            Err(SourceError::Git(msg)) => Err(SourceError::ShallowClone(format!(
                "base commit '{rev}' is not available locally ({msg})"
            ))),
            Err(e) => Err(e),
        }
    }

    fn merge_base(&self, repo: &Path, base: &str, head: &str) -> Result<String, SourceError> {
        let out = self.run_git(repo, &["merge-base", base, head])?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    fn log_patches(&self, repo: &Path, range: &str) -> Result<Vec<u8>, SourceError> {
        self.run_git(
            repo,
            &[
                "log",
                "--format=VERIPII_COMMIT:%H%n%BVERIPII_END_MSG",
                "-p",
                "-U0",
                "--no-ext-diff",
                range,
            ],
        )
    }

    fn diff_patches(&self, repo: &Path, args: &[&str]) -> Result<Vec<u8>, SourceError> {
        let mut full = vec!["diff", "-U0", "--no-ext-diff"];
        full.extend_from_slice(args);
        self.run_git(repo, &full)
    }
}

pub struct GitDiffSource {
    repo_path: PathBuf,
    base_ref: String,
    head_ref: String,
    mode: GitDiffMode,
    backend: Box<dyn GitBackend>,
}

impl GitDiffSource {
    pub fn new(
        repo_path: impl Into<PathBuf>,
        base_ref: impl Into<String>,
        head_ref: impl Into<String>,
        mode: GitDiffMode,
    ) -> Self {
        Self {
            repo_path: repo_path.into(),
            base_ref: base_ref.into(),
            head_ref: head_ref.into(),
            mode,
            backend: Box::new(CliGitBackend),
        }
    }
}

impl Source for GitDiffSource {
    fn name(&self) -> &'static str {
        match self.mode {
            GitDiffMode::PerCommit => "git-per-commit",
            GitDiffMode::NetDiff => "git-net-diff",
            GitDiffMode::Staged => "git-staged",
        }
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let units = match self.mode {
            GitDiffMode::PerCommit => {
                self.backend
                    .verify_commit(&self.repo_path, &self.base_ref)?;
                self.backend
                    .verify_commit(&self.repo_path, &self.head_ref)?;
                let range = format!("{}..{}", self.base_ref, self.head_ref);
                let raw = self.backend.log_patches(&self.repo_path, &range)?;
                parse_git_log_output(&raw)
            }
            GitDiffMode::NetDiff => {
                self.backend
                    .verify_commit(&self.repo_path, &self.base_ref)?;
                self.backend
                    .verify_commit(&self.repo_path, &self.head_ref)?;
                let mb =
                    self.backend
                        .merge_base(&self.repo_path, &self.base_ref, &self.head_ref)?;
                let range = format!("{mb}..{}", self.head_ref);
                let raw = self.backend.diff_patches(&self.repo_path, &[&range])?;
                parse_unified_diff(&raw, None)
            }
            GitDiffMode::Staged => {
                let raw = self.backend.diff_patches(&self.repo_path, &["--cached"])?;
                parse_unified_diff(&raw, None)
            }
        };

        Ok(Box::new(units.into_iter().map(Ok)))
    }
}

fn parse_git_log_output(raw: &[u8]) -> Vec<ScanUnit> {
    let text = String::from_utf8_lossy(raw);
    let mut units = Vec::new();

    for section in text.split("VERIPII_COMMIT:").skip(1) {
        let Some((oid_line, rest)) = section.split_once('\n') else {
            continue;
        };
        let oid = oid_line.trim().to_string();
        let (msg, diff_part) = rest.split_once("VERIPII_END_MSG").unwrap_or(("", rest));

        let msg_trimmed = msg.trim();
        if !msg_trimmed.is_empty() {
            units.push(ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("<commit-message>"),
                    line: None,
                    column: None,
                    commit_oid: Some(oid.clone()),
                    is_binary: false,
                },
                content: msg_trimmed.as_bytes().to_vec(),
                added_lines: None,
            });
        }

        units.extend(parse_unified_diff(diff_part.as_bytes(), Some(&oid)));
    }

    units
}

fn parse_unified_diff(raw: &[u8], commit_oid: Option<&str>) -> Vec<ScanUnit> {
    let text = String::from_utf8_lossy(raw);
    let mut units = Vec::new();
    let mut current_file: Option<PathBuf> = None;
    let mut current_line: u32 = 0;
    let mut file_lines: Vec<String> = Vec::new();
    let mut added_lines: Vec<u32> = Vec::new();

    let flush_file = |file: &mut Option<PathBuf>,
                      lines: &mut Vec<String>,
                      added: &mut Vec<u32>,
                      out: &mut Vec<ScanUnit>| {
        if let Some(path) = file.take()
            && !added.is_empty()
            && !is_ignored_dir_or_file(&path)
        {
            out.push(ScanUnit::Text {
                location: Location {
                    path,
                    line: None,
                    column: None,
                    commit_oid: commit_oid.map(String::from),
                    is_binary: false,
                },
                content: lines.join("\n").into_bytes(),
                added_lines: Some(std::mem::take(added)),
            });
        }
        lines.clear();
        added.clear();
    };

    for line in text.lines() {
        if line.starts_with("diff --git ") {
            flush_file(
                &mut current_file,
                &mut file_lines,
                &mut added_lines,
                &mut units,
            );
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ b/") {
            let p = PathBuf::from(rest.trim());
            current_file = Some(p);
            continue;
        }
        if line.starts_with("+++ /dev/null") {
            current_file = None;
            continue;
        }
        if line.starts_with("Binary files ") && line.ends_with(" differ") {
            if let Some(b_idx) = line.find(" and b/") {
                let path_part = &line[b_idx + " and b/".len()..line.len() - " differ".len()];
                let p = PathBuf::from(path_part);
                if let Some(kind) = detect_dangerous_binary(&p, &[]) {
                    units.push(ScanUnit::BinaryArtifact {
                        location: Location {
                            path: p,
                            line: None,
                            column: None,
                            commit_oid: commit_oid.map(String::from),
                            is_binary: true,
                        },
                        detected_kind: kind,
                        size_bytes: 0,
                    });
                } else if p.extension().is_some_and(|e| e == "sqlite" || e == "db") {
                    units.push(ScanUnit::BinaryArtifact {
                        location: Location {
                            path: p,
                            line: None,
                            column: None,
                            commit_oid: commit_oid.map(String::from),
                            is_binary: true,
                        },
                        detected_kind: BinaryKind::SqliteDb,
                        size_bytes: 0,
                    });
                }
            }
            continue;
        }
        if let Some(hunk) = line.strip_prefix("@@ ")
            && let Some(plus_idx) = hunk.find('+')
        {
            let after_plus = &hunk[plus_idx + 1..];
            let num_str = after_plus.split([',', ' ']).next().unwrap_or("1");
            current_line = num_str.parse::<u32>().unwrap_or(1);
            continue;
        }
        if let Some(added) = line.strip_prefix('+')
            && !line.starts_with("+++")
            && current_file.is_some()
        {
            while file_lines.len() + 1 < current_line as usize {
                file_lines.push(String::new());
            }
            file_lines.push(added.to_string());
            added_lines.push(current_line);
            current_line += 1;
        }
    }

    flush_file(
        &mut current_file,
        &mut file_lines,
        &mut added_lines,
        &mut units,
    );
    units
}

const DEFAULT_MAX_HISTORY_BLOB_BYTES: u64 = 10 * 1024 * 1024;

pub struct GitHistorySource {
    repo_path: PathBuf,
    max_file_size_bytes: u64,
}

impl GitHistorySource {
    pub fn new(repo_path: impl Into<PathBuf>, max_file_size_bytes: Option<u64>) -> Self {
        Self {
            repo_path: repo_path.into(),
            max_file_size_bytes: max_file_size_bytes.unwrap_or(DEFAULT_MAX_HISTORY_BLOB_BYTES),
        }
    }

    fn run_git(&self, args: &[&str]) -> Result<Vec<u8>, SourceError> {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo_path)
            .args(args)
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(SourceError::Git(stderr));
        }
        Ok(out.stdout)
    }

    fn read_blobs_batch(
        &self,
        oids: &[String],
        oid_to_path: &HashMap<String, PathBuf>,
    ) -> Result<Vec<ScanUnit>, SourceError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }

        let mut child = Command::new("git")
            .arg("-C")
            .arg(&self.repo_path)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            for oid in oids {
                writeln!(stdin, "{oid}")?;
            }
        }

        let out = child.wait_with_output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(SourceError::Git(stderr));
        }

        let data = &out.stdout;
        let mut pos = 0usize;
        let mut units = Vec::new();

        while pos < data.len() {
            let Some(nl_rel) = data[pos..].iter().position(|&b| b == b'\n') else {
                break;
            };
            let header = String::from_utf8_lossy(&data[pos..pos + nl_rel]);
            pos += nl_rel + 1;

            let parts: Vec<&str> = header.split_whitespace().collect();
            if parts.len() < 3 || parts[1] == "missing" {
                continue;
            }
            let oid = parts[0];
            let obj_type = parts[1];
            let size: usize = parts[2].parse().unwrap_or(0);

            if pos + size > data.len() {
                break;
            }
            let payload = &data[pos..pos + size];
            pos += size;
            if pos < data.len() && data[pos] == b'\n' {
                pos += 1;
            }

            if obj_type != "blob" {
                continue;
            }

            let path = oid_to_path
                .get(oid)
                .cloned()
                .unwrap_or_else(|| PathBuf::from(oid));
            let head = &payload[..payload.len().min(8192)];

            if let Some(kind) = detect_dangerous_binary(&path, head) {
                units.push(ScanUnit::BinaryArtifact {
                    location: Location {
                        path,
                        line: None,
                        column: None,
                        commit_oid: Some(oid.to_string()),
                        is_binary: true,
                    },
                    detected_kind: kind,
                    size_bytes: size as u64,
                });
                continue;
            }

            if (size as u64) > self.max_file_size_bytes || is_probably_binary(head) {
                continue;
            }

            units.push(ScanUnit::Text {
                location: Location {
                    path,
                    line: None,
                    column: None,
                    commit_oid: Some(oid.to_string()),
                    is_binary: false,
                },
                content: payload.to_vec(),
                added_lines: None,
            });
        }

        Ok(units)
    }
}

impl Source for GitHistorySource {
    fn name(&self) -> &'static str {
        "git-history"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let mut units = Vec::new();

        // 1. Сканируем commit messages всех коммитов
        let log_raw = self.run_git(&[
            "log",
            "--all",
            "--format=VERIPII_COMMIT:%H%n%BVERIPII_END_MSG",
        ])?;
        let log_text = String::from_utf8_lossy(&log_raw);
        for section in log_text.split("VERIPII_COMMIT:").skip(1) {
            let Some((oid_line, rest)) = section.split_once('\n') else {
                continue;
            };
            let oid = oid_line.trim().to_string();
            let (msg, _) = rest.split_once("VERIPII_END_MSG").unwrap_or((rest, ""));
            let msg_trimmed = msg.trim();
            if !msg_trimmed.is_empty() {
                units.push(ScanUnit::Text {
                    location: Location {
                        path: PathBuf::from("<commit-message>"),
                        line: None,
                        column: None,
                        commit_oid: Some(oid),
                        is_binary: false,
                    },
                    content: msg_trimmed.as_bytes().to_vec(),
                    added_lines: None,
                });
            }
        }

        // 2. Получаем уникальные объекты с путями (дедупликация по OID)
        let rev_raw = self.run_git(&["rev-list", "--all", "--objects"])?;
        let mut seen_oids = HashSet::new();
        let mut unique_oids = Vec::new();
        let mut oid_to_path = HashMap::new();

        for line in String::from_utf8_lossy(&rev_raw).lines() {
            let Some((oid, path_str)) = line.split_once(' ') else {
                continue;
            };
            let path = PathBuf::from(path_str.trim());
            if path_str.trim().is_empty() || is_ignored_dir_or_file(&path) {
                continue;
            }
            if seen_oids.insert(oid.to_string()) {
                oid_to_path.insert(oid.to_string(), path);
                unique_oids.push(oid.to_string());
            }
        }

        // 3. Читаем уникальные блобы батчем через git cat-file --batch
        units.extend(self.read_blobs_batch(&unique_oids, &oid_to_path)?);
        Ok(Box::new(units.into_iter().map(Ok)))
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn git(repo: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {:?} failed", args);
    }

    #[test]
    fn per_commit_catches_deleted_pii_in_intermediate_commit_while_net_diff_misses_it() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);

        std::fs::write(repo.join("app.txt"), "init\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "initial"]);

        // Commit 1: adds PII
        std::fs::write(repo.join("app.txt"), "card=4532015112830366\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "leak in commit 1"]);

        // Commit 2: removes PII
        std::fs::write(repo.join("app.txt"), "clean\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "remove leak"]);

        let per_commit = GitDiffSource::new(repo, "main~2", "HEAD", GitDiffMode::PerCommit);
        let units: Vec<ScanUnit> = per_commit.stream().unwrap().map(|r| r.unwrap()).collect();
        let found_in_history = units.iter().any(|u| match u {
            ScanUnit::Text { content, .. } => {
                String::from_utf8_lossy(content).contains("4532015112830366")
            }
            _ => false,
        });
        assert!(found_in_history);

        let net_diff = GitDiffSource::new(repo, "main~2", "HEAD", GitDiffMode::NetDiff);
        let net_units: Vec<ScanUnit> = net_diff.stream().unwrap().map(|r| r.unwrap()).collect();
        let found_in_net = net_units.iter().any(|u| match u {
            ScanUnit::Text { content, .. } => {
                String::from_utf8_lossy(content).contains("4532015112830366")
            }
            _ => false,
        });
        assert!(!found_in_net);
    }

    #[test]
    fn missing_base_commit_returns_shallow_clone_error() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);
        std::fs::write(repo.join("a.txt"), "hi\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "init"]);

        let src = GitDiffSource::new(
            repo,
            "0000000000000000000000000000000000000000",
            "HEAD",
            GitDiffMode::PerCommit,
        );
        let err = match src.stream() {
            Ok(_) => panic!("expected ShallowClone error"),
            Err(e) => e,
        };
        assert!(matches!(err, SourceError::ShallowClone(_)));
    }

    #[test]
    fn git_history_source_deduplicates_blobs_and_detects_old_pii_messages_and_sqlite() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);

        // Commit 1: PII в файле и в commit message
        std::fs::write(repo.join("same.txt"), "shared-content\n").unwrap();
        std::fs::write(repo.join("old_leak.txt"), "ssn=123-45-6780\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "msg leak card=4532015112830366"]);

        // Commit 2: удаляем old_leak.txt, добавляем sqlite дамп, same.txt не меняется (тот же OID)
        std::fs::remove_file(repo.join("old_leak.txt")).unwrap();
        let mut sqlite = b"SQLite format 3\0".to_vec();
        sqlite.extend_from_slice(&[0u8; 32]);
        std::fs::write(repo.join("dump.bin"), sqlite).unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "cleanup and dump"]);

        let src = GitHistorySource::new(repo, None);
        let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();

        let same_count = units
            .iter()
            .filter(|u| matches!(u, ScanUnit::Text { location, .. } if location.path == Path::new("same.txt")))
            .count();
        assert_eq!(same_count, 1, "identical blob OID must be deduplicated");

        let has_old_ssn = units.iter().any(|u| match u {
            ScanUnit::Text { content, .. } => {
                String::from_utf8_lossy(content).contains("123-45-6780")
            }
            _ => false,
        });
        assert!(has_old_ssn);

        let has_msg_pan = units.iter().any(|u| match u {
            ScanUnit::Text {
                location, content, ..
            } => {
                location.path == Path::new("<commit-message>")
                    && String::from_utf8_lossy(content).contains("4532015112830366")
            }
            _ => false,
        });
        assert!(has_msg_pan);

        let has_sqlite = units.iter().any(|u| {
            matches!(
                u,
                ScanUnit::BinaryArtifact {
                    detected_kind: BinaryKind::SqliteDb,
                    ..
                }
            )
        });
        assert!(has_sqlite);
    }
}
