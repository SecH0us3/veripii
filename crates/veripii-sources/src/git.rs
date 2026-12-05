use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread::JoinHandle;

use veripii_core::{GitDiffMode, Location, ScanUnit, Source, SourceError};

use crate::binary::{
    classify_in_memory_blob, decode_utf16_bytes, detect_dangerous_binary, detect_utf16,
    is_probably_binary,
};
use crate::container::is_container;
use crate::fs::is_ignored_dir_or_file;
use crate::push::PushUpdate;

const GIT_SAFE_CONFIG_ARGS: &[&str] = &[
    // `git replace` must never hide the content that is really committed or pushed.
    "--no-replace-objects",
    "-c",
    "log.showSignature=false",
    "-c",
    "core.quotePath=false",
    "-c",
    "color.ui=false",
    "-c",
    "diff.noprefix=false",
    "-c",
    "diff.mnemonicPrefix=false",
    "-c",
    "diff.relative=false",
];

pub type PathOidMap = HashMap<String, (Option<String>, Option<String>)>;

pub trait GitBackend: Send + Sync {
    fn verify_commit(&self, repo: &Path, rev: &str) -> Result<String, SourceError>;
    fn is_single_commit(&self, repo: &Path) -> Result<bool, SourceError>;
    fn merge_base(&self, repo: &Path, base: &str, head: &str) -> Result<String, SourceError>;
    fn log_commits(&self, repo: &Path, range: &str) -> Result<Vec<(String, Vec<u8>)>, SourceError>;
    fn show_commit_patch(&self, repo: &Path, oid: &str) -> Result<Vec<u8>, SourceError>;
    fn show_commit_binary_paths(
        &self,
        _repo: &Path,
        _oid: &str,
    ) -> Result<VecDeque<String>, SourceError> {
        Ok(VecDeque::new())
    }
    fn show_commit_path_oids(&self, _repo: &Path, _oid: &str) -> Result<PathOidMap, SourceError> {
        Ok(HashMap::new())
    }
    fn diff_patches(&self, repo: &Path, args: &[&str]) -> Result<Vec<u8>, SourceError>;
    fn diff_binary_paths(
        &self,
        _repo: &Path,
        _args: &[&str],
    ) -> Result<VecDeque<String>, SourceError> {
        Ok(VecDeque::new())
    }
    fn diff_path_oids(&self, _repo: &Path, _args: &[&str]) -> Result<PathOidMap, SourceError> {
        Ok(HashMap::new())
    }
    fn read_blob(&self, repo: &Path, rev_spec: &str) -> Result<Vec<u8>, SourceError>;
}

#[derive(Debug, Default)]
pub struct CliGitBackend {
    #[cfg(test)]
    spawn_count: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

impl CliGitBackend {
    fn run_git(&self, repo: &Path, args: &[&str]) -> Result<Vec<u8>, SourceError> {
        #[cfg(test)]
        if let Some(counter) = &self.spawn_count {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(GIT_SAFE_CONFIG_ARGS)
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

    fn is_single_commit(&self, repo: &Path) -> Result<bool, SourceError> {
        let out = self.run_git(repo, &["rev-list", "--count", "HEAD"])?;
        let count = String::from_utf8_lossy(&out)
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        Ok(count <= 1)
    }

    fn merge_base(&self, repo: &Path, base: &str, head: &str) -> Result<String, SourceError> {
        let out = self.run_git(repo, &["merge-base", base, head])?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    fn log_commits(&self, repo: &Path, range: &str) -> Result<Vec<(String, Vec<u8>)>, SourceError> {
        let raw = self.run_git(repo, &["log", "--format=%H%x00%B%x00", range])?;
        Ok(parse_nul_commit_log(&raw))
    }

    fn show_commit_patch(&self, repo: &Path, oid: &str) -> Result<Vec<u8>, SourceError> {
        self.run_git(
            repo,
            &[
                "show",
                "--format=",
                "--diff-merges=remerge",
                "-p",
                "-U1",
                "--no-ext-diff",
                "--no-color",
                "--no-renames",
                "--no-relative",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--no-textconv",
                oid,
            ],
        )
    }

    fn show_commit_binary_paths(
        &self,
        repo: &Path,
        oid: &str,
    ) -> Result<VecDeque<String>, SourceError> {
        let raw = self.run_git(
            repo,
            &[
                "show",
                "--format=",
                "--diff-merges=remerge",
                "--numstat",
                "-z",
                "--no-renames",
                "--no-relative",
                oid,
            ],
        )?;
        Ok(parse_numstat_z_binary_paths(&raw))
    }

    fn show_commit_path_oids(&self, repo: &Path, oid: &str) -> Result<PathOidMap, SourceError> {
        let raw = self.run_git(
            repo,
            &[
                "show",
                "--format=",
                "--diff-merges=remerge",
                "--raw",
                "-z",
                "--no-abbrev",
                "--no-renames",
                "--no-relative",
                oid,
            ],
        )?;
        Ok(parse_raw_z_path_oids(&raw))
    }

    fn diff_patches(&self, repo: &Path, args: &[&str]) -> Result<Vec<u8>, SourceError> {
        let mut full = vec![
            "diff",
            "-U1",
            "--no-ext-diff",
            "--no-color",
            "--no-renames",
            "--no-relative",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--no-textconv",
        ];
        full.extend_from_slice(args);
        self.run_git(repo, &full)
    }

    fn diff_binary_paths(
        &self,
        repo: &Path,
        args: &[&str],
    ) -> Result<VecDeque<String>, SourceError> {
        let mut full = vec!["diff", "--numstat", "-z", "--no-renames", "--no-relative"];
        full.extend_from_slice(args);
        let raw = self.run_git(repo, &full)?;
        Ok(parse_numstat_z_binary_paths(&raw))
    }

    fn diff_path_oids(&self, repo: &Path, args: &[&str]) -> Result<PathOidMap, SourceError> {
        let mut full = vec![
            "diff",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-renames",
            "--no-relative",
        ];
        full.extend_from_slice(args);
        let raw = self.run_git(repo, &full)?;
        Ok(parse_raw_z_path_oids(&raw))
    }

    fn read_blob(&self, repo: &Path, rev_spec: &str) -> Result<Vec<u8>, SourceError> {
        self.run_git(repo, &["cat-file", "-p", rev_spec])
    }
}

pub struct GitDiffSource {
    repo_path: PathBuf,
    base_ref: String,
    head_ref: String,
    mode: GitDiffMode,
    backend: std::sync::Arc<dyn GitBackend>,
    extract_containers: bool,
    #[cfg(test)]
    spawn_count: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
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
            backend: std::sync::Arc::new(CliGitBackend::default()),
            extract_containers: true,
            #[cfg(test)]
            spawn_count: None,
        }
    }

    /// Whether archives and office files are opened (default: yes).
    pub fn extract_containers(mut self, on: bool) -> Self {
        self.extract_containers = on;
        self
    }

    #[cfg(test)]
    pub(crate) fn new_with_spawn_counter(
        repo_path: impl Into<PathBuf>,
        base_ref: impl Into<String>,
        head_ref: impl Into<String>,
        mode: GitDiffMode,
        spawn_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        Self {
            repo_path: repo_path.into(),
            base_ref: base_ref.into(),
            head_ref: head_ref.into(),
            mode,
            backend: std::sync::Arc::new(CliGitBackend {
                spawn_count: Some(std::sync::Arc::clone(&spawn_count)),
            }),
            extract_containers: true,
            spawn_count: Some(spawn_count),
        }
    }

    fn new_batch_reader(&self) -> BatchBlobReader {
        #[cfg(test)]
        {
            BatchBlobReader::with_spawn_counter(&self.repo_path, self.spawn_count.clone())
        }
        #[cfg(not(test))]
        {
            BatchBlobReader::new(&self.repo_path)
        }
    }
}

fn is_valid_git_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_nonzero_git_oid(s: &str) -> bool {
    is_valid_git_oid(s) && s.bytes().any(|b| b != b'0')
}

fn parse_raw_z_path_oids(raw: &[u8]) -> PathOidMap {
    let mut map = HashMap::new();
    let mut parts = raw.split(|&b| b == 0);
    while let Some(meta_bytes) = parts.next() {
        if meta_bytes.is_empty() {
            continue;
        }
        let meta = String::from_utf8_lossy(meta_bytes);
        let meta = meta.trim_start_matches(['\r', '\n']);
        if !meta.starts_with(':') {
            continue;
        }
        let Some(path_bytes) = parts.next() else {
            break;
        };
        let path = String::from_utf8_lossy(path_bytes).into_owned();
        let fields: Vec<&str> = meta.split_whitespace().collect();
        // Normal --raw entry: ":<old_mode> <new_mode> <old_oid> <new_oid> <status>"
        // Combined --raw entry (if ever present): "::... <old_oids...> <new_oid> <status>"
        let (old_oid, new_oid) = if meta.starts_with("::") {
            let parent_count = fields[0].bytes().take_while(|&b| b == b':').count();
            if fields.len() >= parent_count * 2 + 2 {
                let first_old = fields[parent_count];
                let new = fields[parent_count * 2];
                (
                    is_nonzero_git_oid(first_old).then(|| first_old.to_string()),
                    is_nonzero_git_oid(new).then(|| new.to_string()),
                )
            } else {
                continue;
            }
        } else if fields.len() >= 5 {
            let old = fields[2];
            let new = fields[3];
            (
                is_nonzero_git_oid(old).then(|| old.to_string()),
                is_nonzero_git_oid(new).then(|| new.to_string()),
            )
        } else {
            continue;
        };
        map.insert(path, (old_oid, new_oid));
    }
    map
}

struct BatchBlobReader {
    repo_path: PathBuf,
    process: Option<(Child, ChildStdin, BufReader<ChildStdout>)>,
    #[cfg(test)]
    spawn_count: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

impl BatchBlobReader {
    fn new(repo_path: impl Into<PathBuf>) -> Self {
        Self {
            repo_path: repo_path.into(),
            process: None,
            #[cfg(test)]
            spawn_count: None,
        }
    }

    #[cfg(test)]
    fn with_spawn_counter(
        repo_path: impl Into<PathBuf>,
        spawn_count: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    ) -> Self {
        Self {
            repo_path: repo_path.into(),
            process: None,
            spawn_count,
        }
    }

    fn ensure_started(
        &mut self,
    ) -> Result<(&mut ChildStdin, &mut BufReader<ChildStdout>), SourceError> {
        if self.process.is_none() {
            #[cfg(test)]
            if let Some(counter) = &self.spawn_count {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let mut child = Command::new("git")
                .arg("-C")
                .arg(&self.repo_path)
                .args(GIT_SAFE_CONFIG_ARGS)
                .args(["cat-file", "--batch"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let stdin = child.stdin.take().ok_or_else(|| {
                SourceError::Git("failed to capture git cat-file stdin".to_string())
            })?;
            let stdout = child.stdout.take().ok_or_else(|| {
                SourceError::Git("failed to capture git cat-file stdout".to_string())
            })?;
            self.process = Some((child, stdin, BufReader::new(stdout)));
        }
        let (_, stdin, stdout) = self.process.as_mut().unwrap();
        Ok((stdin, stdout))
    }

    fn read_blob(&mut self, oid: &str) -> Result<Vec<u8>, SourceError> {
        if !is_valid_git_oid(oid) {
            return Err(SourceError::Git(format!("invalid git object id: '{oid}'")));
        }
        let (stdin, stdout) = self.ensure_started()?;
        writeln!(stdin, "{oid}")?;
        stdin.flush()?;

        let mut header = String::new();
        let n = stdout.read_line(&mut header)?;
        if n == 0 {
            return Err(SourceError::Git(format!(
                "git cat-file --batch closed unexpectedly for '{oid}'"
            )));
        }
        let trimmed = header.trim_end_matches(['\r', '\n']);
        if trimmed.ends_with(" missing") {
            return Err(SourceError::Git(format!("missing git object: {oid}")));
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 3 {
            return Err(SourceError::Git(format!(
                "unexpected git cat-file --batch header: {}",
                trimmed
            )));
        }
        if !parts[0].eq_ignore_ascii_case(oid) {
            return Err(SourceError::Git(format!(
                "git cat-file --batch oid mismatch: expected '{oid}', got '{}'",
                parts[0]
            )));
        }
        let size: usize = parts[2]
            .parse()
            .map_err(|_| SourceError::Git(format!("invalid object size in header: {}", trimmed)))?;
        let mut payload = vec![0u8; size];
        stdout.read_exact(&mut payload)?;
        let mut lf = [0u8; 1];
        if let Err(e) = stdout.read_exact(&mut lf)
            && e.kind() != std::io::ErrorKind::UnexpectedEof
        {
            return Err(SourceError::Io(e));
        }
        Ok(payload)
    }
}

impl Drop for BatchBlobReader {
    fn drop(&mut self) {
        if let Some((mut child, stdin, _stdout)) = self.process.take() {
            drop(stdin);
            let _ = child.wait();
        }
    }
}

struct GitPerCommitIter {
    repo_path: PathBuf,
    backend: std::sync::Arc<dyn GitBackend>,
    batch_reader: RefCell<BatchBlobReader>,
    commits: std::vec::IntoIter<(String, Vec<u8>)>,
    pending: std::collections::VecDeque<Result<ScanUnit, SourceError>>,
    extract_containers: bool,
}

impl Iterator for GitPerCommitIter {
    type Item = Result<ScanUnit, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(item) = self.pending.pop_front() {
                return Some(item);
            }
            let (oid, msg) = self.commits.next()?;
            let msg_trimmed = trim_ascii_whitespace(&msg);
            if !msg_trimmed.is_empty() {
                self.pending.push_back(Ok(ScanUnit::GitMessage {
                    location: Location {
                        path: PathBuf::from("<commit-message>"),
                        line: None,
                        column: None,
                        commit_oid: Some(oid.clone()),
                        is_binary: false,
                        container: None,
                    },
                    content: msg_trimmed.to_vec(),
                }));
            }
            match self.backend.show_commit_patch(&self.repo_path, &oid) {
                Ok(patch) => {
                    let (needs_binary, needs_csv) = patch_needs_metadata(&patch);
                    let mut bin_paths = if needs_binary {
                        match self.backend.show_commit_binary_paths(&self.repo_path, &oid) {
                            Ok(p) => Some(p),
                            Err(e) => {
                                self.pending.push_back(Err(e));
                                continue;
                            }
                        }
                    } else {
                        None
                    };
                    let path_oids = if needs_binary || needs_csv {
                        match self.backend.show_commit_path_oids(&self.repo_path, &oid) {
                            Ok(m) => Some(m),
                            Err(e) => {
                                self.pending.push_back(Err(e));
                                continue;
                            }
                        }
                    } else {
                        None
                    };
                    let old_prefix = format!("{oid}^:");
                    let prefix = format!("{oid}:");
                    match parse_unified_diff_with_bins(
                        &patch,
                        Some(&oid),
                        Some(&old_prefix),
                        &prefix,
                        bin_paths.as_mut(),
                        path_oids.as_ref(),
                        self.extract_containers,
                        &|spec| self.batch_reader.borrow_mut().read_blob(spec),
                    ) {
                        Ok(diff_units) => {
                            for u in diff_units {
                                self.pending.push_back(Ok(u));
                            }
                        }
                        Err(e) => self.pending.push_back(Err(e)),
                    }
                }
                Err(e) => self.pending.push_back(Err(e)),
            }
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
        match self.mode {
            GitDiffMode::PerCommit => {
                let single_or_new = self.base_ref.is_empty()
                    || (self.base_ref == "HEAD~1"
                        && self.backend.is_single_commit(&self.repo_path)?);
                self.backend
                    .verify_commit(&self.repo_path, &self.head_ref)?;
                let range = if single_or_new {
                    self.head_ref.clone()
                } else {
                    self.backend
                        .verify_commit(&self.repo_path, &self.base_ref)?;
                    format!("{}..{}", self.base_ref, self.head_ref)
                };
                let commits = self.backend.log_commits(&self.repo_path, &range)?;
                Ok(Box::new(GitPerCommitIter {
                    repo_path: self.repo_path.clone(),
                    backend: std::sync::Arc::clone(&self.backend),
                    batch_reader: RefCell::new(self.new_batch_reader()),
                    commits: commits.into_iter(),
                    pending: std::collections::VecDeque::new(),
                    extract_containers: self.extract_containers,
                }))
            }
            GitDiffMode::NetDiff => {
                let single_or_new = self.base_ref.is_empty()
                    || (self.base_ref == "HEAD~1"
                        && self.backend.is_single_commit(&self.repo_path)?);
                self.backend
                    .verify_commit(&self.repo_path, &self.head_ref)?;
                let (range, old_prefix) = if single_or_new {
                    const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
                    (format!("{EMPTY_TREE}..{}", self.head_ref), None)
                } else {
                    self.backend
                        .verify_commit(&self.repo_path, &self.base_ref)?;
                    let mb =
                        self.backend
                            .merge_base(&self.repo_path, &self.base_ref, &self.head_ref)?;
                    (format!("{mb}..{}", self.head_ref), Some(format!("{mb}:")))
                };
                let raw = self.backend.diff_patches(&self.repo_path, &[&range])?;
                let (needs_binary, needs_csv) = patch_needs_metadata(&raw);
                let mut bin_paths = if needs_binary {
                    Some(self.backend.diff_binary_paths(&self.repo_path, &[&range])?)
                } else {
                    None
                };
                let path_oids = if needs_binary || needs_csv {
                    Some(self.backend.diff_path_oids(&self.repo_path, &[&range])?)
                } else {
                    None
                };
                let prefix = format!("{}:", self.head_ref);
                let batch_reader = RefCell::new(self.new_batch_reader());
                let units = parse_unified_diff_with_bins(
                    &raw,
                    None,
                    old_prefix.as_deref(),
                    &prefix,
                    bin_paths.as_mut(),
                    path_oids.as_ref(),
                    self.extract_containers,
                    &|spec| batch_reader.borrow_mut().read_blob(spec),
                )?;
                Ok(Box::new(units.into_iter().map(Ok)))
            }
            GitDiffMode::Staged => {
                let raw = self.backend.diff_patches(&self.repo_path, &["--cached"])?;
                let (needs_binary, needs_csv) = patch_needs_metadata(&raw);
                let mut bin_paths = if needs_binary {
                    Some(
                        self.backend
                            .diff_binary_paths(&self.repo_path, &["--cached"])?,
                    )
                } else {
                    None
                };
                let path_oids = if needs_binary || needs_csv {
                    Some(
                        self.backend
                            .diff_path_oids(&self.repo_path, &["--cached"])?,
                    )
                } else {
                    None
                };
                let batch_reader = RefCell::new(self.new_batch_reader());
                let units = parse_unified_diff_with_bins(
                    &raw,
                    None,
                    Some("HEAD:"),
                    ":0:",
                    bin_paths.as_mut(),
                    path_oids.as_ref(),
                    self.extract_containers,
                    &|spec| batch_reader.borrow_mut().read_blob(spec),
                )?;
                Ok(Box::new(units.into_iter().map(Ok)))
            }
        }
    }
}

fn patch_needs_metadata(patch: &[u8]) -> (bool, bool) {
    let mut needs_binary = false;
    let mut needs_csv = false;
    for raw_line in patch.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.starts_with(b"Binary files ") && line.ends_with(b" differ") {
            needs_binary = true;
        } else if let Some(rest) = line.strip_prefix(b"+++ ")
            && let Ok(decoded) = unescape_git_path(rest)
            && let Some(rel) = decoded.strip_prefix("b/")
            && is_csv_or_tsv_path(Path::new(rel))
        {
            needs_csv = true;
        }
        if needs_binary && needs_csv {
            break;
        }
    }
    (needs_binary, needs_csv)
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

fn parse_nul_commit_log(raw: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut commits = Vec::new();
    let mut parts = raw.split(|&b| b == 0);
    while let Some(oid_bytes) = parts.next() {
        let oid = String::from_utf8_lossy(trim_ascii_whitespace(oid_bytes)).to_string();
        if oid.is_empty() {
            continue;
        }
        let msg = parts.next().unwrap_or(&[]).to_vec();
        commits.push((oid, msg));
    }
    commits
}

fn unescape_git_path(raw: &[u8]) -> Result<String, SourceError> {
    let trimmed = trim_ascii_whitespace(raw);
    if trimmed.len() >= 2 && trimmed.starts_with(b"\"") && trimmed.ends_with(b"\"") {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = Vec::with_capacity(inner.len());
        let mut i = 0;
        while i < inner.len() {
            if inner[i] == b'\\' && i + 1 < inner.len() {
                i += 1;
                match inner[i] {
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'a' => out.push(0x07),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'v' => out.push(0x0b),
                    c if (b'0'..=b'7').contains(&c) => {
                        let mut val = c - b'0';
                        for _ in 0..2 {
                            if i + 1 < inner.len() && (b'0'..=b'7').contains(&inner[i + 1]) {
                                i += 1;
                                val = val.wrapping_mul(8).wrapping_add(inner[i] - b'0');
                            } else {
                                break;
                            }
                        }
                        out.push(val);
                    }
                    other => out.push(other),
                }
            } else {
                out.push(inner[i]);
            }
            i += 1;
        }
        String::from_utf8(out)
            .map_err(|e| SourceError::Git(format!("non-UTF8 quoted git path: {e}")))
    } else {
        Ok(String::from_utf8_lossy(trimmed).into_owned())
    }
}

fn parse_hunk_header(line: &[u8]) -> Option<(u32, u32, u32)> {
    let hunk = line.strip_prefix(b"@@ ")?;
    let end_marker = hunk.windows(3).position(|w| w == b" @@")?;
    let header_body = std::str::from_utf8(&hunk[..end_marker]).ok()?;
    let mut parts = header_body.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;

    let old_count = match old_part.split_once(',') {
        Some((_, cnt)) => cnt.parse::<u32>().ok()?,
        None => 1,
    };
    let (new_start, new_count) = match new_part.split_once(',') {
        Some((st, cnt)) => (st.parse::<u32>().ok()?, cnt.parse::<u32>().ok()?),
        None => (new_part.parse::<u32>().ok()?, 1),
    };
    Some((old_count, new_start, new_count))
}

fn parse_numstat_z_binary_paths(raw: &[u8]) -> VecDeque<String> {
    let mut out = VecDeque::new();
    for entry in raw.split(|&b| b == 0) {
        if let Some(path_bytes) = entry.strip_prefix(b"-\t-\t") {
            let p = String::from_utf8_lossy(path_bytes).into_owned();
            if !p.is_empty() {
                out.push_back(p);
            }
        }
    }
    out
}

/// Units of a unified diff given as text, without the repository it came
/// from: the added lines of each file. Binary files are skipped as
/// `binary`, since a patch does not hold their contents.
pub fn units_from_patch(raw: &[u8]) -> Result<Vec<ScanUnit>, SourceError> {
    parse_unified_diff_with_bins(raw, None, None, "", None, None, false, &|_| {
        Err(SourceError::Config(
            "a patch holds no file contents".to_string(),
        ))
    })
}

#[cfg(test)]
fn parse_unified_diff(
    raw: &[u8],
    commit_oid: Option<&str>,
    old_blob_rev_prefix: Option<&str>,
    blob_rev_prefix: &str,
    read_blob: &dyn Fn(&str) -> Result<Vec<u8>, SourceError>,
) -> Result<Vec<ScanUnit>, SourceError> {
    parse_unified_diff_with_bins(
        raw,
        commit_oid,
        old_blob_rev_prefix,
        blob_rev_prefix,
        None,
        None,
        true,
        read_blob,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_unified_diff_with_bins(
    raw: &[u8],
    commit_oid: Option<&str>,
    old_blob_rev_prefix: Option<&str>,
    blob_rev_prefix: &str,
    mut binary_paths: Option<&mut VecDeque<String>>,
    path_oids: Option<&PathOidMap>,
    extract_containers: bool,
    read_blob: &dyn Fn(&str) -> Result<Vec<u8>, SourceError>,
) -> Result<Vec<ScanUnit>, SourceError> {
    let resolve_new_blob = |rel: &str| -> Result<Vec<u8>, SourceError> {
        if let Some(oids) = path_oids {
            let oid = oids
                .get(rel)
                .and_then(|(_, new_oid)| new_oid.as_deref())
                .ok_or_else(|| SourceError::Git(format!("missing blob oid for '{rel}'")))?;
            read_blob(oid)
        } else {
            read_blob(&format!("{blob_rev_prefix}{rel}"))
        }
    };
    let resolve_old_blob = |old_rel: &str| -> Option<Result<Vec<u8>, SourceError>> {
        if let Some(oids) = path_oids {
            let oid = oids
                .get(old_rel)
                .and_then(|(old_oid, _)| old_oid.as_deref())?;
            Some(read_blob(oid))
        } else {
            old_blob_rev_prefix.map(|prefix| read_blob(&format!("{prefix}{old_rel}")))
        }
    };

    let mut units = Vec::new();
    let mut current_file: Option<PathBuf> = None;
    let mut current_line: u32 = 0;
    let mut old_remaining: u32 = 0;
    let mut new_remaining: u32 = 0;
    let mut diff_lines: Vec<(u32, Vec<u8>, bool)> = Vec::new();
    let mut has_added = false;

    let flush_file = |file: &mut Option<PathBuf>,
                      lines: &mut Vec<(u32, Vec<u8>, bool)>,
                      has_add: &mut bool,
                      out: &mut Vec<ScanUnit>| {
        if let Some(path) = file.take()
            && *has_add
            && !is_ignored_dir_or_file(&path)
        {
            let needs_csv_header = is_csv_or_tsv_path(&path);
            let rel = path.to_string_lossy();
            if needs_csv_header
                && let Ok(full_blob) = resolve_new_blob(&rel)
                && !full_blob.is_empty()
                && !is_probably_binary(&full_blob[..full_blob.len().min(8192)])
                && added_lines_match_blob(lines, &full_blob)
            {
                let added_line_nos: Vec<u32> = lines
                    .iter()
                    .filter_map(|(no, _, is_added)| is_added.then_some(*no))
                    .collect();
                out.push(ScanUnit::Text {
                    location: Location {
                        path,
                        line: None,
                        column: None,
                        commit_oid: commit_oid.map(String::from),
                        is_binary: false,
                        container: None,
                    },
                    content: full_blob,
                    added_lines: Some(added_line_nos),
                    csv_header: None,
                });
            } else {
                out.push(ScanUnit::DiffLines {
                    location: Location {
                        path,
                        line: None,
                        column: None,
                        commit_oid: commit_oid.map(String::from),
                        is_binary: false,
                        container: None,
                    },
                    lines: std::mem::take(lines),
                });
            }
        }
        lines.clear();
        *has_add = false;
    };

    for raw_line in raw.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);

        if old_remaining > 0 || new_remaining > 0 {
            if let Some(added) = line.strip_prefix(b"+") {
                if current_file.is_some() {
                    diff_lines.push((current_line, added.to_vec(), true));
                    has_added = true;
                    current_line += 1;
                }
                new_remaining = new_remaining.saturating_sub(1);
                continue;
            }
            if line.starts_with(b"-") {
                old_remaining = old_remaining.saturating_sub(1);
                continue;
            }
            if let Some(ctx) = line.strip_prefix(b" ") {
                if current_file.is_some() {
                    diff_lines.push((current_line, ctx.to_vec(), false));
                    current_line += 1;
                }
                old_remaining = old_remaining.saturating_sub(1);
                new_remaining = new_remaining.saturating_sub(1);
                continue;
            }
            if line.starts_with(b"\\") {
                // "\ No newline at end of file" does not consume hunk lines
                continue;
            }
            // Unexpected header inside hunk: reset remaining counters and fall through
            old_remaining = 0;
            new_remaining = 0;
        }

        if line.starts_with(b"diff --git ") {
            flush_file(
                &mut current_file,
                &mut diff_lines,
                &mut has_added,
                &mut units,
            );
            continue;
        }
        if let Some(rest) = line.strip_prefix(b"+++ ") {
            let decoded = unescape_git_path(rest)?;
            if decoded == "/dev/null" {
                current_file = None;
            } else if let Some(rel) = decoded.strip_prefix("b/") {
                current_file = Some(PathBuf::from(rel));
            } else {
                return Err(SourceError::Git(format!(
                    "unrecognized diff destination path header: '+++ {decoded}'"
                )));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix(b"Binary files ")
            && let Some(without_suffix) = rest.strip_suffix(b" differ")
        {
            let is_deleted = without_suffix.ends_with(b" and /dev/null");
            let is_new = without_suffix.starts_with(b"/dev/null and ");

            let (old_rel_opt, rel) = if let Some(ref mut queue) = binary_paths {
                let Some(numstat_path) = queue.pop_front() else {
                    return Err(SourceError::Git(
                        "binary diff entry missing from numstat".to_string(),
                    ));
                };
                if !binary_header_matches_numstat_path(
                    without_suffix,
                    &numstat_path,
                    is_new,
                    is_deleted,
                )? {
                    return Err(SourceError::Git(format!(
                        "binary diff path mismatch with numstat for '{numstat_path}'"
                    )));
                }
                if is_deleted {
                    continue;
                }
                let old_opt = (!is_new).then(|| numstat_path.clone());
                (old_opt, numstat_path)
            } else if let Some(and_pos) = without_suffix.windows(5).rposition(|w| w == b" and ") {
                let src_raw = &without_suffix[..and_pos];
                let src_decoded = unescape_git_path(src_raw)?;
                let dst_raw = &without_suffix[and_pos + 5..];
                let decoded = unescape_git_path(dst_raw)?;
                if decoded == "/dev/null" {
                    continue;
                }
                let rel = decoded
                    .strip_prefix("b/")
                    .ok_or_else(|| {
                        SourceError::Git(format!(
                            "unrecognized binary diff destination path: '{decoded}'"
                        ))
                    })?
                    .to_string();
                let old_opt = if src_decoded == "/dev/null" {
                    None
                } else {
                    src_decoded.strip_prefix("a/").map(String::from)
                };
                (old_opt, rel)
            } else {
                continue;
            };

            let p = PathBuf::from(&rel);
            if is_ignored_dir_or_file(&p) {
                continue;
            }
            let blob = match resolve_new_blob(&rel) {
                Ok(blob) => blob,
                // A patch on its own has no file contents to read.
                Err(_) if path_oids.is_none() && blob_rev_prefix.is_empty() => {
                    units.push(ScanUnit::Skipped {
                        location: Location {
                            path: p,
                            line: None,
                            column: None,
                            commit_oid: commit_oid.map(String::from),
                            is_binary: true,
                            container: None,
                        },
                        reason: "binary".to_string(),
                    });
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut found = classify_in_memory_blob(
                p,
                commit_oid.map(String::from),
                blob,
                None,
                extract_containers,
            );
            // Only a plain text file can be narrowed to its added lines.
            if let [unit] = found.as_mut_slice()
                && let ScanUnit::Text {
                    content: new_bytes,
                    added_lines: added_out,
                    ..
                } = unit
                && let Some(old_rel) = old_rel_opt
                && let Some(Ok(old_blob)) = resolve_old_blob(&old_rel)
            {
                let old_head = &old_blob[..old_blob.len().min(8192)];
                let old_decoded = if let Some(enc) = detect_utf16(old_head) {
                    decode_utf16_bytes(&old_blob, enc)
                } else if !is_probably_binary(old_head) {
                    Some(old_blob)
                } else {
                    None
                };
                if let Some(old_bytes) = old_decoded {
                    *added_out = Some(compute_added_line_numbers(&old_bytes, new_bytes));
                }
            }
            units.append(&mut found);
            continue;
        }
        if let Some((old_cnt, new_start, new_cnt)) = parse_hunk_header(line) {
            old_remaining = old_cnt;
            new_remaining = new_cnt;
            current_line = new_start;
            continue;
        }
    }

    flush_file(
        &mut current_file,
        &mut diff_lines,
        &mut has_added,
        &mut units,
    );
    Ok(units)
}

fn is_csv_or_tsv_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .is_some_and(|ext| matches!(ext.as_str(), "csv" | "tsv"))
}

fn added_lines_match_blob(lines: &[(u32, Vec<u8>, bool)], full_blob: &[u8]) -> bool {
    let blob_lines: Vec<&[u8]> = full_blob
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .collect();
    for (line_no, patch_bytes, is_added) in lines {
        if !*is_added {
            continue;
        }
        let Some(idx) = line_no.checked_sub(1).map(|n| n as usize) else {
            return false;
        };
        let Some(&blob_line) = blob_lines.get(idx) else {
            return false;
        };
        let patch_trimmed = patch_bytes.strip_suffix(b"\r").unwrap_or(patch_bytes);
        if blob_line != patch_trimmed {
            return false;
        }
    }
    true
}

fn binary_header_matches_numstat_path(
    without_suffix: &[u8],
    numstat_path: &str,
    is_new: bool,
    is_deleted: bool,
) -> Result<bool, SourceError> {
    if is_deleted {
        let src_raw = without_suffix
            .strip_suffix(b" and /dev/null")
            .unwrap_or(without_suffix);
        let src = unescape_git_path(src_raw)?;
        return Ok(src == format!("a/{numstat_path}"));
    }
    if is_new {
        let dst_raw = without_suffix
            .strip_prefix(b"/dev/null and ")
            .unwrap_or(without_suffix);
        let dst = unescape_git_path(dst_raw)?;
        return Ok(dst == format!("b/{numstat_path}"));
    }
    let expected_plain = format!("a/{numstat_path} and b/{numstat_path}");
    if without_suffix == expected_plain.as_bytes() {
        return Ok(true);
    }
    if let Some(and_pos) = without_suffix.windows(5).rposition(|w| w == b" and ") {
        let src = unescape_git_path(&without_suffix[..and_pos])?;
        let dst = unescape_git_path(&without_suffix[and_pos + 5..])?;
        if src == format!("a/{numstat_path}") && dst == format!("b/{numstat_path}") {
            return Ok(true);
        }
    }
    Ok(false)
}

const DEFAULT_MAX_HISTORY_BLOB_BYTES: u64 = 10 * 1024 * 1024;

pub struct GitHistorySource {
    repo_path: PathBuf,
    max_file_size_bytes: u64,
    extract_containers: bool,
}

impl GitHistorySource {
    pub fn new(repo_path: impl Into<PathBuf>, max_file_size_bytes: Option<u64>) -> Self {
        Self {
            repo_path: repo_path.into(),
            max_file_size_bytes: max_file_size_bytes.unwrap_or(DEFAULT_MAX_HISTORY_BLOB_BYTES),
            extract_containers: true,
        }
    }

    /// Whether archives and office files are opened (default: yes).
    pub fn extract_containers(mut self, on: bool) -> Self {
        self.extract_containers = on;
        self
    }

    fn run_git(&self, args: &[&str]) -> Result<Vec<u8>, SourceError> {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo_path)
            .args(GIT_SAFE_CONFIG_ARGS)
            .args(args)
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(SourceError::Git(stderr));
        }
        Ok(out.stdout)
    }
}

struct GitCatFileIterator {
    pending_messages: std::vec::IntoIter<ScanUnit>,
    pending_units: VecDeque<ScanUnit>,
    child: Child,
    stdout: BufReader<ChildStdout>,
    writer_handle: Option<JoinHandle<Result<(), std::io::Error>>>,
    oid_to_paths: HashMap<String, Vec<PathBuf>>,
    max_file_size_bytes: u64,
    extract_containers: bool,
    finished: bool,
}

impl GitCatFileIterator {
    fn spawn(
        repo_path: &Path,
        message_units: Vec<ScanUnit>,
        unique_oids: Vec<String>,
        oid_to_paths: HashMap<String, Vec<PathBuf>>,
        max_file_size_bytes: u64,
        extract_containers: bool,
    ) -> Result<Self, SourceError> {
        let mut child = Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .args(GIT_SAFE_CONFIG_ARGS)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| SourceError::Git("failed to capture git cat-file stdin".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| SourceError::Git("failed to capture git cat-file stdout".to_string()))?;

        let writer_handle = std::thread::spawn(move || {
            for oid in unique_oids {
                writeln!(stdin, "{oid}")?;
            }
            stdin.flush()?;
            drop(stdin);
            Ok(())
        });

        Ok(Self {
            pending_messages: message_units.into_iter(),
            pending_units: VecDeque::new(),
            child,
            stdout: BufReader::new(stdout),
            writer_handle: Some(writer_handle),
            oid_to_paths,
            max_file_size_bytes,
            extract_containers,
            finished: false,
        })
    }

    fn finish_child(&mut self) -> Result<(), SourceError> {
        if let Some(handle) = self.writer_handle.take() {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(SourceError::Io(e)),
                Err(_) => {
                    return Err(SourceError::Git(
                        "git cat-file writer thread panicked".to_string(),
                    ));
                }
            }
        }
        let status = self.child.wait()?;
        if !status.success() {
            let mut err_buf = String::new();
            if let Some(mut stderr) = self.child.stderr.take() {
                let _ = stderr.read_to_string(&mut err_buf);
            }
            return Err(SourceError::Git(err_buf.trim().to_string()));
        }
        Ok(())
    }
}

impl Iterator for GitCatFileIterator {
    type Item = Result<ScanUnit, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(msg_unit) = self.pending_messages.next() {
            return Some(Ok(msg_unit));
        }
        if let Some(unit) = self.pending_units.pop_front() {
            return Some(Ok(unit));
        }
        if self.finished {
            return None;
        }

        loop {
            let mut header = String::new();
            match self.stdout.read_line(&mut header) {
                Ok(0) => {
                    self.finished = true;
                    if let Err(e) = self.finish_child() {
                        return Some(Err(e));
                    }
                    return None;
                }
                Ok(_) => {}
                Err(e) => {
                    self.finished = true;
                    return Some(Err(SourceError::Io(e)));
                }
            }

            let trimmed = header.trim_end_matches(['\r', '\n']);
            if trimmed.ends_with(" missing") {
                let missing_spec = trimmed.strip_suffix(" missing").unwrap_or(trimmed);
                self.finished = true;
                return Some(Err(SourceError::Git(format!(
                    "missing git object: {missing_spec}"
                ))));
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() < 3 {
                continue;
            }
            let oid = parts[0].to_string();
            let obj_type = parts[1];
            let size: usize = match parts[2].parse() {
                Ok(s) => s,
                Err(_) => continue,
            };

            let head_len = size.min(8192);
            let mut head = vec![0u8; head_len];
            if let Err(e) = self.stdout.read_exact(&mut head) {
                self.finished = true;
                return Some(Err(SourceError::Io(e)));
            }

            if obj_type != "blob" {
                if let Err(e) = drain_cat_file_rest(&mut self.stdout, size - head_len) {
                    self.finished = true;
                    return Some(Err(SourceError::Io(e)));
                }
                continue;
            }

            let mut paths = self
                .oid_to_paths
                .get(&oid)
                .cloned()
                .unwrap_or_else(|| vec![PathBuf::from(&oid)]);
            if paths.is_empty() {
                paths.push(PathBuf::from(&oid));
            }

            // An archive within the size limit is read in full and opened below.
            let open_it = self.extract_containers
                && (size as u64) <= self.max_file_size_bytes
                && paths.iter().any(|p| is_container(p, &head));
            if !open_it && let Some(kind) = detect_dangerous_binary(&paths[0], &head) {
                if let Err(e) = drain_cat_file_rest(&mut self.stdout, size - head_len) {
                    self.finished = true;
                    return Some(Err(SourceError::Io(e)));
                }
                for p in paths {
                    let unopened = self.extract_containers && is_container(&p, &head);
                    let location = Location {
                        path: p,
                        line: None,
                        column: None,
                        commit_oid: Some(oid.clone()),
                        is_binary: true,
                        container: None,
                    };
                    self.pending_units.push_back(ScanUnit::BinaryArtifact {
                        location: location.clone(),
                        detected_kind: kind,
                        size_bytes: size as u64,
                    });
                    // `binary.*` alone would not say that the inside was never read.
                    if unopened {
                        self.pending_units.push_back(ScanUnit::Skipped {
                            location,
                            reason: "limit_size".to_string(),
                        });
                    }
                }
                if let Some(u) = self.pending_units.pop_front() {
                    return Some(Ok(u));
                }
                continue;
            }

            if (size as u64) > self.max_file_size_bytes {
                if let Err(e) = drain_cat_file_rest(&mut self.stdout, size - head_len) {
                    self.finished = true;
                    return Some(Err(SourceError::Io(e)));
                }
                for p in paths {
                    self.pending_units.push_back(ScanUnit::Skipped {
                        location: Location {
                            path: p,
                            line: None,
                            column: None,
                            commit_oid: Some(oid.clone()),
                            is_binary: false,
                            container: None,
                        },
                        reason: "too_large".to_string(),
                    });
                }
                if let Some(u) = self.pending_units.pop_front() {
                    return Some(Ok(u));
                }
                continue;
            }

            let mut payload = Vec::with_capacity(size);
            payload.extend_from_slice(&head);
            if size > head_len {
                payload.resize(size, 0);
                if let Err(e) = self.stdout.read_exact(&mut payload[head_len..]) {
                    self.finished = true;
                    return Some(Err(SourceError::Io(e)));
                }
            }
            // Consume trailing LF emitted by `git cat-file --batch`
            let mut lf = [0u8; 1];
            if let Err(e) = self.stdout.read_exact(&mut lf)
                && e.kind() != std::io::ErrorKind::UnexpectedEof
            {
                self.finished = true;
                return Some(Err(SourceError::Io(e)));
            }

            let last_idx = paths.len() - 1;
            for (idx, p) in paths.into_iter().enumerate() {
                let blob_data = if idx == last_idx {
                    std::mem::take(&mut payload)
                } else {
                    payload.clone()
                };
                self.pending_units.extend(classify_in_memory_blob(
                    p,
                    Some(oid.clone()),
                    blob_data,
                    Some(self.max_file_size_bytes),
                    self.extract_containers,
                ));
            }
            if let Some(u) = self.pending_units.pop_front() {
                return Some(Ok(u));
            }
        }
    }
}

fn drain_cat_file_rest(
    stdout: &mut BufReader<ChildStdout>,
    mut remaining: usize,
) -> std::io::Result<()> {
    let mut scratch = [0u8; 8192];
    while remaining > 0 {
        let to_read = remaining.min(scratch.len());
        stdout.read_exact(&mut scratch[..to_read])?;
        remaining -= to_read;
    }
    let mut lf = [0u8; 1];
    if let Err(e) = stdout.read_exact(&mut lf)
        && e.kind() != std::io::ErrorKind::UnexpectedEof
    {
        return Err(e);
    }
    Ok(())
}

fn split_lines_no_cr(bytes: &[u8]) -> Vec<&[u8]> {
    bytes
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .collect()
}

fn compute_added_line_numbers(old: &[u8], new: &[u8]) -> Vec<u32> {
    let old_lines = split_lines_no_cr(old);
    let new_lines = split_lines_no_cr(new);

    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix + prefix < old_lines.len()
        && suffix + prefix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old_lines[prefix..old_lines.len() - suffix];
    let new_mid = &new_lines[prefix..new_lines.len() - suffix];
    let n = old_mid.len();
    let m = new_mid.len();
    if m == 0 {
        return Vec::new();
    }
    if n == 0 || n.saturating_mul(m) > 4_000_000 {
        return (prefix..prefix + m).map(|i| (i + 1) as u32).collect();
    }

    let mut dp = vec![0usize; (n + 1) * (m + 1)];
    let stride = m + 1;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * stride + j] = if old_mid[i] == new_mid[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let mut added = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if old_mid[i] == new_mid[j] {
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            i += 1;
        } else {
            added.push((prefix + j + 1) as u32);
            j += 1;
        }
    }
    while j < m {
        added.push((prefix + j + 1) as u32);
        j += 1;
    }
    added
}

fn parse_raw_tag_object(raw: &[u8]) -> (Option<String>, Option<String>, Option<String>, &[u8]) {
    let (headers_raw, body_raw) = if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else {
        (raw, &[][..])
    };

    let mut target_oid = None;
    let mut target_type = None;
    let mut tag_name = None;

    for raw_line in headers_raw.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if let Some(rest) = line.strip_prefix(b"object ") {
            target_oid = Some(String::from_utf8_lossy(trim_ascii_whitespace(rest)).to_string());
        } else if let Some(rest) = line.strip_prefix(b"type ") {
            target_type = Some(String::from_utf8_lossy(trim_ascii_whitespace(rest)).to_string());
        } else if let Some(rest) = line.strip_prefix(b"tag ") {
            tag_name = Some(String::from_utf8_lossy(trim_ascii_whitespace(rest)).to_string());
        }
    }

    (
        target_oid,
        target_type,
        tag_name,
        trim_ascii_whitespace(body_raw),
    )
}

/// What the receiving side already has, so it is not scanned again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushRemote {
    /// `pre-push`: remote-tracking refs of this remote only.
    Tracking(String),
    /// `pre-receive`: every ref in the server repository.
    AllRefs,
}

/// Commits and tag messages that a push would add to the receiving side.
pub struct GitPushSource {
    repo_path: PathBuf,
    updates: Vec<PushUpdate>,
    remote: PushRemote,
    extract_containers: bool,
}

impl GitPushSource {
    pub fn new(
        repo_path: impl Into<PathBuf>,
        updates: Vec<PushUpdate>,
        remote: PushRemote,
    ) -> Self {
        Self {
            repo_path: repo_path.into(),
            updates,
            remote,
            extract_containers: true,
        }
    }

    /// Whether archives and office files are opened (default: yes).
    pub fn extract_containers(mut self, on: bool) -> Self {
        self.extract_containers = on;
        self
    }

    /// Follows a chain of annotated tags down to a commit, collecting tag messages.
    fn peel_to_commit(
        &self,
        backend: &CliGitBackend,
        rev: &str,
        messages: &mut Vec<ScanUnit>,
        seen_tags: &mut HashSet<String>,
    ) -> Result<String, SourceError> {
        if rev.starts_with('-') {
            return Err(SourceError::Config(
                "invalid revision in hook input".to_string(),
            ));
        }
        let repo = &self.repo_path;
        let text = |raw: Vec<u8>| String::from_utf8_lossy(&raw).trim().to_string();
        let mut oid =
            text(backend.run_git(repo, &["rev-parse", "--verify", "--end-of-options", rev])?);
        loop {
            match text(backend.run_git(repo, &["cat-file", "-t", &oid])?).as_str() {
                "commit" => return Ok(oid),
                "tag" => {
                    let raw = backend.run_git(repo, &["cat-file", "tag", &oid])?;
                    let (target, _, name, body) = parse_raw_tag_object(&raw);
                    if !body.is_empty() && seen_tags.insert(oid.clone()) {
                        let name = name.unwrap_or_else(|| oid.clone());
                        messages.push(ScanUnit::GitMessage {
                            location: Location {
                                path: PathBuf::from(format!("<tag-message:{name}>")),
                                line: None,
                                column: None,
                                commit_oid: Some(oid.clone()),
                                is_binary: false,
                                container: None,
                            },
                            content: body.to_vec(),
                        });
                    }
                    oid = target.ok_or_else(|| {
                        SourceError::Git(format!("tag object {oid} has no target"))
                    })?;
                }
                other => {
                    return Err(SourceError::Git(format!(
                        "pushed ref points to a {other} object, which cannot be checked"
                    )));
                }
            }
        }
    }

    fn new_commits(
        &self,
        backend: &CliGitBackend,
        head: &str,
        old: Option<&str>,
    ) -> Result<Vec<(String, Vec<u8>)>, SourceError> {
        let mut args = vec![
            "log".to_string(),
            "--format=%H%x00%B%x00".to_string(),
            head.to_string(),
            "--not".to_string(),
        ];
        // The old value may be unknown locally; then more commits are scanned, never fewer.
        if let Some(old) = old
            && backend.verify_commit(&self.repo_path, old).is_ok()
        {
            args.push(old.to_string());
        }
        match &self.remote {
            PushRemote::AllRefs => args.push("--all".to_string()),
            // A glob in the name would widen the exclusion to other remotes.
            PushRemote::Tracking(name) if !name.is_empty() && !name.contains(['*', '?', '[']) => {
                args.push(format!("--remotes={name}"));
            }
            PushRemote::Tracking(_) => {}
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let raw = backend.run_git(&self.repo_path, &args)?;
        Ok(parse_nul_commit_log(&raw))
    }
}

impl Source for GitPushSource {
    fn name(&self) -> &'static str {
        match self.remote {
            PushRemote::Tracking(_) => "git-pre-push",
            PushRemote::AllRefs => "git-pre-receive",
        }
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let backend = CliGitBackend::default();
        let mut messages = Vec::new();
        let mut errors = Vec::new();
        let mut seen_tags = HashSet::new();
        let mut seen_commits = HashSet::new();
        let mut commits = Vec::new();
        // A broken ref is reported as a scan error and the other refs are still scanned.
        for update in &self.updates {
            let found = self
                .peel_to_commit(&backend, &update.new_rev, &mut messages, &mut seen_tags)
                .and_then(|head| self.new_commits(&backend, &head, update.old_oid.as_deref()));
            match found {
                Ok(list) => {
                    commits.extend(
                        list.into_iter()
                            .filter(|(oid, _)| seen_commits.insert(oid.clone())),
                    );
                }
                Err(e) => errors.push(Err(e)),
            }
        }
        let per_commit = GitPerCommitIter {
            repo_path: self.repo_path.clone(),
            backend: std::sync::Arc::new(CliGitBackend::default()),
            batch_reader: RefCell::new(BatchBlobReader::new(&self.repo_path)),
            commits: commits.into_iter(),
            pending: std::collections::VecDeque::new(),
            extract_containers: self.extract_containers,
        };
        Ok(Box::new(
            messages.into_iter().map(Ok).chain(per_commit).chain(errors),
        ))
    }
}

impl Source for GitHistorySource {
    fn name(&self) -> &'static str {
        "git-history"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        if let Ok(shallow_raw) = self.run_git(&["rev-parse", "--is-shallow-repository"])
            && String::from_utf8_lossy(&shallow_raw).trim() == "true"
        {
            eprintln!("WARNING: repository is a shallow clone; --all-history scan is incomplete");
        }
        let mut msg_units = Vec::new();

        // 1. Сканируем commit messages всех коммитов (разделитель NUL)
        let log_raw = self.run_git(&["log", "--all", "--format=%H%x00%B%x00"])?;
        for (oid, msg) in parse_nul_commit_log(&log_raw) {
            let msg_trimmed = trim_ascii_whitespace(&msg);
            if !msg_trimmed.is_empty() {
                msg_units.push(ScanUnit::GitMessage {
                    location: Location {
                        path: PathBuf::from("<commit-message>"),
                        line: None,
                        column: None,
                        commit_oid: Some(oid),
                        is_binary: false,
                        container: None,
                    },
                    content: msg_trimmed.to_vec(),
                });
            }
        }

        // 1б. Сканируем сообщения аннотированных тегов (включая вложенные теги)
        let tags_raw = self.run_git(&[
            "for-each-ref",
            "refs/tags",
            "--format=%(objecttype)%00%(objectname)%00%(refname:short)%00",
        ])?;
        let mut tag_queue: VecDeque<(String, String)> = VecDeque::new();
        let mut visited_tag_oids: HashSet<String> = HashSet::new();
        let mut parts = tags_raw.split(|&b| b == 0);
        while let Some(obj_type_bytes) = parts.next() {
            let obj_type = trim_ascii_whitespace(obj_type_bytes);
            let Some(oid_bytes) = parts.next() else {
                break;
            };
            let Some(name_bytes) = parts.next() else {
                break;
            };
            if obj_type != b"tag" {
                continue;
            }
            let tag_oid = String::from_utf8_lossy(trim_ascii_whitespace(oid_bytes)).to_string();
            let tag_name = String::from_utf8_lossy(trim_ascii_whitespace(name_bytes)).to_string();
            if visited_tag_oids.insert(tag_oid.clone()) {
                tag_queue.push_back((tag_oid, tag_name));
            }
        }

        while let Some((tag_oid, display_name)) = tag_queue.pop_front() {
            let raw_tag = self.run_git(&["cat-file", "tag", &tag_oid])?;
            let (target_oid, target_type, header_tag_name, body) = parse_raw_tag_object(&raw_tag);
            let name = header_tag_name.unwrap_or(display_name);
            if !body.is_empty() {
                msg_units.push(ScanUnit::GitMessage {
                    location: Location {
                        path: PathBuf::from(format!("<tag-message:{name}>")),
                        line: None,
                        column: None,
                        commit_oid: Some(tag_oid),
                        is_binary: false,
                        container: None,
                    },
                    content: body.to_vec(),
                });
            }
            if target_type.as_deref() == Some("tag")
                && let Some(next_oid) = target_oid
                && visited_tag_oids.insert(next_oid.clone())
            {
                tag_queue.push_back((next_oid.clone(), next_oid));
            }
        }

        // 2. Получаем уникальные объекты со всеми неигнорируемыми путями (дедупликация по OID)
        let mut seen_oids = HashSet::new();
        let mut unique_oids = Vec::new();
        let mut oid_to_paths: HashMap<String, Vec<PathBuf>> = HashMap::new();

        let raw_log = self.run_git(&[
            "log",
            "--all",
            "--root",
            "-m",
            "--raw",
            "--no-abbrev",
            "--no-renames",
            "--format=",
            "-z",
        ])?;
        let mut tokens = raw_log.split(|&b| b == 0).peekable();
        while let Some(tok) = tokens.next() {
            let meta = tok.strip_prefix(b"\n").unwrap_or(tok);
            let meta = meta.strip_prefix(b"\r").unwrap_or(meta);
            if !meta.starts_with(b":") {
                continue;
            }
            let Some(path_bytes) = tokens.next() else {
                break;
            };
            let meta_str = String::from_utf8_lossy(&meta[1..]);
            let cols: Vec<&str> = meta_str.split_whitespace().collect();
            if cols.len() < 5 {
                continue;
            }
            let new_mode = cols[1];
            let new_oid = cols[3];
            let status = cols[4];
            if status == "D" || new_mode == "160000" || new_oid.bytes().all(|b| b == b'0') {
                continue;
            }
            let path_str = String::from_utf8_lossy(path_bytes);
            let path = PathBuf::from(path_str.as_ref());
            if path_str.is_empty() || is_ignored_dir_or_file(&path) {
                continue;
            }
            let oid_owned = new_oid.to_string();
            let entry = oid_to_paths.entry(oid_owned.clone()).or_default();
            if !entry.contains(&path) {
                entry.push(path);
            }
            if seen_oids.insert(oid_owned.clone()) {
                unique_oids.push(oid_owned);
            }
        }

        // Дополняем объектами из rev-list --objects (например, блобы в тегах вне коммитов)
        let rev_raw = self.run_git(&["rev-list", "--all", "--objects"])?;
        for raw_line in rev_raw.split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            let Some(space_idx) = line.iter().position(|&b| b == b' ') else {
                continue;
            };
            let oid = String::from_utf8_lossy(&line[..space_idx]).to_string();
            let path_bytes = &line[space_idx + 1..];
            let path_str = unescape_git_path(path_bytes)?;
            let path = PathBuf::from(&path_str);
            if path_str.is_empty() || is_ignored_dir_or_file(&path) {
                continue;
            }
            if seen_oids.insert(oid.clone()) {
                oid_to_paths.entry(oid.clone()).or_default().push(path);
                unique_oids.push(oid);
            }
        }

        // 3. Потоковое чтение уникальных блобов через git cat-file --batch
        let iter = GitCatFileIterator::spawn(
            &self.repo_path,
            msg_units,
            unique_oids,
            oid_to_paths,
            self.max_file_size_bytes,
            self.extract_containers,
        )?;
        Ok(Box::new(iter))
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use veripii_core::BinaryKind;

    const GIT_NULL_CONFIG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

    fn test_git_cmd(repo: &Path) -> Command {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(repo)
            .env("GIT_CONFIG_GLOBAL", GIT_NULL_CONFIG)
            .env("GIT_CONFIG_NOSYSTEM", "1");
        cmd
    }

    fn git(repo: &Path, args: &[&str]) {
        let status = test_git_cmd(repo).args(args).status().unwrap();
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
        let found_in_history = units_contain(&units, "4532015112830366");
        assert!(found_in_history);

        let net_diff = GitDiffSource::new(repo, "main~2", "HEAD", GitDiffMode::NetDiff);
        let net_units: Vec<ScanUnit> = net_diff.stream().unwrap().map(|r| r.unwrap()).collect();
        let found_in_net = units_contain(&net_units, "4532015112830366");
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
            ScanUnit::GitMessage {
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

    fn init_repo(repo: &Path) {
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);
        std::fs::write(repo.join("init.txt"), "init\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "initial"]);
    }

    fn units_contain(units: &[ScanUnit], needle: &str) -> bool {
        units.iter().any(|u| match u {
            ScanUnit::Text { content, .. } => String::from_utf8_lossy(content).contains(needle),
            ScanUnit::DiffLines { lines, .. } => lines.iter().any(|(_, line, is_added)| {
                *is_added && String::from_utf8_lossy(line).contains(needle)
            }),
            _ => false,
        })
    }

    #[test]
    fn p0_1_git_config_options_and_non_ascii_filenames_do_not_break_scan() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        init_repo(repo);

        // Non-ASCII filename + diff.noprefix + diff.mnemonicPrefix + color.ui=always
        git(repo, &["config", "diff.noprefix", "true"]);
        git(repo, &["config", "diff.mnemonicPrefix", "true"]);
        git(repo, &["config", "color.ui", "always"]);

        std::fs::write(repo.join("файл.txt"), "card=4532015112830366\n").unwrap();
        git(repo, &["add", "файл.txt"]);

        let staged = GitDiffSource::new(repo, "HEAD", "HEAD", GitDiffMode::Staged);
        let staged_units: Vec<ScanUnit> = staged.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            units_contain(&staged_units, "4532015112830366"),
            "staged scan must catch PII in non-ASCII filename even with noprefix/mnemonicPrefix/color.ui"
        );

        git(repo, &["commit", "-m", "add non-ascii"]);
        let per_commit = GitDiffSource::new(repo, "main~1", "HEAD", GitDiffMode::PerCommit);
        let pc_units: Vec<ScanUnit> = per_commit.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            units_contain(&pc_units, "4532015112830366"),
            "per-commit scan must catch PII in non-ASCII filename"
        );
    }

    #[test]
    fn p0_1_unquoted_octal_quoted_path_and_unrecognized_header_error() {
        let decoded = unescape_git_path(br#""b/\321\204\320\260\320\271\320\273.txt""#).unwrap();
        assert_eq!(decoded, "b/файл.txt");

        let bad_diff = b"diff --git a/x b/x\n--- a/x\n+++ i/x\n@@ -0,0 +1,1 @@\n+hi\n";
        let err = match parse_unified_diff(bad_diff, None, None, ":", &|_| Ok(Vec::new())) {
            Err(e) => e,
            Ok(_) => panic!("expected SourceError::Git for unrecognized +++ header"),
        };
        assert!(matches!(err, SourceError::Git(_)));
    }

    #[test]
    fn p0_2_diff_content_and_commit_message_markers_do_not_break_parsing() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        init_repo(repo);

        let tricky =
            "++ 4532015112830366\n++ /dev/null\nVERIPII_COMMIT:deadbeef\ncard=4532015112830366\n";
        std::fs::write(repo.join("tricky.txt"), tricky).unwrap();
        git(repo, &["add", "tricky.txt"]);
        git(
            repo,
            &[
                "commit",
                "-m",
                "before VERIPII_END_MSG after 4532015112830366",
            ],
        );

        let per_commit = GitDiffSource::new(repo, "main~1", "HEAD", GitDiffMode::PerCommit);
        let units: Vec<ScanUnit> = per_commit.stream().unwrap().map(|r| r.unwrap()).collect();

        let file_unit = units
            .iter()
            .find(|u| matches!(u, ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. } if location.path == Path::new("tricky.txt")))
            .expect("tricky.txt must be scanned");
        let (joined, added_line_nos) = match file_unit {
            ScanUnit::Text {
                content,
                added_lines: Some(added),
                ..
            } => (String::from_utf8_lossy(content).into_owned(), added.clone()),
            ScanUnit::DiffLines { lines, .. } => (
                lines
                    .iter()
                    .map(|(_, l, _)| String::from_utf8_lossy(l).into_owned())
                    .collect::<Vec<_>>()
                    .join("\n"),
                lines
                    .iter()
                    .filter(|(_, _, is_added)| *is_added)
                    .map(|(n, _, _)| *n)
                    .collect(),
            ),
            _ => unreachable!(),
        };
        assert!(
            joined.contains("++ 4532015112830366"),
            "line starting with +++ in diff must be kept"
        );
        assert!(
            joined.contains("card=4532015112830366"),
            "lines after ++ /dev/null and VERIPII_COMMIT must be kept"
        );
        assert_eq!(added_line_nos, vec![1, 2, 3, 4]);

        let msg_unit = units
            .iter()
            .find(|u| matches!(u, ScanUnit::GitMessage { location, .. } if location.path == Path::new("<commit-message>")))
            .expect("commit message must be scanned");
        let ScanUnit::GitMessage {
            content: msg_bytes, ..
        } = msg_unit
        else {
            unreachable!();
        };
        assert!(
            String::from_utf8_lossy(msg_bytes).contains("4532015112830366"),
            "commit message containing VERIPII_END_MSG must not be truncated"
        );
    }

    #[test]
    fn p0_3_gitattributes_minus_diff_and_binary_magic_bytes_in_diff() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        init_repo(repo);

        std::fs::write(repo.join(".gitattributes"), "*.csv -diff\n").unwrap();
        std::fs::write(repo.join("data.csv"), "pan\n4532015112830366\n").unwrap();
        let mut sqlite = b"SQLite format 3\0".to_vec();
        sqlite.extend_from_slice(&[0u8; 32]);
        std::fs::write(repo.join("backup.dat"), sqlite).unwrap();
        git(repo, &["add", "."]);
        git(
            repo,
            &["commit", "-m", "add csv with -diff and sqlite as .dat"],
        );

        let per_commit = GitDiffSource::new(repo, "main~1", "HEAD", GitDiffMode::PerCommit);
        let units: Vec<ScanUnit> = per_commit.stream().unwrap().map(|r| r.unwrap()).collect();

        assert!(
            units_contain(&units, "4532015112830366"),
            "*.csv with -diff attribute must still be scanned"
        );
        let has_sqlite_dat = units.iter().any(|u| {
            matches!(
                u,
                ScanUnit::BinaryArtifact {
                    location,
                    detected_kind: BinaryKind::SqliteDb,
                    ..
                } if location.path == Path::new("backup.dat")
            )
        });
        assert!(
            has_sqlite_dat,
            "SQLite magic bytes in backup.dat must be detected in git diff"
        );
    }

    #[test]
    fn p0_4_evil_merge_commit_pii_is_detected() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        init_repo(repo);

        git(repo, &["checkout", "-b", "feature"]);
        std::fs::write(repo.join("feat.txt"), "feature clean\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "feature commit"]);

        git(repo, &["checkout", "main"]);
        std::fs::write(repo.join("main.txt"), "main clean\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "main commit"]);

        git(repo, &["merge", "--no-commit", "--no-ff", "feature"]);
        std::fs::write(repo.join("evil.txt"), "card=4532015112830366\n").unwrap();
        git(repo, &["add", "evil.txt"]);
        git(repo, &["commit", "-m", "evil merge"]);

        let per_commit = GitDiffSource::new(repo, "main~1", "HEAD", GitDiffMode::PerCommit);
        let units: Vec<ScanUnit> = per_commit.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            units_contain(&units, "4532015112830366"),
            "PII introduced directly in merge commit must be detected"
        );
    }

    #[test]
    fn p0_5_git_history_handles_5000_blobs_without_deadlock() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);

        let mut child = test_git_cmd(repo)
            .args(["fast-import", "--quiet"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            writeln!(stdin, "commit refs/heads/main").unwrap();
            writeln!(
                stdin,
                "committer Tester <test@example.com> 1700000000 +0000"
            )
            .unwrap();
            writeln!(stdin, "data 4\ninit").unwrap();
            for i in 0..5000usize {
                let body = format!("file-{i:05}\n");
                writeln!(stdin, "M 100644 inline dir/file_{i:05}.txt").unwrap();
                writeln!(stdin, "data {}\n{body}", body.len()).unwrap();
            }
            writeln!(stdin, "done").unwrap();
        }
        assert!(child.wait().unwrap().success());

        let repo_path = repo.to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let src = GitHistorySource::new(&repo_path, None);
            let count = src.stream().unwrap().filter_map(|r| r.ok()).count();
            let _ = tx.send(count);
        });

        let count = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("GitHistorySource::stream deadlocked or timed out on 5000 blobs");
        assert!(count >= 5000, "expected >= 5000 units, got {count}");
    }

    #[test]
    fn p1_11_single_commit_repo_and_vendor_dir_in_git() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);

        std::fs::create_dir_all(repo.join("vendor")).unwrap();
        std::fs::write(repo.join("vendor/lib.rs"), "card=4532015112830366\n").unwrap();
        std::fs::write(repo.join("app.rs"), "card=4532015112830366\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "only commit"]);

        let src = GitDiffSource::new(repo, "HEAD~1", "HEAD", GitDiffMode::PerCommit);
        let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            units.iter().any(|u| matches!(u, ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. } if location.path == Path::new("app.rs"))),
            "single-commit repo must scan root commit"
        );
        assert!(
            !units.iter().any(|u| matches!(u, ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. } if location.path == Path::new("vendor/lib.rs"))),
            "vendor/lib.rs must be ignored in git just like fs"
        );
    }

    #[test]
    fn p3_8_diff_at_high_line_number_does_not_pad_empty_lines() {
        let diff = b"diff --git a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n@@ -100000,1 +100000,2 @@\n context\n+card=4532015112830366\n";
        let units = parse_unified_diff(diff, None, None, "HEAD:", &|_| Ok(Vec::new())).unwrap();
        assert_eq!(units.len(), 1);
        match &units[0] {
            ScanUnit::DiffLines { lines, .. } => {
                assert!(
                    lines.len() <= 5,
                    "diff at line 100000 must not pad empty lines: got {} lines",
                    lines.len()
                );
                assert_eq!(lines.last().map(|(n, _, a)| (*n, *a)), Some((100001, true)));
            }
            _ => panic!("expected ScanUnit::DiffLines"),
        }
    }

    #[test]
    fn stage0_item3_git_decodes_utf16_and_emits_skipped_for_binary_and_large() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);

        let mut utf16_le = vec![0xFF, 0xFE];
        for u in "card=4532015112830366\n".encode_utf16() {
            utf16_le.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(repo.join("utf16.txt"), utf16_le).unwrap();
        std::fs::write(
            repo.join("blob.bin"),
            [0x00, 0x01, 0x02, 0x03, 0x00, 0xFF, 0xFE, 0x00, 0x11, 0x22],
        )
        .unwrap();
        std::fs::write(repo.join("big.txt"), "A".repeat(1024)).unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "utf16 and binary"]);

        // PerCommit mode
        let diff_src = GitDiffSource::new(repo, "HEAD~1", "HEAD", GitDiffMode::PerCommit);
        let diff_units: Vec<ScanUnit> = diff_src.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            diff_units.iter().any(|u| matches!(
                u,
                ScanUnit::Text { location, content, .. }
                    if location.path == Path::new("utf16.txt")
                        && String::from_utf8_lossy(content).contains("4532015112830366")
            )),
            "PerCommit must decode UTF-16LE file"
        );
        assert!(
            diff_units.iter().any(|u| matches!(
                u,
                ScanUnit::Skipped { location, reason }
                    if location.path == Path::new("blob.bin") && reason == "binary"
            )),
            "PerCommit must emit Skipped for binary file"
        );

        // History mode with small limit (512 bytes)
        let hist_src = GitHistorySource::new(repo, Some(512));
        let hist_units: Vec<ScanUnit> = hist_src.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            hist_units.iter().any(|u| matches!(
                u,
                ScanUnit::Text { location, content, .. }
                    if location.path == Path::new("utf16.txt")
                        && String::from_utf8_lossy(content).contains("4532015112830366")
            )),
            "all-history must decode UTF-16LE file"
        );
        assert!(
            hist_units.iter().any(|u| matches!(
                u,
                ScanUnit::Skipped { location, reason }
                    if location.path == Path::new("blob.bin") && reason == "binary"
            )),
            "all-history must emit Skipped for binary file"
        );
        assert!(
            hist_units.iter().any(|u| matches!(
                u,
                ScanUnit::Skipped { location, reason }
                    if location.path == Path::new("big.txt") && reason == "too_large"
            )),
            "all-history must emit Skipped(too_large) for oversized file"
        );
    }

    #[test]
    fn stage0_items_4_5_6_8_11_git_fixes() {
        // Item 11: brand-new repo with 0 commits, staged mode must not fail on missing HEAD
        let dir11 = tempdir().unwrap();
        let repo11 = dir11.path();
        git(repo11, &["init", "-b", "main"]);
        std::fs::write(repo11.join("staged.txt"), "card=4532015112830366\n").unwrap();
        git(repo11, &["add", "staged.txt"]);
        let staged_src = GitDiffSource::new(repo11, "HEAD~1", "HEAD", GitDiffMode::Staged);
        let staged_units: Vec<ScanUnit> =
            staged_src.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            staged_units.iter().any(|u| matches!(
                u,
                ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. } if location.path == Path::new("staged.txt")
            )),
            "staged mode on empty repo (no HEAD) must scan staged.txt"
        );

        // Item 4: git mv vendor/x.txt y.txt -> y.txt must be scanned with --no-renames
        let dir4 = tempdir().unwrap();
        let repo4 = dir4.path();
        git(repo4, &["init", "-b", "main"]);
        git(repo4, &["config", "user.email", "test@example.com"]);
        git(repo4, &["config", "user.name", "Tester"]);
        std::fs::create_dir_all(repo4.join("vendor")).unwrap();
        std::fs::write(repo4.join("vendor/x.txt"), "card=4532015112830366\n").unwrap();
        git(repo4, &["add", "."]);
        git(repo4, &["commit", "-m", "add vendor"]);
        git(repo4, &["mv", "vendor/x.txt", "y.txt"]);
        git(repo4, &["commit", "-m", "move from vendor"]);
        let diff4 = GitDiffSource::new(repo4, "HEAD~1", "HEAD", GitDiffMode::PerCommit);
        let units4: Vec<ScanUnit> = diff4.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            units4.iter().any(|u| match u {
                ScanUnit::Text {
                    location,
                    content,
                    added_lines: Some(added),
                    ..
                } => {
                    location.path == Path::new("y.txt")
                        && !added.is_empty()
                        && String::from_utf8_lossy(content).contains("4532015112830366")
                }
                ScanUnit::DiffLines { location, lines } => {
                    location.path == Path::new("y.txt")
                        && lines.iter().any(|(_, b, added)| {
                            *added && String::from_utf8_lossy(b).contains("4532015112830366")
                        })
                }
                _ => false,
            }),
            "moving file out of vendor/ must show added lines in y.txt"
        );

        // Item 5: identical blob in vendor/a.txt and a.txt -> --all-history must emit a.txt
        let dir5 = tempdir().unwrap();
        let repo5 = dir5.path();
        git(repo5, &["init", "-b", "main"]);
        git(repo5, &["config", "user.email", "test@example.com"]);
        git(repo5, &["config", "user.name", "Tester"]);
        std::fs::create_dir_all(repo5.join("vendor")).unwrap();
        std::fs::write(repo5.join("vendor/a.txt"), "card=4532015112830366\n").unwrap();
        std::fs::write(repo5.join("a.txt"), "card=4532015112830366\n").unwrap();
        git(repo5, &["add", "."]);
        git(repo5, &["commit", "-m", "dup blob"]);
        // Item 8: annotated tag message in --all-history
        git(
            repo5,
            &["tag", "-a", "v1.0", "-m", "tag card 4532015112830366"],
        );
        let hist5 = GitHistorySource::new(repo5, None);
        let units5: Vec<ScanUnit> = hist5.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            units5.iter().any(|u| matches!(
                u,
                ScanUnit::Text { location, .. } if location.path == Path::new("a.txt")
            )),
            "all-history must not hide a.txt when vendor/a.txt has the same blob OID"
        );
        assert!(
            units5.iter().any(|u| matches!(
                u,
                ScanUnit::GitMessage { location, content, .. }
                    if location.path.to_string_lossy().starts_with("<tag-message:")
                        && String::from_utf8_lossy(content).contains("4532015112830366")
            )),
            "all-history must scan annotated tag messages"
        );

        // Item 6: diff.relative=true with --repo sub must still include files outside sub/
        let dir6 = tempdir().unwrap();
        let repo6 = dir6.path();
        git(repo6, &["init", "-b", "main"]);
        git(repo6, &["config", "user.email", "test@example.com"]);
        git(repo6, &["config", "user.name", "Tester"]);
        git(repo6, &["config", "diff.relative", "true"]);
        std::fs::create_dir_all(repo6.join("sub")).unwrap();
        std::fs::write(repo6.join("sub/keep.txt"), "ok\n").unwrap();
        git(repo6, &["add", "."]);
        git(repo6, &["commit", "-m", "init"]);
        std::fs::write(repo6.join("outside.txt"), "card=4532015112830366\n").unwrap();
        git(repo6, &["add", "."]);
        git(repo6, &["commit", "-m", "add outside"]);
        let diff6 = GitDiffSource::new(repo6.join("sub"), "HEAD~1", "HEAD", GitDiffMode::PerCommit);
        let units6: Vec<ScanUnit> = diff6.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            units6.iter().any(|u| matches!(
                u,
                ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. } if location.path == Path::new("outside.txt")
            )),
            "diff.relative=true with --repo sub must still scan outside.txt"
        );
    }

    #[test]
    fn stage0_review_items_3_and_4_tag_errors_and_nested_tags() {
        // Item 4: nested annotated tag (outer tag -> inner tag, inner ref deleted)
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);
        std::fs::write(repo.join("a.txt"), "ok\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "init"]);

        git(
            repo,
            &["tag", "-a", "v1-inner", "-m", "inner card 4532015112830366"],
        );
        let inner_oid = String::from_utf8(
            test_git_cmd(repo)
                .args(["rev-parse", "refs/tags/v1-inner"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        let inner_oid = inner_oid.trim();
        git(
            repo,
            &["tag", "-a", "v1-outer", inner_oid, "-m", "clean outer tag"],
        );
        git(repo, &["tag", "-d", "v1-inner"]);

        let hist = GitHistorySource::new(repo, None);
        let units: Vec<ScanUnit> = hist.stream().unwrap().map(|r| r.unwrap()).collect();
        assert!(
            units.iter().any(|u| match u {
                ScanUnit::GitMessage { content, .. } => {
                    String::from_utf8_lossy(content).contains("4532015112830366")
                }
                _ => false,
            }),
            "nested annotated tag message must be scanned even when inner ref is deleted"
        );

        // Item 3: broken tag ref must return Err rather than silently succeeding
        std::fs::write(
            repo.join(".git/refs/tags/broken"),
            "0000000000000000000000000000000000000000\n",
        )
        .unwrap();
        let err_res = GitHistorySource::new(repo, None).stream();
        assert!(
            err_res.is_err(),
            "corrupted tag ref must return an error, not silently succeed"
        );
    }

    #[test]
    fn stage0b_item15_cat_file_missing_returns_error() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);
        std::fs::write(repo.join("a.txt"), "hello\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "init"]);

        let iter = GitCatFileIterator::spawn(
            repo,
            Vec::new(),
            vec!["0000000000000000000000000000000000000000".to_string()],
            HashMap::new(),
            1024 * 1024,
            true,
        )
        .unwrap();
        let items: Vec<_> = iter.collect();
        assert!(
            items.iter().any(|r| r.is_err()),
            "missing object from cat-file --batch must yield Err"
        );
    }

    #[test]
    fn stage0b_r2_item6_1500_files_in_commit_is_fast() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);
        for i in 0..1500 {
            let sub = repo.join(format!("d{:02}", i / 100));
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(format!("f{i:04}.txt")), format!("line {i}\n")).unwrap();
        }
        for i in 0..5 {
            std::fs::write(
                repo.join(format!("table{i}.csv")),
                format!("id,note\n{i},clean\n"),
            )
            .unwrap();
        }
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "1500 files and 5 csvs"]);

        let spawn_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let src = GitDiffSource::new_with_spawn_counter(
            repo,
            "HEAD~1",
            "HEAD",
            GitDiffMode::PerCommit,
            std::sync::Arc::clone(&spawn_count),
        );
        let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
        let spawns = spawn_count.load(std::sync::atomic::Ordering::Relaxed);
        assert!(units.len() >= 1505);
        assert!(
            spawns <= 10,
            "expected O(1) git spawns (<= 10) for 1505 files, got {spawns}"
        );
    }

    #[test]
    fn stage0b_r3_batch_blob_reader_rejects_non_hex_and_handles_missing() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);
        std::fs::write(repo.join("a.txt"), "hello world\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "init"]);

        let oid_out = test_git_cmd(repo)
            .args(["rev-parse", "HEAD:a.txt"])
            .output()
            .unwrap();
        assert!(oid_out.status.success());
        let valid_oid = String::from_utf8_lossy(&oid_out.stdout).trim().to_string();

        let mut reader = BatchBlobReader::new(repo);
        // Non-hex / newline injection must fail before touching cat-file --batch
        assert!(reader.read_blob("HEAD:b\nHEAD:a.txt").is_err());
        // Valid-hex missing OID must return Err
        let missing_oid = "1".repeat(valid_oid.len());
        assert!(reader.read_blob(&missing_oid).is_err());
        // Subsequent valid OID must still read cleanly with no protocol shift
        let blob = reader.read_blob(&valid_oid).unwrap();
        assert_eq!(blob, b"hello world\n");
    }

    #[test]
    fn stage0b_r3_merge_commit_with_utf16_and_csv_uses_oid() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);

        std::fs::write(repo.join("base.txt"), "base\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "base"]);

        git(repo, &["checkout", "-b", "feat"]);
        let mut utf16 = vec![0xFFu8, 0xFE];
        for u in "secret=4532015112830366\n".encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(repo.join("u16.txt"), utf16).unwrap();
        std::fs::write(repo.join("data.csv"), "col1,col2\na,b\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "feat"]);

        git(repo, &["checkout", "main"]);
        std::fs::write(repo.join("main.txt"), "main\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "main"]);

        git(repo, &["merge", "--no-ff", "feat", "-m", "merge feat"]);

        let src = GitDiffSource::new(repo, "HEAD~1", "HEAD", GitDiffMode::PerCommit);
        let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
        let u16_unit = units.iter().find(|u| match u {
            ScanUnit::Text { location, .. } => location.path == Path::new("u16.txt"),
            _ => false,
        });
        assert!(
            u16_unit.is_some(),
            "merge commit must yield decoded u16.txt"
        );
    }

    #[test]
    fn stage1_commit1_100_plain_text_commits_spawns_one_git_per_commit() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-b", "main"]);
        git(repo, &["config", "user.email", "test@example.com"]);
        git(repo, &["config", "user.name", "Tester"]);

        std::fs::write(repo.join("f.txt"), "base\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", "base"]);

        let base_out = test_git_cmd(repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(base_out.status.success());
        let base_oid = String::from_utf8_lossy(&base_out.stdout).trim().to_string();

        for i in 0..100 {
            std::fs::write(repo.join("f.txt"), format!("line {i}\n")).unwrap();
            git(repo, &["add", "."]);
            git(repo, &["commit", "-m", &format!("commit {i}")]);
        }

        let spawn_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let src = GitDiffSource::new_with_spawn_counter(
            repo,
            base_oid,
            "HEAD",
            GitDiffMode::PerCommit,
            std::sync::Arc::clone(&spawn_count),
        );
        let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
        let spawns = spawn_count.load(std::sync::atomic::Ordering::Relaxed);
        assert!(units.len() >= 100);
        assert!(
            spawns <= 110,
            "expected ~1 git spawn per plain-text commit (<= 110 for 100 commits), got {spawns}"
        );
    }
}
