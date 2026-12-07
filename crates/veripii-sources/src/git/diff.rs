//! `GitDiffSource`: a commit range, the net diff or the index.

use super::*;

pub struct GitDiffSource {
    pub(super) repo_path: PathBuf,
    pub(super) base_ref: String,
    pub(super) head_ref: String,
    pub(super) mode: GitDiffMode,
    pub(super) backend: std::sync::Arc<dyn GitBackend>,
    pub(super) extract_containers: bool,
    #[cfg(test)]
    pub(super) spawn_count: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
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

    pub(super) fn new_batch_reader(&self) -> BatchBlobReader {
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

pub(super) fn is_valid_git_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn is_nonzero_git_oid(s: &str) -> bool {
    is_valid_git_oid(s) && s.bytes().any(|b| b != b'0')
}

pub(super) fn parse_raw_z_path_oids(raw: &[u8]) -> PathOidMap {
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

pub(super) struct GitPerCommitIter {
    pub(super) repo_path: PathBuf,
    pub(super) backend: std::sync::Arc<dyn GitBackend>,
    pub(super) batch_reader: RefCell<BatchBlobReader>,
    pub(super) commits: std::vec::IntoIter<(String, Vec<u8>)>,
    pub(super) pending: std::collections::VecDeque<Result<ScanUnit, SourceError>>,
    pub(super) extract_containers: bool,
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
                let head_oid = self
                    .backend
                    .verify_commit(&self.repo_path, &self.head_ref)?;
                let (range, old_prefix) = if single_or_new {
                    const EMPTY_TREE_SHA1: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
                    const EMPTY_TREE_SHA256: &str =
                        "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321";
                    let empty_tree = if head_oid.len() == 64 {
                        EMPTY_TREE_SHA256
                    } else {
                        EMPTY_TREE_SHA1
                    };
                    (format!("{empty_tree}..{}", self.head_ref), None)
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

pub(super) fn patch_needs_metadata(patch: &[u8]) -> (bool, bool) {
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

pub(super) fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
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

pub(super) fn parse_nul_commit_log(raw: &[u8]) -> Vec<(String, Vec<u8>)> {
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
