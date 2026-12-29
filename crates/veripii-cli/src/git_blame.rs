//! Git leak attribution (`veripii scan git --blame` and `veripii audit --git-history`).
//!
//! Resolves each Git finding's `introducing_commit`, sanitized `author`/`date`,
//! `HEAD` presence (`in_head`, `history_only`, `staged`), and safe remediation
//! guidance using a single-pass `git ls-tree` + `git log --reverse --raw` index.

use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use veripii_core::{
    Finding, GitAttribution, GitDiffMode, GitPresence, ReportError, Reporter, ScanConfig,
    ScanEngine, ScanSummary, ScanUnit, SilentProgressSink, Source, SourceError, Verifier,
};
use veripii_sources::StdinSource;

pub(crate) const GIT_SAFE_CONFIG_ARGS: &[&str] = &[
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

pub(crate) fn remediation_for(presence: GitPresence) -> &'static str {
    match presence {
        GitPresence::InHead => {
            "Still present in HEAD: remove or redact the sensitive data (e.g. 'veripii redact --in-place'), rotate/revoke exposed values, and rewrite Git history with 'git filter-repo' before force-pushing."
        }
        GitPresence::HistoryOnly => {
            "Not in HEAD, but still reachable in Git history: purge from history with 'git filter-repo' (or BFG Repo-Cleaner), expire reflogs/force-push, and treat exposed values as compromised (rotate/revoke)."
        }
        GitPresence::Staged => {
            "Staged in the Git index (not yet committed): unstage with 'git restore --staged', remove or redact the sensitive data, and re-stage."
        }
    }
}

/// Strips ANSI/CSI escape sequences and all ASCII/Unicode control characters.
pub(crate) fn sanitize_git_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            } else {
                let _ = chars.next();
            }
            continue;
        }
        if c == '\u{009b}' {
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        if c.is_control() {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out.trim().to_string()
}

fn is_valid_git_rev(rev: &str) -> bool {
    if rev == "HEAD" {
        return true;
    }
    let len = rev.len();
    (4..=64).contains(&len) && rev.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_git_path(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let trimmed = s.strip_prefix("./").unwrap_or(&s);
    PathBuf::from(trimmed.replace('\\', "/"))
}

fn is_git_metadata_path(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|s| s.starts_with('<') && s.ends_with('>'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GitBlameMode {
    AllHistory,
    Commits,
    NetDiff,
    Staged,
}

impl GitBlameMode {
    pub(crate) fn from_diff_mode(all_history: bool, diff_mode: Option<GitDiffMode>) -> Self {
        if all_history {
            return Self::AllHistory;
        }
        match diff_mode.unwrap_or(GitDiffMode::PerCommit) {
            GitDiffMode::PerCommit => Self::Commits,
            GitDiffMode::NetDiff => Self::NetDiff,
            GitDiffMode::Staged => Self::Staged,
        }
    }
}

pub(crate) struct GitBlameResolver<'a> {
    repo: PathBuf,
    mode: GitBlameMode,
    extract_containers: bool,
    engine: &'a ScanEngine,
    verifier: &'a dyn Verifier,
    scan_cfg: ScanConfig,
    head_path_to_blob: HashMap<PathBuf, String>,
    commit_meta: HashMap<String, (String, String)>,
    blob_first_commit: HashMap<(PathBuf, String), String>,
    blob_any_first_commit: HashMap<String, String>,
    /// Cache of `(rule_id, fingerprint)` present in HEAD for each outer path.
    head_scan_cache: HashMap<PathBuf, HashSet<(String, String)>>,
    /// Cache of `(commit_oid, outer_path)` -> blob_oid.
    commit_blob_cache: HashMap<(String, PathBuf), Option<String>>,
    /// Cache of `(rev, outer_path, line)` -> introducing commit OID from `git blame`.
    blame_line_cache: HashMap<(String, PathBuf, u32), Option<String>>,
}

impl<'a> GitBlameResolver<'a> {
    pub(crate) fn new(
        repo: &Path,
        mode: GitBlameMode,
        extract_containers: bool,
        engine: &'a ScanEngine,
        verifier: &'a dyn Verifier,
        base_scan_cfg: &ScanConfig,
    ) -> Self {
        let mut scan_cfg = base_scan_cfg.clone();
        scan_cfg.baseline = None;
        scan_cfg.max_findings_per_file = 0;
        scan_cfg.unsafe_unredacted = false;

        let head_path_to_blob = read_head_tree(repo);
        let (commit_meta, blob_first_commit, blob_any_first_commit) =
            read_commit_history_index(repo);

        Self {
            repo: repo.to_path_buf(),
            mode,
            extract_containers,
            engine,
            verifier,
            scan_cfg,
            head_path_to_blob,
            commit_meta,
            blob_first_commit,
            blob_any_first_commit,
            head_scan_cache: HashMap::new(),
            commit_blob_cache: HashMap::new(),
            blame_line_cache: HashMap::new(),
        }
    }

    pub(crate) fn resolve(&mut self, finding: &Finding) -> GitAttribution {
        if finding.location.container.is_none() && is_git_metadata_path(&finding.location.path) {
            let introducing_commit = finding
                .location
                .commit_oid
                .as_deref()
                .filter(|c| is_valid_git_rev(c))
                .map(str::to_string);
            let (author, date) = self.meta_for_commit(introducing_commit.as_deref());
            return GitAttribution {
                presence: GitPresence::HistoryOnly,
                introducing_commit,
                author,
                date,
                remediation: remediation_for(GitPresence::HistoryOnly).to_string(),
            };
        }

        let outer_path = normalize_git_path(
            finding
                .location
                .container
                .as_deref()
                .unwrap_or(&finding.location.path),
        );

        let presence = self.determine_presence(finding, &outer_path);
        let introducing_commit = self.determine_introducing_commit(finding, &outer_path, presence);
        let (author, date) = self.meta_for_commit(introducing_commit.as_deref());

        GitAttribution {
            presence,
            introducing_commit,
            author,
            date,
            remediation: remediation_for(presence).to_string(),
        }
    }

    fn meta_for_commit(&self, commit_oid: Option<&str>) -> (Option<String>, Option<String>) {
        let Some(oid) = commit_oid else {
            return (None, None);
        };
        if let Some((author, date)) = self.commit_meta.get(oid) {
            return (
                (!author.is_empty()).then(|| author.clone()),
                (!date.is_empty()).then(|| date.clone()),
            );
        }
        (None, None)
    }

    fn determine_presence(&mut self, finding: &Finding, outer_path: &Path) -> GitPresence {
        if self.mode == GitBlameMode::Staged {
            if self.head_path_to_blob.contains_key(outer_path)
                && self.head_has_finding(
                    outer_path,
                    &finding.rule_id,
                    &finding.redacted.fingerprint,
                )
            {
                return GitPresence::InHead;
            }
            return GitPresence::Staged;
        }

        let Some(head_blob) = self.head_path_to_blob.get(outer_path).cloned() else {
            return GitPresence::HistoryOnly;
        };

        match self.mode {
            GitBlameMode::AllHistory => {
                if finding.location.commit_oid.as_deref() == Some(head_blob.as_str()) {
                    return GitPresence::InHead;
                }
            }
            GitBlameMode::Commits => {
                if let Some(ref commit_oid) = finding.location.commit_oid
                    && self.commit_path_blob(commit_oid, outer_path).as_deref()
                        == Some(head_blob.as_str())
                {
                    return GitPresence::InHead;
                }
            }
            GitBlameMode::NetDiff | GitBlameMode::Staged => {}
        }

        if self.head_has_finding(outer_path, &finding.rule_id, &finding.redacted.fingerprint) {
            GitPresence::InHead
        } else {
            GitPresence::HistoryOnly
        }
    }

    fn determine_introducing_commit(
        &mut self,
        finding: &Finding,
        outer_path: &Path,
        presence: GitPresence,
    ) -> Option<String> {
        if presence == GitPresence::Staged {
            return None;
        }

        match self.mode {
            GitBlameMode::AllHistory => {
                if presence == GitPresence::InHead
                    && let Some(line) = finding.location.line
                    && let Some(blamed) = self.git_blame_line("HEAD", outer_path, line)
                {
                    return Some(blamed);
                }
                let blob_oid = finding.location.commit_oid.as_deref();
                blob_oid.and_then(|b| {
                    self.blob_first_commit
                        .get(&(outer_path.to_path_buf(), b.to_string()))
                        .or_else(|| self.blob_any_first_commit.get(b))
                        .cloned()
                })
            }
            GitBlameMode::Commits => {
                let commit_oid = finding
                    .location
                    .commit_oid
                    .as_deref()
                    .filter(|c| is_valid_git_rev(c))
                    .map(str::to_string);
                if let (Some(rev), Some(line)) = (commit_oid.as_deref(), finding.location.line)
                    && let Some(blamed) = self.git_blame_line(rev, outer_path, line)
                {
                    return Some(blamed);
                }
                commit_oid
            }
            GitBlameMode::NetDiff | GitBlameMode::Staged => {
                if let Some(line) = finding.location.line
                    && self.head_path_to_blob.contains_key(outer_path)
                    && let Some(blamed) = self.git_blame_line("HEAD", outer_path, line)
                {
                    return Some(blamed);
                }
                self.head_path_to_blob
                    .get(outer_path)
                    .and_then(|b| {
                        self.blob_first_commit
                            .get(&(outer_path.to_path_buf(), b.clone()))
                            .or_else(|| self.blob_any_first_commit.get(b))
                    })
                    .cloned()
            }
        }
    }

    fn head_has_finding(&mut self, outer_path: &Path, rule_id: &str, fingerprint: &str) -> bool {
        if !self.head_scan_cache.contains_key(outer_path) {
            let scanned = self.scan_head_file(outer_path);
            self.head_scan_cache
                .insert(outer_path.to_path_buf(), scanned);
        }
        self.head_scan_cache
            .get(outer_path)
            .is_some_and(|set| set.contains(&(rule_id.to_string(), fingerprint.to_string())))
    }

    fn scan_head_file(&self, outer_path: &Path) -> HashSet<(String, String)> {
        let Some(blob_oid) = self.head_path_to_blob.get(outer_path) else {
            return HashSet::new();
        };
        if !is_valid_git_rev(blob_oid) {
            return HashSet::new();
        }
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(GIT_SAFE_CONFIG_ARGS)
            .args(["cat-file", "blob", blob_oid])
            .output();
        let Ok(out) = out else {
            return HashSet::new();
        };
        if !out.status.success() {
            return HashSet::new();
        }
        let Ok(units) = StdinSource::from_reader_with(
            out.stdout.as_slice(),
            outer_path.to_path_buf(),
            self.extract_containers,
        ) else {
            return HashSet::new();
        };
        let source = VecSource {
            units: std::sync::Mutex::new(units),
        };
        let mut collector = FingerprintCollectorReporter::default();
        let _ = self.engine.run(
            &source,
            self.verifier,
            &SilentProgressSink,
            &mut collector,
            &self.scan_cfg,
        );
        collector.seen
    }

    fn commit_path_blob(&mut self, commit_oid: &str, outer_path: &Path) -> Option<String> {
        let key = (commit_oid.to_string(), outer_path.to_path_buf());
        if let Some(cached) = self.commit_blob_cache.get(&key) {
            return cached.clone();
        }
        let blob = if is_valid_git_rev(commit_oid) {
            let path_str = outer_path.to_string_lossy();
            let out = Command::new("git")
                .arg("-C")
                .arg(&self.repo)
                .args(GIT_SAFE_CONFIG_ARGS)
                .args(["ls-tree", "-z", commit_oid, "--", &path_str])
                .output()
                .ok();
            out.and_then(|o| {
                if !o.status.success() {
                    return None;
                }
                parse_ls_tree_single(&o.stdout)
            })
        } else {
            None
        };
        self.commit_blob_cache.insert(key, blob.clone());
        blob
    }

    fn git_blame_line(&mut self, rev: &str, outer_path: &Path, line: u32) -> Option<String> {
        if line == 0 || !is_valid_git_rev(rev) {
            return None;
        }
        let key = (rev.to_string(), outer_path.to_path_buf(), line);
        if let Some(cached) = self.blame_line_cache.get(&key) {
            return cached.clone();
        }
        let range = format!("{line},{line}");
        let path_str = outer_path.to_string_lossy();
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(GIT_SAFE_CONFIG_ARGS)
            .args(["blame", "--porcelain", "-L", &range, rev, "--", &path_str])
            .output()
            .ok();
        let result = out.and_then(|o| {
            if !o.status.success() {
                return None;
            }
            let first_line = String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .unwrap_or_default()
                .to_string();
            let oid = first_line.split_whitespace().next().unwrap_or_default();
            if is_valid_git_rev(oid) && !oid.bytes().all(|b| b == b'0') {
                Some(oid.to_string())
            } else {
                None
            }
        });
        self.blame_line_cache.insert(key, result.clone());
        result
    }
}

fn parse_ls_tree_single(stdout: &[u8]) -> Option<String> {
    let record = stdout.split(|&b| b == 0).find(|r| !r.is_empty())?;
    let tab_pos = record.iter().position(|&b| b == b'\t')?;
    let meta = std::str::from_utf8(&record[..tab_pos]).ok()?;
    let oid = meta.split_whitespace().nth(2)?;
    is_valid_git_rev(oid).then(|| oid.to_string())
}

fn read_head_tree(repo: &Path) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args(["ls-tree", "-r", "--full-tree", "-z", "HEAD"])
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    for entry in out.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let Ok(meta) = std::str::from_utf8(&entry[..tab_pos]) else {
            continue;
        };
        let Some(oid) = meta.split_whitespace().nth(2) else {
            continue;
        };
        let path_str = String::from_utf8_lossy(&entry[tab_pos + 1..]);
        map.insert(
            normalize_git_path(Path::new(path_str.as_ref())),
            oid.to_string(),
        );
    }
    map
}

type CommitMetaMap = HashMap<String, (String, String)>;
type BlobPathCommitMap = HashMap<(PathBuf, String), String>;
type BlobCommitMap = HashMap<String, String>;

fn read_commit_history_index(repo: &Path) -> (CommitMetaMap, BlobPathCommitMap, BlobCommitMap) {
    let mut commit_meta = HashMap::new();
    let mut blob_first_commit = HashMap::new();
    let mut blob_any_first_commit = HashMap::new();

    let Ok(mut child) = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args([
            "log",
            "--all",
            "--reverse",
            "--raw",
            "--no-abbrev",
            "--no-renames",
            "-z",
            "--format=%x1e%H%x1f%an <%ae>%x1f%aI%x1f",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return (commit_meta, blob_first_commit, blob_any_first_commit);
    };

    let mut raw_bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let mut reader = BufReader::new(stdout);
        let _ = reader.read_to_end(&mut raw_bytes);
    }
    let Ok(status) = child.wait() else {
        return (commit_meta, blob_first_commit, blob_any_first_commit);
    };
    if !status.success() {
        return (commit_meta, blob_first_commit, blob_any_first_commit);
    }

    for record in raw_bytes.split(|&b| b == 0x1e) {
        if record.is_empty() {
            continue;
        }
        let mut parts = record.splitn(4, |&b| b == 0x1f);
        let Some(oid_bytes) = parts.next() else {
            continue;
        };
        let Some(author_bytes) = parts.next() else {
            continue;
        };
        let Some(date_bytes) = parts.next() else {
            continue;
        };
        let rest = parts.next().unwrap_or(&[]);

        let oid = String::from_utf8_lossy(oid_bytes).trim().to_string();
        if !is_valid_git_rev(&oid) {
            continue;
        }
        let author = sanitize_git_text(&String::from_utf8_lossy(author_bytes));
        let date = sanitize_git_text(&String::from_utf8_lossy(date_bytes));
        commit_meta.insert(oid.clone(), (author, date));

        let mut tokens = rest.split(|&b| b == 0);
        while let Some(tok) = tokens.next() {
            let trimmed = trim_leading_newlines(tok);
            if trimmed.is_empty() || !trimmed.starts_with(b":") {
                continue;
            }
            let Ok(header) = std::str::from_utf8(trimmed) else {
                continue;
            };
            let mut fields = header.split_whitespace();
            let _old_mode = fields.next();
            let _new_mode = fields.next();
            let _old_oid = fields.next();
            let Some(new_oid) = fields.next() else {
                continue;
            };
            let Some(status_flag) = fields.next() else {
                continue;
            };
            let Some(path_bytes) = tokens.next() else {
                break;
            };
            if status_flag.starts_with('D') || new_oid.bytes().all(|b| b == b'0') {
                continue;
            }
            let path = normalize_git_path(Path::new(String::from_utf8_lossy(path_bytes).as_ref()));
            blob_first_commit
                .entry((path, new_oid.to_string()))
                .or_insert_with(|| oid.clone());
            blob_any_first_commit
                .entry(new_oid.to_string())
                .or_insert_with(|| oid.clone());
        }
    }

    (commit_meta, blob_first_commit, blob_any_first_commit)
}

fn trim_leading_newlines(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b'\n' || first == b'\r' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

struct VecSource {
    units: std::sync::Mutex<Vec<ScanUnit>>,
}

impl Source for VecSource {
    fn name(&self) -> &'static str {
        "git-head-blob"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let taken = self
            .units
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        Ok(Box::new(taken.into_iter().map(Ok)))
    }
}

#[derive(Default)]
struct FingerprintCollectorReporter {
    seen: HashSet<(String, String)>,
}

impl Reporter for FingerprintCollectorReporter {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        self.seen.insert((
            finding.rule_id.clone(),
            finding.redacted.fingerprint.clone(),
        ));
        Ok(())
    }

    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        Ok(())
    }
}

pub(crate) struct BlameEnrichingReporter<'a> {
    inner: Box<dyn Reporter + 'a>,
    resolver: GitBlameResolver<'a>,
}

impl<'a> BlameEnrichingReporter<'a> {
    pub(crate) fn new(inner: Box<dyn Reporter + 'a>, resolver: GitBlameResolver<'a>) -> Self {
        Self { inner, resolver }
    }
}

impl Reporter for BlameEnrichingReporter<'_> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        let mut enriched = finding.clone();
        enriched.git_attribution = Some(self.resolver.resolve(finding));
        self.inner.write_finding(&enriched)
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        self.inner.finish(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_git_text_strips_ansi_and_controls() {
        let dirty = "\x1b[31mEvil\x1b[0m\nAuthor\t<evil@example.com>\x07";
        assert_eq!(sanitize_git_text(dirty), "Evil Author <evil@example.com>");
    }

    #[test]
    fn remediation_hints_contain_no_raw_placeholders() {
        for presence in [
            GitPresence::InHead,
            GitPresence::HistoryOnly,
            GitPresence::Staged,
        ] {
            let msg = remediation_for(presence);
            assert!(!msg.is_empty());
            assert!(!msg.contains('\x1b'));
        }
    }
}
