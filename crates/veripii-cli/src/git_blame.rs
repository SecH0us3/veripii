//! Git leak attribution (`veripii scan git --blame` and `veripii audit --git-history`).
//!
//! Resolves each Git finding's `introducing_commit`, sanitized & PII-masked
//! `author`/`date`, target-head presence (`in_head`, `history_only`, `staged`),
//! and safe remediation guidance using a single-pass `git ls-tree` +
//! `git log --reverse --raw --diff-merges=separate` index plus per-file cached
//! `git blame --porcelain --no-textconv` (for text files) and earliest-blob
//! scanning (for container findings).

use std::collections::HashMap;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use veripii_core::{
    Finding, GitAttribution, GitDiffMode, GitPresence, ReportError, Reporter, ScanConfig,
    ScanEngine, ScanSummary, ScanUnit, SilentProgressSink, Source, SourceError, Verifier,
};
use veripii_sources::StdinSource;

use crate::scanner::Scanner;

pub(crate) const GIT_SAFE_CONFIG_ARGS: &[&str] = &[
    "--no-replace-objects",
    "-c",
    "log.showSignature=false",
    "-c",
    "core.quotePath=false",
    "-c",
    "core.fsmonitor=false",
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

fn is_bidi_char(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

/// Strips ANSI/CSI escape sequences, Unicode bidi overrides, and control characters.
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
        if is_bidi_char(c) {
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

fn is_safe_git_ref_arg(r: &str) -> bool {
    !r.is_empty() && !r.starts_with('-') && !r.chars().any(|c| c.is_control() || is_bidi_char(c))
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

/// Masks PII in Git authors, branch names and file paths with one or two
/// full-rule scanners. They run one after another, so the second config can only
/// add masking and never unmask a value (for example with its allowlist).
pub(crate) struct FullMasker {
    effective: Scanner,
    target: Option<Scanner>,
}

impl FullMasker {
    pub(crate) fn mask_text(&self, text: &str) -> String {
        let masked = self.effective.mask_text(text);
        match &self.target {
            Some(target) => target.mask_text(&masked),
            None => masked,
        }
    }

    pub(crate) fn mask_path(&self, path: &Path) -> String {
        let masked = self.effective.mask_path(path);
        match &self.target {
            Some(target) => target.mask_path(Path::new(&masked)),
            None => masked,
        }
    }
}

/// Builds a fail-closed `FullMasker`: compiled-in default rules + custom
/// `[[rules]]` from the effective config and from `veripii.toml` in `root` when
/// that is another file, ignoring any `preset` or overrides of built-in `categories`. A
/// `veripii.toml` in `root` that cannot be loaded is an error.
pub(crate) fn build_full_masker(
    root: &Path,
    config_path: Option<&Path>,
) -> Result<FullMasker, String> {
    let root_config = root.join("veripii.toml");
    // Not `exists()`: it also says "no" for a file that cannot be reached.
    let root_config_present = match std::fs::symlink_metadata(&root_config) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("cannot read '{}': {e}", root_config.display())),
    };
    let same_file = |config: &Path| match (config.canonicalize(), root_config.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    let load = |config: &Path| {
        Scanner::new_full_masker(root, Some(config))
            .map_err(|e| format!("config '{}': {e}", config.display()))
    };
    let (effective, target) = match config_path {
        Some(config) if root_config_present && !same_file(config) => {
            (load(config)?, Some(load(&root_config)?))
        }
        Some(config) => (load(config)?, None),
        None if root_config_present => (load(&root_config)?, None),
        None => (Scanner::new_full_masker(root, None)?, None),
    };
    Ok(FullMasker { effective, target })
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

type BlobScanHit = (String, String, Option<u32>);

pub(crate) struct GitBlameResolver<'a> {
    repo: PathBuf,
    mode: GitBlameMode,
    extract_containers: bool,
    engine: &'a ScanEngine,
    verifier: &'a dyn Verifier,
    scan_cfg: ScanConfig,
    full_masker: FullMasker,
    target_head_oid: Option<String>,
    head_path_to_blob: HashMap<PathBuf, String>,
    commit_meta: HashMap<String, (String, String)>,
    blob_first_commit: HashMap<(PathBuf, String), String>,
    blob_any_first_commit: HashMap<String, String>,
    path_commit_blobs: HashMap<PathBuf, Vec<(String, String)>>,
    /// Cache of `outer_path` -> chronological `(commit_oid, blob_oid, path_at_commit)` via `git log --follow`.
    follow_history_cache: HashMap<PathBuf, Vec<(String, String, PathBuf)>>,
    /// Cache of `(outer_path, blob_oid)` -> `(rule_id, fingerprint, line)`.
    blob_scan_cache: HashMap<(PathBuf, String), Vec<BlobScanHit>>,
    /// Cache of `(commit_oid, outer_path)` -> blob_oid.
    commit_blob_cache: HashMap<(String, PathBuf), Option<String>>,
    /// Cache of `(rev, outer_path)` -> 1-based line->commit_oid map from `git blame --porcelain`.
    blame_file_cache: HashMap<(String, PathBuf), Vec<String>>,
}

impl<'a> GitBlameResolver<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        repo: &Path,
        mode: GitBlameMode,
        target_head: Option<&str>,
        extract_containers: bool,
        engine: &'a ScanEngine,
        verifier: &'a dyn Verifier,
        base_scan_cfg: &ScanConfig,
        config_path: Option<&Path>,
    ) -> Result<Self, String> {
        let full_masker = build_full_masker(repo, config_path)?;

        let mut scan_cfg = base_scan_cfg.clone();
        scan_cfg.baseline = None;
        scan_cfg.max_findings_per_file = 0;
        scan_cfg.unsafe_unredacted = false;

        let target_head_oid = resolve_target_head_oid(repo, target_head);
        let head_path_to_blob = match target_head_oid.as_deref() {
            Some(oid) => read_head_tree(repo, oid),
            None => HashMap::new(),
        };
        let (commit_meta, blob_first_commit, blob_any_first_commit, path_commit_blobs) =
            read_commit_history_index(repo);

        Ok(Self {
            repo: repo.to_path_buf(),
            mode,
            extract_containers,
            engine,
            verifier,
            scan_cfg,
            full_masker,
            target_head_oid,
            head_path_to_blob,
            commit_meta,
            blob_first_commit,
            blob_any_first_commit,
            path_commit_blobs,
            follow_history_cache: HashMap::new(),
            blob_scan_cache: HashMap::new(),
            commit_blob_cache: HashMap::new(),
            blame_file_cache: HashMap::new(),
        })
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
        if let Some((raw_author, date)) = self.commit_meta.get(oid) {
            let masked_author = if raw_author.is_empty() {
                None
            } else {
                Some(self.full_masker.mask_text(raw_author))
            };
            let clean_date = (!date.is_empty()).then(|| date.clone());
            return (masked_author, clean_date);
        }
        (None, None)
    }

    fn determine_presence(&mut self, finding: &Finding, outer_path: &Path) -> GitPresence {
        if self.mode == GitBlameMode::Staged {
            if self.head_path_to_blob.contains_key(outer_path)
                && self
                    .head_finding_line(outer_path, &finding.rule_id, &finding.redacted.fingerprint)
                    .is_some()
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

        if self
            .head_finding_line(outer_path, &finding.rule_id, &finding.redacted.fingerprint)
            .is_some()
        {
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

        // Container findings (e.g. archive.zip!/a.txt): line numbers inside the
        // extracted entry do not map to the container's raw bytes. Instead, find
        // the earliest commit whose container blob contains the same (rule_id, fp).
        if finding.location.container.is_some() {
            if let Some(earliest) = self.earliest_container_commit(
                outer_path,
                &finding.rule_id,
                &finding.redacted.fingerprint,
            ) {
                return Some(earliest);
            }
            return self.fallback_commit_for_finding(finding, outer_path);
        }

        let target_rev = self.target_head_oid.clone();

        match self.mode {
            GitBlameMode::Staged => {
                let head_line = self
                    .head_finding_line(outer_path, &finding.rule_id, &finding.redacted.fingerprint)
                    .flatten();
                if let (Some(rev), Some(line)) = (target_rev.as_deref(), head_line)
                    && let Some(blamed) = self.git_blame_line(rev, outer_path, line)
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
            GitBlameMode::AllHistory => {
                if presence == GitPresence::InHead
                    && let Some(rev) = target_rev.as_deref()
                {
                    let head_blob = self.head_path_to_blob.get(outer_path).map(String::as_str);
                    let head_line = if finding.location.commit_oid.as_deref() == head_blob {
                        finding.location.line
                    } else {
                        self.head_finding_line(
                            outer_path,
                            &finding.rule_id,
                            &finding.redacted.fingerprint,
                        )
                        .flatten()
                    };
                    if let Some(line) = head_line
                        && let Some(blamed) = self.git_blame_line(rev, outer_path, line)
                    {
                        return Some(blamed);
                    }
                }
                let blob_commit = self.fallback_commit_for_finding(finding, outer_path);
                if let (Some(rev), Some(line)) = (blob_commit.as_deref(), finding.location.line)
                    && let Some(blamed) = self.git_blame_line(rev, outer_path, line)
                {
                    return Some(blamed);
                }
                blob_commit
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
            GitBlameMode::NetDiff => {
                if let (Some(rev), Some(line)) = (target_rev.as_deref(), finding.location.line)
                    && self.head_path_to_blob.contains_key(outer_path)
                    && let Some(blamed) = self.git_blame_line(rev, outer_path, line)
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

    fn fallback_commit_for_finding(&self, finding: &Finding, outer_path: &Path) -> Option<String> {
        let blob_oid = finding.location.commit_oid.as_deref();
        blob_oid.and_then(|b| {
            self.blob_first_commit
                .get(&(outer_path.to_path_buf(), b.to_string()))
                .or_else(|| self.blob_any_first_commit.get(b))
                .cloned()
        })
    }

    fn earliest_container_commit(
        &mut self,
        outer_path: &Path,
        rule_id: &str,
        fingerprint: &str,
    ) -> Option<String> {
        if !self.follow_history_cache.contains_key(outer_path) {
            let last_commit = self
                .path_commit_blobs
                .get(outer_path)
                .and_then(|v| v.last())
                .map(|(c, _)| c.as_str());
            let followed = read_follow_history(&self.repo, outer_path, last_commit);
            self.follow_history_cache
                .insert(outer_path.to_path_buf(), followed);
        }
        let follow_history = self
            .follow_history_cache
            .get(outer_path)
            .cloned()
            .unwrap_or_default();
        for (commit_oid, blob_oid, path_at_commit) in follow_history {
            let hits = self.scan_blob_cached(&path_at_commit, &blob_oid);
            if hits
                .iter()
                .any(|(r, fp, _)| r == rule_id && fp == fingerprint)
            {
                return Some(commit_oid);
            }
        }
        let history = self.path_commit_blobs.get(outer_path)?.clone();
        for (commit_oid, blob_oid) in history {
            let hits = self.scan_blob_cached(outer_path, &blob_oid);
            if hits
                .iter()
                .any(|(r, fp, _)| r == rule_id && fp == fingerprint)
            {
                return Some(commit_oid);
            }
        }
        None
    }

    /// Returns `Some(line_opt)` if `(rule_id, fingerprint)` is present in the target head
    /// version of `outer_path`, or `None` if absent.
    fn head_finding_line(
        &mut self,
        outer_path: &Path,
        rule_id: &str,
        fingerprint: &str,
    ) -> Option<Option<u32>> {
        let blob_oid = self.head_path_to_blob.get(outer_path)?.clone();
        let hits = self.scan_blob_cached(outer_path, &blob_oid);
        hits.iter()
            .find(|(r, fp, _)| r == rule_id && fp == fingerprint)
            .map(|(_, _, line)| *line)
    }

    fn scan_blob_cached(
        &mut self,
        outer_path: &Path,
        blob_oid: &str,
    ) -> &[(String, String, Option<u32>)] {
        let key = (outer_path.to_path_buf(), blob_oid.to_string());
        if !self.blob_scan_cache.contains_key(&key) {
            let scanned = self.scan_blob_uncached(outer_path, blob_oid);
            self.blob_scan_cache.insert(key.clone(), scanned);
        }
        self.blob_scan_cache
            .get(&key)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn scan_blob_uncached(
        &self,
        outer_path: &Path,
        blob_oid: &str,
    ) -> Vec<(String, String, Option<u32>)> {
        if !is_valid_git_rev(blob_oid) {
            return Vec::new();
        }
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(GIT_SAFE_CONFIG_ARGS)
            .args(["cat-file", "blob", blob_oid])
            .output();
        let Ok(out) = out else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let Ok(units) = StdinSource::from_reader_with(
            out.stdout.as_slice(),
            outer_path.to_path_buf(),
            self.extract_containers,
        ) else {
            return Vec::new();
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

    /// Runs `git blame --porcelain --no-textconv --no-ignore-revs-file <rev> -- <outer_path>`
    /// at most once per `(rev, outer_path)` and caches the commit OID for every 1-based line.
    fn git_blame_line(&mut self, rev: &str, outer_path: &Path, line: u32) -> Option<String> {
        if line == 0 || !is_valid_git_rev(rev) {
            return None;
        }
        let key = (rev.to_string(), outer_path.to_path_buf());
        if !self.blame_file_cache.contains_key(&key) {
            let path_str = outer_path.to_string_lossy();
            let line_map = Command::new("git")
                .arg("-C")
                .arg(&self.repo)
                .args(GIT_SAFE_CONFIG_ARGS)
                .args([
                    "blame",
                    "--porcelain",
                    "--no-textconv",
                    // Not `-c blame.ignoreRevsFile=`: git still opens the
                    // configured files and fails when one is missing.
                    "--no-ignore-revs-file",
                    rev,
                    "--",
                    &path_str,
                ])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| parse_blame_porcelain(&o.stdout))
                .unwrap_or_default();
            self.blame_file_cache.insert(key.clone(), line_map);
        }
        self.blame_file_cache
            .get(&key)
            .and_then(|lines| lines.get(line as usize))
            .filter(|oid| {
                !oid.is_empty() && is_valid_git_rev(oid) && !oid.bytes().all(|b| b == b'0')
            })
            .cloned()
    }
}

fn read_follow_history(
    repo: &Path,
    outer_path: &Path,
    last_commit: Option<&str>,
) -> Vec<(String, String, PathBuf)> {
    let mut out_vec = Vec::new();
    let path_str = outer_path.to_string_lossy();
    let mut args = vec![
        "log",
        "--follow",
        "--raw",
        "--no-abbrev",
        "-z",
        "--format=%x1e%H%x1f",
    ];
    if let Some(c) = last_commit
        && is_valid_git_rev(c)
    {
        args.push(c);
    }
    args.push("--");
    args.push(&path_str);

    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args(&args)
        .output()
    else {
        return out_vec;
    };
    if !out.status.success() {
        return out_vec;
    }

    for record in out.stdout.split(|&b| b == 0x1e) {
        if record.is_empty() {
            continue;
        }
        let mut parts = record.splitn(2, |&b| b == 0x1f);
        let Some(oid_bytes) = parts.next() else {
            continue;
        };
        let oid = String::from_utf8_lossy(oid_bytes).trim().to_string();
        if !is_valid_git_rev(&oid) {
            continue;
        }
        let rest = parts.next().unwrap_or(&[]);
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
            let Some(first_path_bytes) = tokens.next() else {
                break;
            };
            let target_path_bytes = if status_flag.starts_with('R') || status_flag.starts_with('C')
            {
                let Some(new_path_bytes) = tokens.next() else {
                    break;
                };
                new_path_bytes
            } else {
                first_path_bytes
            };
            if status_flag.starts_with('D') || new_oid.bytes().all(|b| b == b'0') {
                continue;
            }
            let path = normalize_git_path(Path::new(
                String::from_utf8_lossy(target_path_bytes).as_ref(),
            ));
            out_vec.push((oid.clone(), new_oid.to_string(), path));
        }
    }
    out_vec.reverse();
    out_vec
}

fn parse_blame_porcelain(stdout: &[u8]) -> Vec<String> {
    let mut lines = vec![String::new()];
    let text = String::from_utf8_lossy(stdout);
    let mut expecting_header = true;
    for raw_line in text.lines() {
        if raw_line.starts_with('\t') {
            expecting_header = true;
            continue;
        }
        if expecting_header {
            expecting_header = false;
            let mut parts = raw_line.split_whitespace();
            let Some(oid) = parts.next() else {
                continue;
            };
            let _orig_line = parts.next();
            let Some(final_line_str) = parts.next() else {
                continue;
            };
            if is_valid_git_rev(oid)
                && let Ok(final_line) = final_line_str.parse::<usize>()
            {
                if lines.len() <= final_line {
                    lines.resize(final_line + 1, String::new());
                }
                lines[final_line] = oid.to_string();
            }
        }
    }
    lines
}

fn resolve_target_head_oid(repo: &Path, target_head: Option<&str>) -> Option<String> {
    let rev = target_head.unwrap_or("HEAD");
    if !is_safe_git_ref_arg(rev) {
        return None;
    }
    let spec = format!("{rev}^{{commit}}");
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args(["rev-parse", "--verify", &spec])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    is_valid_git_rev(&oid).then_some(oid)
}

fn parse_ls_tree_single(stdout: &[u8]) -> Option<String> {
    let record = stdout.split(|&b| b == 0).find(|r| !r.is_empty())?;
    let tab_pos = record.iter().position(|&b| b == b'\t')?;
    let meta = std::str::from_utf8(&record[..tab_pos]).ok()?;
    let oid = meta.split_whitespace().nth(2)?;
    is_valid_git_rev(oid).then(|| oid.to_string())
}

fn read_head_tree(repo: &Path, head_oid: &str) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    if !is_valid_git_rev(head_oid) {
        return map;
    }
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args(["ls-tree", "-r", "--full-tree", "-z", head_oid])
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
type PathCommitBlobVecMap = HashMap<PathBuf, Vec<(String, String)>>;

fn read_commit_history_index(
    repo: &Path,
) -> (
    CommitMetaMap,
    BlobPathCommitMap,
    BlobCommitMap,
    PathCommitBlobVecMap,
) {
    let mut commit_meta = HashMap::new();
    let mut blob_first_commit = HashMap::new();
    let mut blob_any_first_commit = HashMap::new();
    let mut path_commit_blobs: PathCommitBlobVecMap = HashMap::new();

    let Ok(mut child) = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args([
            "log",
            "--all",
            "--reverse",
            "--raw",
            "--diff-merges=separate",
            "--no-abbrev",
            "--no-renames",
            "-z",
            "--format=%x1e%H%x1f%an <%ae>%x1f%aI%x1f",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return (
            commit_meta,
            blob_first_commit,
            blob_any_first_commit,
            path_commit_blobs,
        );
    };

    let mut raw_bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let mut reader = BufReader::new(stdout);
        let _ = reader.read_to_end(&mut raw_bytes);
    }
    let Ok(status) = child.wait() else {
        return (
            commit_meta,
            blob_first_commit,
            blob_any_first_commit,
            path_commit_blobs,
        );
    };
    if !status.success() {
        return (
            commit_meta,
            blob_first_commit,
            blob_any_first_commit,
            path_commit_blobs,
        );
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
        commit_meta.entry(oid.clone()).or_insert((author, date));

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
                .entry((path.clone(), new_oid.to_string()))
                .or_insert_with(|| oid.clone());
            blob_any_first_commit
                .entry(new_oid.to_string())
                .or_insert_with(|| oid.clone());
            path_commit_blobs
                .entry(path)
                .or_default()
                .push((oid.clone(), new_oid.to_string()));
        }
    }

    (
        commit_meta,
        blob_first_commit,
        blob_any_first_commit,
        path_commit_blobs,
    )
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
    seen: Vec<(String, String, Option<u32>)>,
}

impl Reporter for FingerprintCollectorReporter {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        self.seen.push((
            finding.rule_id.clone(),
            finding.redacted.fingerprint.clone(),
            finding.location.line,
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
    fn sanitize_git_text_strips_ansi_bidi_and_controls() {
        let dirty = "\x1b[31mEvil\x1b[0m\u{202E}Author\t<evil@example.com>\u{2066}\x07";
        assert_eq!(sanitize_git_text(dirty), "EvilAuthor <evil@example.com>");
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
