//! Running `git`: the backend trait, the CLI backend and the batch blob reader.

use super::*;

pub(super) const GIT_SAFE_CONFIG_ARGS: &[&str] = &[
    // `git replace` must never hide the content that is really committed or pushed.
    "--no-replace-objects",
    "-c",
    "log.showSignature=false",
    "-c",
    "core.quotePath=false",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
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
    pub(super) spawn_count: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

impl CliGitBackend {
    pub(super) fn run_git(&self, repo: &Path, args: &[&str]) -> Result<Vec<u8>, SourceError> {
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

pub(super) struct BatchBlobReader {
    pub(super) repo_path: PathBuf,
    pub(super) process: Option<(Child, ChildStdin, BufReader<ChildStdout>)>,
    #[cfg(test)]
    pub(super) spawn_count: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

impl BatchBlobReader {
    pub(super) fn new(repo_path: impl Into<PathBuf>) -> Self {
        Self {
            repo_path: repo_path.into(),
            process: None,
            #[cfg(test)]
            spawn_count: None,
        }
    }

    #[cfg(test)]
    pub(super) fn with_spawn_counter(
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

    pub(super) fn read_blob(&mut self, oid: &str) -> Result<Vec<u8>, SourceError> {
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
