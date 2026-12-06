//! `GitPushSource`: the refs of a pre-push or pre-receive hook.

use super::*;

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
    pub(super) repo_path: PathBuf,
    pub(super) updates: Vec<PushUpdate>,
    pub(super) remote: PushRemote,
    pub(super) extract_containers: bool,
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

    pub(super) fn new_commits(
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
