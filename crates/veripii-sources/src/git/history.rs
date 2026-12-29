//! `GitHistorySource`: every reachable blob once, commit and tag messages.

use super::*;

pub(super) const DEFAULT_MAX_HISTORY_BLOB_BYTES: u64 = 10 * 1024 * 1024;

pub struct GitHistorySource {
    pub(super) repo_path: PathBuf,
    pub(super) max_file_size_bytes: u64,
    pub(super) extract_containers: bool,
    pub(super) include_stashes: bool,
    pub(super) scan_authors: bool,
    pub(super) current_date: Arc<Mutex<Option<[u8; 10]>>>,
}

impl GitHistorySource {
    pub fn new(repo_path: impl Into<PathBuf>, max_file_size_bytes: Option<u64>) -> Self {
        Self {
            repo_path: repo_path.into(),
            max_file_size_bytes: max_file_size_bytes.unwrap_or(DEFAULT_MAX_HISTORY_BLOB_BYTES),
            extract_containers: true,
            include_stashes: false,
            scan_authors: false,
            current_date: Arc::new(Mutex::new(None)),
        }
    }

    /// Whether archives and office files are opened (default: yes).
    pub fn extract_containers(mut self, on: bool) -> Self {
        self.extract_containers = on;
        self
    }

    /// Whether to also scan `refs/stash` reflog entries (default: no).
    pub fn include_stashes(mut self, on: bool) -> Self {
        self.include_stashes = on;
        self
    }

    /// Whether to also scan commit author/committer names and emails (default: no).
    pub fn scan_authors(mut self, on: bool) -> Self {
        self.scan_authors = on;
        self
    }

    /// Blobs a stash entry added or changed: the working tree and the index
    /// against the commit it was made on, and every untracked file.
    fn stash_blobs(&self, stash: &str) -> Result<Vec<(String, PathBuf)>, SourceError> {
        let base = format!("{stash}^1");
        let index = format!("{stash}^2");
        let mut blobs = Vec::new();
        for tree in [stash, index.as_str()] {
            let raw = self.run_git(&["diff-tree", "-r", "-z", "--no-renames", &base, tree])?;
            let mut tokens = raw.split(|&b| b == 0);
            while let Some(meta) = tokens.next() {
                let Some(meta) = meta.strip_prefix(b":") else {
                    continue;
                };
                let Some(path) = tokens.next() else {
                    break;
                };
                let meta = String::from_utf8_lossy(meta);
                let cols: Vec<&str> = meta.split_whitespace().collect();
                // Deleted files and submodules have no blob to read.
                if cols.len() < 5 || cols[4] == "D" || cols[1] == "160000" {
                    continue;
                }
                blobs.push((
                    cols[3].to_string(),
                    PathBuf::from(String::from_utf8_lossy(path).as_ref()),
                ));
            }
        }

        // Present only for `git stash -u` and `-a`.
        let untracked = format!("{stash}^3");
        if self
            .run_git(&["rev-parse", "--verify", "--quiet", &untracked])
            .is_ok()
        {
            let raw = self.run_git(&["ls-tree", "-r", "--full-tree", "-z", &untracked])?;
            for entry in raw.split(|&b| b == 0) {
                let Some(tab) = entry.iter().position(|&b| b == b'\t') else {
                    continue;
                };
                let meta = String::from_utf8_lossy(&entry[..tab]);
                let mut cols = meta.split_whitespace().skip(1);
                if let (Some("blob"), Some(oid)) = (cols.next(), cols.next()) {
                    blobs.push((
                        oid.to_string(),
                        PathBuf::from(String::from_utf8_lossy(&entry[tab + 1..]).as_ref()),
                    ));
                }
            }
        }
        Ok(blobs)
    }

    pub(super) fn run_git(&self, args: &[&str]) -> Result<Vec<u8>, SourceError> {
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

/// Paths of one blob in the order they were found, each once. Thousands of files
/// can have the same content, so the check for a known path is a hash lookup.
#[derive(Default)]
pub(super) struct UniquePaths {
    ordered: Vec<PathBuf>,
    seen: HashSet<PathBuf>,
}

impl UniquePaths {
    pub(super) fn push(&mut self, path: PathBuf) {
        if self.seen.insert(path.clone()) {
            self.ordered.push(path);
        }
    }

    fn contains(&self, path: &Path) -> bool {
        self.seen.contains(path)
    }

    pub(super) fn into_vec(self) -> Vec<PathBuf> {
        self.ordered
    }
}

pub(super) struct GitCatFileIterator {
    pub(super) pending_messages: std::vec::IntoIter<(Option<[u8; 10]>, ScanUnit)>,
    pub(super) pending_units: VecDeque<ScanUnit>,
    pub(super) child: Child,
    pub(super) stdout: BufReader<ChildStdout>,
    pub(super) writer_handle: Option<JoinHandle<Result<(), std::io::Error>>>,
    pub(super) oid_to_paths: HashMap<String, Vec<PathBuf>>,
    pub(super) oid_to_date: HashMap<String, [u8; 10]>,
    pub(super) current_date: Arc<Mutex<Option<[u8; 10]>>>,
    pub(super) max_file_size_bytes: u64,
    pub(super) extract_containers: bool,
    pub(super) finished: bool,
}

impl Drop for GitCatFileIterator {
    fn drop(&mut self) {
        // Always kill and reap the child even if an earlier error set `self.finished = true`,
        // so the writer thread gets EPIPE and never hangs on join().
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(handle) = self.writer_handle.take() {
            let _ = handle.join();
        }
    }
}

impl GitCatFileIterator {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn(
        repo_path: &Path,
        message_units: Vec<(Option<[u8; 10]>, ScanUnit)>,
        unique_oids: Vec<String>,
        oid_to_paths: HashMap<String, Vec<PathBuf>>,
        oid_to_date: HashMap<String, [u8; 10]>,
        current_date: Arc<Mutex<Option<[u8; 10]>>>,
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
            oid_to_date,
            current_date,
            max_file_size_bytes,
            extract_containers,
            finished: false,
        })
    }

    fn set_current_date(&self, date: Option<[u8; 10]>) {
        *self.current_date.lock().unwrap_or_else(|p| p.into_inner()) = date;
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
        let mut item = self.next_unit();
        if let Some(Ok(unit)) = &mut item {
            name_the_stashed_file(unit);
        }
        item
    }
}

impl GitCatFileIterator {
    fn next_unit(&mut self) -> Option<Result<ScanUnit, SourceError>> {
        if let Some((date, msg_unit)) = self.pending_messages.next() {
            self.set_current_date(date);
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
            self.set_current_date(self.oid_to_date.get(&oid).copied());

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
            if !open_it
                && let Some(kind) = paths.iter().find_map(|p| detect_dangerous_binary(p, &head))
            {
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

pub(super) fn drain_cat_file_rest(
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

pub(super) fn split_lines_no_cr(bytes: &[u8]) -> Vec<&[u8]> {
    bytes
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .collect()
}

pub(super) fn compute_added_line_numbers(old: &[u8], new: &[u8]) -> Vec<u32> {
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

pub(super) fn parse_raw_tag_object(
    raw: &[u8],
) -> (Option<String>, Option<String>, Option<String>, &[u8]) {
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

fn identity_unit(oid: String, identity: &[u8]) -> ScanUnit {
    ScanUnit::Text {
        location: Location {
            path: PathBuf::from("<commit-author>"),
            line: None,
            column: None,
            commit_oid: Some(oid),
            is_binary: false,
            container: None,
        },
        content: identity.to_vec(),
        added_lines: None,
        csv_header: None,
    }
}

/// `Name <email>` of the `tagger` header of an annotated tag.
fn tagger_of(raw: &[u8]) -> Option<&[u8]> {
    let line = raw
        .split(|&b| b == b'\n')
        .take_while(|line| !line.is_empty())
        .find_map(|line| line.strip_prefix(b"tagger "))?;
    let end = line.iter().rposition(|&b| b == b'>')?;
    Some(&line[..=end])
}

/// A file of a stash is shown as `stash:<commit>/path`. Excludes, path
/// ignores and reports that need the file itself take it from `container`.
fn name_the_stashed_file(unit: &mut ScanUnit) {
    let (ScanUnit::Text { location, .. }
    | ScanUnit::GitMessage { location, .. }
    | ScanUnit::Correlation { location, .. }
    | ScanUnit::DiffLines { location, .. }
    | ScanUnit::BinaryArtifact { location, .. }
    | ScanUnit::Skipped { location, .. }) = unit;
    let file = location.container.as_deref().unwrap_or(&location.path);
    let rel = file
        .to_str()
        .and_then(|p| p.strip_prefix("stash:"))
        .and_then(|p| p.split_once('/'))
        .map(|(_, rel)| PathBuf::from(rel));
    if rel.is_some() {
        location.container = rel;
    }
}

fn parse_iso_date(bytes: &[u8]) -> Option<[u8; 10]> {
    let trimmed = trim_ascii_whitespace(bytes);
    if trimmed.len() != 10 {
        return None;
    }
    if trimmed[4] != b'-' || trimmed[7] != b'-' {
        return None;
    }
    for (i, &b) in trimmed.iter().enumerate() {
        if i != 4 && i != 7 && !b.is_ascii_digit() {
            return None;
        }
    }
    let mut out = [0u8; 10];
    out.copy_from_slice(trimmed);
    Some(out)
}

fn parse_nul_commit_log_with_dates(raw: &[u8]) -> Vec<(String, Option<[u8; 10]>, Vec<u8>)> {
    let mut commits = Vec::new();
    let mut parts = raw.split(|&b| b == 0);
    while let Some(oid_bytes) = parts.next() {
        let oid = String::from_utf8_lossy(trim_ascii_whitespace(oid_bytes)).to_string();
        if oid.is_empty() {
            continue;
        }
        let date = parts.next().and_then(parse_iso_date);
        let msg = parts.next().unwrap_or(&[]).to_vec();
        commits.push((oid, date, msg));
    }
    commits
}

impl Source for GitHistorySource {
    fn name(&self) -> &'static str {
        "git-history"
    }

    fn progress_label(&self) -> Option<String> {
        let guard = self.current_date.lock().unwrap_or_else(|p| p.into_inner());
        guard.map(|d| String::from_utf8_lossy(&d).into_owned())
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        *self.current_date.lock().unwrap_or_else(|p| p.into_inner()) = None;
        if let Ok(shallow_raw) = self.run_git(&["rev-parse", "--is-shallow-repository"])
            && String::from_utf8_lossy(&shallow_raw).trim() == "true"
        {
            eprintln!("WARNING: repository is a shallow clone; --all-history scan is incomplete");
        }
        let mut msg_units: Vec<(Option<[u8; 10]>, ScanUnit)> = Vec::new();

        // With stashes, every entry is read by the stash step and named there.
        // The history walk leaves `refs/stash` out, but keeps the commits the
        // entries were made on.
        let stashes = if self.include_stashes
            && self
                .run_git(&["rev-parse", "--verify", "--quiet", "refs/stash"])
                .is_ok()
        {
            let raw = self.run_git(&["reflog", "--format=%H%x00%cs%x00%B%x00", "refs/stash"])?;
            parse_nul_commit_log_with_dates(&raw)
        } else {
            Vec::new()
        };
        let bases: Vec<String> = stashes
            .iter()
            .map(|(oid, _, _)| format!("{oid}^1"))
            .collect();
        let mut revs = Vec::new();
        if !stashes.is_empty() {
            revs.push("--exclude=refs/stash");
        }
        revs.push("--all");
        revs.extend(bases.iter().map(String::as_str));

        // 1. Сканируем commit messages всех коммитов (разделитель NUL)
        let log_raw =
            self.run_git(&[["log", "--format=%H%x00%cs%x00%B%x00"].as_slice(), &revs].concat())?;
        for (oid, date, msg) in parse_nul_commit_log_with_dates(&log_raw) {
            let msg_trimmed = trim_ascii_whitespace(&msg);
            if !msg_trimmed.is_empty() {
                msg_units.push((
                    date,
                    ScanUnit::GitMessage {
                        location: Location {
                            path: PathBuf::from("<commit-message>"),
                            line: None,
                            column: None,
                            commit_oid: Some(oid),
                            is_binary: false,
                            container: None,
                        },
                        content: msg_trimmed.to_vec(),
                    },
                ));
            }
        }

        // 1а. Опционально сканируем авторов и коммиттеров: каждое имя с адресом один
        // раз. Лимит находок на путь действует и здесь.
        let mut identities: HashSet<Vec<u8>> = HashSet::new();
        if self.scan_authors {
            let authors_raw = self.run_git(
                &[
                    ["log", "--format=%H%x00%cs%x00%an <%ae>%n%cn <%ce>%x00"].as_slice(),
                    &revs,
                ]
                .concat(),
            )?;
            for (oid, date, meta) in parse_nul_commit_log_with_dates(&authors_raw) {
                for identity in meta.split(|&b| b == b'\n') {
                    let identity = trim_ascii_whitespace(identity);
                    if !identity.is_empty() && identities.insert(identity.to_vec()) {
                        msg_units.push((date, identity_unit(oid.clone(), identity)));
                    }
                }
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
            if self.scan_authors
                && let Some(identity) = tagger_of(&raw_tag)
                && identities.insert(identity.to_vec())
            {
                msg_units.push((None, identity_unit(tag_oid.clone(), identity)));
            }
            let name = header_tag_name.unwrap_or(display_name);
            if !body.is_empty() {
                msg_units.push((
                    None,
                    ScanUnit::GitMessage {
                        location: Location {
                            path: PathBuf::from(format!("<tag-message:{name}>")),
                            line: None,
                            column: None,
                            commit_oid: Some(tag_oid),
                            is_binary: false,
                            container: None,
                        },
                        content: body.to_vec(),
                    },
                ));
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
        let mut oid_to_paths: HashMap<String, UniquePaths> = HashMap::new();
        let mut oid_to_date: HashMap<String, [u8; 10]> = HashMap::new();
        let mut current_commit_date: Option<[u8; 10]> = None;

        let log_options = [
            "log",
            "--root",
            "-m",
            "--raw",
            "--no-abbrev",
            "--no-renames",
            "--format=@%cs",
            "-z",
        ];
        let raw_log = self.run_git(&[log_options.as_slice(), &revs].concat())?;
        let mut tokens = raw_log.split(|&b| b == 0).peekable();
        while let Some(tok) = tokens.next() {
            let mut meta = tok;
            while let Some(rest) = meta
                .strip_prefix(b"\n")
                .or_else(|| meta.strip_prefix(b"\r"))
            {
                meta = rest;
            }
            if let Some(date_bytes) = meta.strip_prefix(b"@") {
                current_commit_date = parse_iso_date(date_bytes);
                continue;
            }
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
            oid_to_paths
                .entry(oid_owned.clone())
                .or_default()
                .push(path);
            if seen_oids.insert(oid_owned.clone()) {
                if let Some(d) = current_commit_date {
                    oid_to_date.insert(oid_owned.clone(), d);
                }
                unique_oids.push(oid_owned);
            }
        }

        // Дополняем объектами из rev-list --objects (например, блобы в тегах вне коммитов)
        let rev_raw = self.run_git(&[["rev-list", "--objects"].as_slice(), &revs].concat())?;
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

        // 2б. Опционально сканируем записи `refs/stash`. Запись называется по своему
        // коммиту, а не по месту в списке: новый stash ничего не переименовывает.
        if !stashes.is_empty() {
            let mut listed: HashSet<(String, PathBuf)> = HashSet::new();
            for (stash_oid, date, msg) in stashes {
                let stash_label = format!("stash:{}", &stash_oid[..stash_oid.len().min(12)]);
                let msg_trimmed = trim_ascii_whitespace(&msg);
                if !msg_trimmed.is_empty() {
                    msg_units.push((
                        date,
                        ScanUnit::GitMessage {
                            location: Location {
                                path: PathBuf::from(format!("<{stash_label}-message>")),
                                line: None,
                                column: None,
                                commit_oid: Some(stash_oid.clone()),
                                is_binary: false,
                                container: None,
                            },
                            content: msg_trimmed.to_vec(),
                        },
                    ));
                }
                for (oid, rel) in self.stash_blobs(&stash_oid)? {
                    // A blob the history already lists under this path is not new.
                    if oid_to_paths.get(&oid).is_some_and(|p| p.contains(&rel))
                        || rel.as_os_str().is_empty()
                        || is_ignored_dir_or_file(&rel)
                        || !listed.insert((oid.clone(), rel.clone()))
                    {
                        continue;
                    }
                    let display_path = PathBuf::from(format!("{stash_label}/{}", rel.display()));
                    oid_to_paths
                        .entry(oid.clone())
                        .or_default()
                        .push(display_path);
                    if seen_oids.insert(oid.clone()) {
                        if let Some(d) = date {
                            oid_to_date.insert(oid.clone(), d);
                        }
                        unique_oids.push(oid);
                    }
                }
            }
        }

        let oid_to_paths = oid_to_paths
            .into_iter()
            .map(|(oid, paths)| (oid, paths.into_vec()))
            .collect();

        // 3. Потоковое чтение уникальных блобов через git cat-file --batch
        let iter = GitCatFileIterator::spawn(
            &self.repo_path,
            msg_units,
            unique_oids,
            oid_to_paths,
            oid_to_date,
            Arc::clone(&self.current_date),
            self.max_file_size_bytes,
            self.extract_containers,
        )?;
        Ok(Box::new(iter))
    }
}
