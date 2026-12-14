//! `--report` files: written to a temporary file next to the target and
//! moved into place only when the scan finishes.

use super::*;

pub(crate) fn cleanup_reports_on_early_exit2(raw_specs: &[String]) {
    if raw_specs.is_empty() {
        return;
    }
    let registry = DefaultReporterRegistry::default();
    if let Ok(mut staged) = prepare_staged_reports(raw_specs, &registry) {
        cleanup_failed_reports(&mut staged);
    }
}

pub(crate) struct SharedReportWriter(pub(crate) Arc<Mutex<BufWriter<File>>>);

impl Write for SharedReportWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("report writer lock poisoned"))?;
        guard.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("report writer lock poisoned"))?;
        guard.flush()
    }
}

pub(crate) struct StagedReport {
    pub(crate) format: String,
    pub(crate) dest: PathBuf,
    pub(crate) tmp_path: PathBuf,
    pub(crate) writer: Option<Arc<Mutex<BufWriter<File>>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ReportFileId {
    #[cfg(unix)]
    Unix { dev: u64, ino: u64 },
    #[cfg(not(unix))]
    Canonical(PathBuf),
}

pub(crate) fn file_identity(path: &Path) -> Result<ReportFileId, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("cannot access report path '{}': {e}", path.display()))?;
        Ok(ReportFileId::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        let canon = path
            .canonicalize()
            .map_err(|e| format!("cannot access report path '{}': {e}", path.display()))?;
        Ok(ReportFileId::Canonical(canon))
    }
}

pub(crate) fn create_temp_file_near(dest: &Path, idx: usize) -> Result<(PathBuf, File), String> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    for attempt in 0u32..1000 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let tmp_name = format!(".veripii-report-{pid}-{idx}-{attempt}-{nanos}.tmp");
        let tmp_path = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "cannot create temporary report file in '{}': {e}",
                    parent.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate temporary report file for '{}'",
        dest.display()
    ))
}

pub(crate) struct ValidatedCandidate {
    pub(crate) staged: StagedReport,
    pub(crate) file_id: ReportFileId,
    pub(crate) pre_existing: bool,
}

pub(crate) fn prepare_staged_reports(
    raw_specs: &[String],
    registry: &DefaultReporterRegistry,
) -> Result<Vec<StagedReport>, String> {
    let mut candidates: Vec<ValidatedCandidate> = Vec::with_capacity(raw_specs.len());
    let mut created_probes: Vec<PathBuf> = Vec::new();
    let mut id_counts: HashMap<ReportFileId, usize> = HashMap::new();
    let mut first_error: Option<String> = None;
    let mut set_err = |msg: String| {
        if first_error.is_none() {
            first_error = Some(msg);
        }
    };

    for (idx, spec) in raw_specs.iter().enumerate() {
        let Some((fmt_raw, path_raw)) = spec.split_once('=') else {
            set_err(format!("invalid --report '{spec}': expected FORMAT=PATH"));
            continue;
        };
        let fmt = fmt_raw.trim().to_ascii_lowercase();
        if fmt.is_empty() {
            set_err(format!("invalid --report '{spec}': empty format"));
            continue;
        }
        if path_raw.is_empty() {
            set_err(format!("invalid --report '{spec}': empty path"));
            continue;
        }
        if registry
            .create(&fmt, Box::new(std::io::sink()), &ReporterOptions::default())
            .is_err()
        {
            set_err(format!("unknown report format '{fmt}' in --report"));
            continue;
        }

        let dest = PathBuf::from(path_raw);
        let (file_id, pre_existing) = match std::fs::symlink_metadata(&dest) {
            Ok(lmeta) => {
                if lmeta.file_type().is_symlink() {
                    set_err(format!(
                        "report path '{}' is a symlink (symlinks are not allowed as --report targets)",
                        dest.display()
                    ));
                    continue;
                }
                if lmeta.is_dir() {
                    set_err(format!("report path '{}' is a directory", dest.display()));
                    continue;
                }
                if !lmeta.file_type().is_file() {
                    set_err(format!(
                        "report path '{}' is not a regular file",
                        dest.display()
                    ));
                    continue;
                }
                if let Err(e) = OpenOptions::new().write(true).open(&dest) {
                    set_err(format!(
                        "cannot write report file '{}': {e}",
                        dest.display()
                    ));
                    continue;
                }
                match file_identity(&dest) {
                    Ok(fid) => (fid, true),
                    Err(e) => {
                        set_err(e);
                        continue;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match OpenOptions::new().write(true).create_new(true).open(&dest) {
                    Ok(probe) => {
                        drop(probe);
                        created_probes.push(dest.clone());
                        match file_identity(&dest) {
                            Ok(fid) => (fid, false),
                            Err(err) => {
                                set_err(err);
                                continue;
                            }
                        }
                    }
                    Err(err) => {
                        set_err(format!(
                            "cannot create report file '{}': {err}",
                            dest.display()
                        ));
                        continue;
                    }
                }
            }
            Err(e) => {
                set_err(format!(
                    "cannot access report path '{}': {e}",
                    dest.display()
                ));
                continue;
            }
        };

        let count_entry = id_counts.entry(file_id.clone()).or_insert(0);
        *count_entry += 1;
        if *count_entry > 1 {
            set_err(format!(
                "duplicate --report destination file '{}'",
                dest.display()
            ));
            continue;
        }

        let (tmp_path, file) = match create_temp_file_near(&dest, idx) {
            Ok(pair) => pair,
            Err(err) => {
                set_err(err);
                continue;
            }
        };

        candidates.push(ValidatedCandidate {
            staged: StagedReport {
                format: fmt,
                dest,
                tmp_path,
                writer: Some(Arc::new(Mutex::new(BufWriter::new(file)))),
            },
            file_id,
            pre_existing,
        });
    }

    for probe in &created_probes {
        let _ = std::fs::remove_file(probe);
    }

    if let Some(err) = first_error {
        for cand in &mut candidates {
            cand.staged.writer.take();
            let _ = std::fs::remove_file(&cand.staged.tmp_path);
            if cand.pre_existing && id_counts.get(&cand.file_id).copied().unwrap_or(0) == 1 {
                let _ = std::fs::remove_file(&cand.staged.dest);
            }
        }
        return Err(err);
    }

    Ok(candidates.into_iter().map(|c| c.staged).collect())
}

pub(crate) fn commit_staged_reports(staged: &mut [StagedReport]) -> Result<(), String> {
    for item in staged.iter_mut() {
        if let Some(writer) = item.writer.take() {
            {
                let mut guard = writer
                    .lock()
                    .map_err(|_| "report writer lock poisoned".to_string())?;
                guard.flush().map_err(|e| {
                    format!("failed to flush report '{}': {e}", item.dest.display())
                })?;
            }
            drop(writer);
        }
    }
    for item in staged.iter() {
        if let Err(err) = std::fs::rename(&item.tmp_path, &item.dest) {
            #[cfg(windows)]
            if item.dest.exists() && std::fs::remove_file(&item.dest).is_ok() {
                if let Err(err2) = std::fs::rename(&item.tmp_path, &item.dest) {
                    return Err(format!(
                        "failed to finalize report '{}': {err2}",
                        item.dest.display()
                    ));
                }
                continue;
            }
            return Err(format!(
                "failed to finalize report '{}': {err}",
                item.dest.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn cleanup_failed_reports(staged: &mut [StagedReport]) {
    for item in staged.iter_mut() {
        item.writer.take();
        let _ = std::fs::remove_file(&item.tmp_path);
        let _ = std::fs::remove_file(&item.dest);
    }
}

pub(crate) struct BaselineCollectorReporter<'a> {
    inner: Box<dyn Reporter + 'a>,
    tracker: veripii_core::BaselineFingerprintTracker,
    entries: Arc<Mutex<Vec<veripii_core::BaselineEntry>>>,
}

impl<'a> BaselineCollectorReporter<'a> {
    pub(crate) fn new(
        inner: Box<dyn Reporter + 'a>,
        entries: Arc<Mutex<Vec<veripii_core::BaselineEntry>>>,
        key: veripii_core::BaselineKey,
    ) -> Self {
        Self {
            inner,
            tracker: veripii_core::BaselineFingerprintTracker::new(key),
            entries,
        }
    }
}

impl Reporter for BaselineCollectorReporter<'_> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if finding.verdict != Verdict::Ignored {
            let (fp, norm_path) = self.tracker.fingerprint_for(finding);
            if matches!(
                finding.verdict,
                Verdict::HardBlock | Verdict::Block | Verdict::Warn
            ) {
                let mut guard = self.entries.lock().map_err(|_| {
                    ReportError::Io(std::io::Error::other("baseline collector lock poisoned"))
                })?;
                guard.push(veripii_core::BaselineEntry {
                    fingerprint: fp,
                    rule_id: finding.rule_id.clone(),
                    path: norm_path,
                });
            }
        }
        self.inner.write_finding(finding)
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        self.inner.finish(summary)
    }
}
