use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::Finding;
use crate::sensitive::{hash_redacted_line, stable_sarif_fingerprint};

pub const BASELINE_VERSION: u32 = 1;

/// A single zero-leak finding entry stored in a baseline JSON file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineEntry {
    pub fingerprint: String,
    pub rule_id: String,
    pub path: String,
}

/// Serialized representation of a zero-leak baseline JSON file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineFile {
    pub version: u32,
    pub entries: Vec<BaselineEntry>,
}

/// Errors returned when loading, validating, or saving a baseline file.
#[derive(Debug, Error)]
pub enum BaselineError {
    #[error("failed to access baseline file: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid baseline JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported baseline version {0} (expected {BASELINE_VERSION})")]
    UnsupportedVersion(u32),
    #[error("invalid baseline entry: {0}")]
    InvalidEntry(String),
}

impl BaselineFile {
    /// Creates a normalized, sorted, deduplicated baseline file at [`BASELINE_VERSION`].
    pub fn new(mut entries: Vec<BaselineEntry>) -> Self {
        normalize_entries(&mut entries);
        Self {
            version: BASELINE_VERSION,
            entries,
        }
    }

    /// Parses and validates a baseline JSON document.
    pub fn from_json_str(s: &str) -> Result<Self, BaselineError> {
        let file: Self = serde_json::from_str(s)?;
        if file.version != BASELINE_VERSION {
            return Err(BaselineError::UnsupportedVersion(file.version));
        }
        for (idx, entry) in file.entries.iter().enumerate() {
            if entry.fingerprint.trim().is_empty() {
                return Err(BaselineError::InvalidEntry(format!(
                    "entry {idx} has empty fingerprint"
                )));
            }
            if entry.rule_id.trim().is_empty() {
                return Err(BaselineError::InvalidEntry(format!(
                    "entry {idx} has empty rule_id"
                )));
            }
            if entry.path.trim().is_empty() {
                return Err(BaselineError::InvalidEntry(format!(
                    "entry {idx} has empty path"
                )));
            }
        }
        Ok(file)
    }

    /// Loads and validates a baseline JSON file from disk.
    pub fn load(path: &Path) -> Result<Self, BaselineError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_json_str(&content)
    }

    /// Serializes a sorted, deduplicated copy of the baseline to pretty JSON with trailing newline.
    pub fn to_json_pretty(&self) -> Result<String, BaselineError> {
        let normalized = Self::new(self.entries.clone());
        let mut out = serde_json::to_string_pretty(&normalized)?;
        out.push('\n');
        Ok(out)
    }

    /// Atomically writes the baseline JSON file via a temporary file in the target directory.
    pub fn save(&self, path: &Path) -> Result<(), BaselineError> {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to write baseline to symlink '{}'", path.display()),
                )
                .into());
            }
            if meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("baseline path '{}' is a directory", path.display()),
                )
                .into());
            }
        }
        let content = self.to_json_pretty()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
        let pid = std::process::id();
        for attempt in 0u32..1000 {
            let tmp_path = parent.join(format!(".veripii-baseline-{pid}-{attempt}.tmp"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
            {
                Ok(mut file) => {
                    let write_res = (|| -> std::io::Result<()> {
                        file.write_all(content.as_bytes())?;
                        file.sync_all()?;
                        Ok(())
                    })();
                    drop(file);
                    if let Err(err) = write_res {
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err(err.into());
                    }
                    if let Err(err) = std::fs::rename(&tmp_path, path) {
                        #[cfg(windows)]
                        {
                            let is_regular_existing = std::fs::symlink_metadata(path)
                                .map(|m| !m.file_type().is_symlink() && !m.is_dir())
                                .unwrap_or(false);
                            if is_regular_existing
                                && std::fs::remove_file(path).is_ok()
                                && std::fs::rename(&tmp_path, path).is_ok()
                            {
                                return Ok(());
                            }
                        }
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err(err.into());
                    }
                    return Ok(());
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "failed to allocate temporary baseline file in '{}'",
                parent.display()
            ),
        )
        .into())
    }
}

fn normalize_entries(entries: &mut Vec<BaselineEntry>) {
    entries.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    let mut seen = HashSet::with_capacity(entries.len());
    entries.retain(|entry| seen.insert(entry.fingerprint.clone()));
}

/// Fast runtime lookup table of baselined finding fingerprints.
#[derive(Debug, Clone, Default)]
pub struct Baseline {
    fingerprints: HashSet<String>,
}

impl Baseline {
    /// Builds a runtime [`Baseline`] from a parsed [`BaselineFile`].
    pub fn from_file(file: &BaselineFile) -> Self {
        let fingerprints = file.entries.iter().map(|e| e.fingerprint.clone()).collect();
        Self { fingerprints }
    }

    /// Loads a baseline JSON file from disk into a runtime [`Baseline`].
    pub fn load(path: &Path) -> Result<Self, BaselineError> {
        let file = BaselineFile::load(path)?;
        Ok(Self::from_file(&file))
    }

    /// Returns `true` if `fingerprint` is present in the baseline.
    pub fn contains(&self, fingerprint: &str) -> bool {
        self.fingerprints.contains(fingerprint)
    }

    /// Returns the number of unique fingerprints in the baseline.
    pub fn len(&self) -> usize {
        self.fingerprints.len()
    }

    /// Returns `true` if the baseline contains no fingerprints.
    pub fn is_empty(&self) -> bool {
        self.fingerprints.is_empty()
    }
}

fn strip_cwd_prefix(path: &Path) -> std::borrow::Cow<'_, str> {
    if path.is_absolute()
        && let Ok(cwd) = std::env::current_dir()
    {
        if let Ok(rel) = path.strip_prefix(&cwd) {
            return std::borrow::Cow::Owned(rel.to_string_lossy().into_owned());
        }
        if let Ok(canon_cwd) = cwd.canonicalize()
            && let Ok(rel) = path.strip_prefix(&canon_cwd)
        {
            return std::borrow::Cow::Owned(rel.to_string_lossy().into_owned());
        }
    }
    path.to_string_lossy()
}

fn normalize_baseline_path_str(raw: &str, is_windows: bool) -> String {
    let slash: std::borrow::Cow<'_, str> = if is_windows {
        std::borrow::Cow::Owned(raw.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    let has_root = slash.starts_with('/');
    let parts: Vec<&str> = slash
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if parts.is_empty() {
        if has_root {
            "/".to_string()
        } else {
            slash.into_owned()
        }
    } else if has_root {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

/// Normalizes a finding path for baseline fingerprinting and display, matching SARIF path normalization.
pub fn normalize_baseline_path(path: &Path) -> String {
    let stripped = strip_cwd_prefix(path);
    normalize_baseline_path_str(&stripped, cfg!(windows))
}

/// Computes deterministic, line-number-independent baseline fingerprints for findings in stream order.
#[derive(Debug, Default)]
pub struct BaselineFingerprintTracker {
    occ_counts: HashMap<(String, String, String), usize>,
}

impl BaselineFingerprintTracker {
    /// Returns `(fingerprint, normalized_path)` for `finding`, incrementing the occurrence index
    /// for `(rule_id, normalized_path, redacted_line_hash)`.
    pub fn fingerprint_for(&mut self, finding: &Finding) -> (String, String) {
        let norm_path = normalize_baseline_path(&finding.location.path);
        let line_hash = finding
            .redacted_line_hash
            .clone()
            .unwrap_or_else(|| hash_redacted_line(&finding.rule_id));
        let occ_entry = self
            .occ_counts
            .entry((
                finding.rule_id.clone(),
                norm_path.clone(),
                line_hash.clone(),
            ))
            .or_insert(0);
        let occ_idx = *occ_entry;
        *occ_entry += 1;
        let fp = stable_sarif_fingerprint(&finding.rule_id, &norm_path, occ_idx, &line_hash);
        (fp, norm_path)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::category::CategoryId;
    use crate::model::{Location, Verdict};
    use crate::sensitive::{RedactedMatch, SensitiveText};

    use super::*;

    fn sample_finding(path: &str, rule_id: &str, redacted_line: &str) -> Finding {
        let secret = SensitiveText::new("dummy");
        Finding {
            rule_id: rule_id.to_string(),
            category: CategoryId::PCI,
            verdict: Verdict::HardBlock,
            location: Location {
                path: PathBuf::from(path),
                line: Some(10),
                column: Some(1),
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            redacted: RedactedMatch::from_raw(rule_id, &secret, false),
            ai_decision: None,
            suppression_reason: None,
            inline_allowed: None,
            redacted_line_hash: Some(hash_redacted_line(redacted_line)),
            rule_description: None,
            rule_base_verdict: None,
        }
    }

    #[test]
    fn baseline_file_roundtrip_sorts_and_deduplicates() {
        let file = BaselineFile::new(vec![
            BaselineEntry {
                fingerprint: "fp2".to_string(),
                rule_id: "pci.pan".to_string(),
                path: "src/b.rs".to_string(),
            },
            BaselineEntry {
                fingerprint: "fp1".to_string(),
                rule_id: "contact.email".to_string(),
                path: "src/a.rs".to_string(),
            },
            BaselineEntry {
                fingerprint: "fp1".to_string(),
                rule_id: "contact.email".to_string(),
                path: "src/a.rs".to_string(),
            },
        ]);
        assert_eq!(file.version, BASELINE_VERSION);
        assert_eq!(file.entries.len(), 2);
        assert_eq!(file.entries[0].path, "src/a.rs");
        assert_eq!(file.entries[1].path, "src/b.rs");

        let json = file.to_json_pretty().unwrap();
        let parsed = BaselineFile::from_json_str(&json).unwrap();
        assert_eq!(parsed, file);

        let runtime = Baseline::from_file(&parsed);
        assert_eq!(runtime.len(), 2);
        assert!(runtime.contains("fp1"));
        assert!(runtime.contains("fp2"));
        assert!(!runtime.contains("fp3"));
    }

    #[test]
    fn baseline_file_rejects_bad_version_empty_fields_and_unknown_fields() {
        let bad_ver = r#"{"version": 99, "entries": []}"#;
        assert!(matches!(
            BaselineFile::from_json_str(bad_ver),
            Err(BaselineError::UnsupportedVersion(99))
        ));

        let empty_fp =
            r#"{"version": 1, "entries": [{"fingerprint": "", "rule_id": "a", "path": "b"}]}"#;
        assert!(matches!(
            BaselineFile::from_json_str(empty_fp),
            Err(BaselineError::InvalidEntry(_))
        ));

        let empty_rule =
            r#"{"version": 1, "entries": [{"fingerprint": "abc", "rule_id": "  ", "path": "b"}]}"#;
        assert!(matches!(
            BaselineFile::from_json_str(empty_rule),
            Err(BaselineError::InvalidEntry(_))
        ));

        let empty_path =
            r#"{"version": 1, "entries": [{"fingerprint": "abc", "rule_id": "a", "path": ""}]}"#;
        assert!(matches!(
            BaselineFile::from_json_str(empty_path),
            Err(BaselineError::InvalidEntry(_))
        ));

        let unknown = r#"{"version": 1, "entries": [], "extra": true}"#;
        assert!(matches!(
            BaselineFile::from_json_str(unknown),
            Err(BaselineError::Json(_))
        ));
    }

    #[test]
    fn normalize_baseline_path_strips_dot_and_cwd() {
        assert_eq!(normalize_baseline_path(Path::new("./src/a.rs")), "src/a.rs");
        assert_eq!(
            normalize_baseline_path(Path::new("src/./sub/a.rs")),
            "src/sub/a.rs"
        );
        if let Ok(cwd) = std::env::current_dir() {
            let abs = cwd.join("src").join("a.rs");
            assert_eq!(normalize_baseline_path(&abs), "src/a.rs");
        }
    }

    #[test]
    fn fingerprint_tracker_increments_occurrence_index_and_ignores_line_number() {
        let mut tracker = BaselineFingerprintTracker::default();
        let f1 = sample_finding("./src/pay.rs", "pci.pan", "card=<REDACTED>");
        let mut f2 = sample_finding("src/pay.rs", "pci.pan", "card=<REDACTED>");
        f2.location.line = Some(42);

        let (fp1, p1) = tracker.fingerprint_for(&f1);
        let (fp2, p2) = tracker.fingerprint_for(&f2);
        assert_eq!(p1, "src/pay.rs");
        assert_eq!(p2, "src/pay.rs");
        assert_ne!(fp1, fp2);

        let mut tracker_again = BaselineFingerprintTracker::default();
        let (fp1_moved, _) = tracker_again.fingerprint_for(&f2);
        assert_eq!(fp1, fp1_moved);
    }

    #[cfg(unix)]
    #[test]
    fn baseline_save_refuses_symlink_target() {
        let base = std::env::temp_dir().join(format!(
            "veripii-baseline-symlink-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let real_target = base.join("real.txt");
        std::fs::write(&real_target, "keep-me").unwrap();
        let link_path = base.join("baseline-link.json");
        std::os::unix::fs::symlink(&real_target, &link_path).unwrap();

        let file = BaselineFile::new(vec![]);
        let err = file.save(&link_path).unwrap_err();
        assert!(matches!(err, BaselineError::Io(_)));
        assert_eq!(std::fs::read_to_string(&real_target).unwrap(), "keep-me");

        let _ = std::fs::remove_dir_all(&base);
    }
}
