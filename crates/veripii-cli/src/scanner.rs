//! The scanner shared by the agent hook and the MCP server: rules loaded once,
//! text and files scanned in memory, findings kept without their values.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

use veripii_core::{
    Finding, NameEmailLineMode, NoopVerifier, PathIgnoreRule, ProgressEvent, ProgressSink,
    ReportError, Reporter, ScanConfig, ScanEngine, ScanSummary, ScanUnit, Source, SourceError,
    Verdict,
};
use veripii_sources::StdinSource;

use crate::commands::load_effective_rules_exact;

/// Containers with these documents, archives and tables are opened and judged
/// by what is inside, so the `binary.*` rule for the file type itself is off.
/// Unopened database dumps and backups keep theirs; opened data-lake
/// containers (`Avro`, `ORC`, `Arrow`/`Feather`) are checked by content
/// rather than blindly blocked by `binary.database_backup`.
const BINARY_RULES_KEPT: &[&str] = &["binary.pg_dump", "binary.database_backup"];

fn read_head_is_datalake(path: &Path) -> bool {
    use std::io::Read as _;
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut head = [0u8; 512];
    let Ok(n) = file.take(512).read(&mut head) else {
        return false;
    };
    veripii_sources::is_datalake_container(path, &head[..n])
}

#[derive(Clone, Default)]
pub(crate) struct ScannerOverrides {
    pub(crate) no_ocr: bool,
    pub(crate) no_scan_filenames: bool,
    pub(crate) no_extract_containers: bool,
    pub(crate) decode_base64: bool,
    pub(crate) preset: Option<veripii_rules::ScanPreset>,
    pub(crate) only: Vec<String>,
    pub(crate) exclude: Vec<String>,
    pub(crate) no_path_ignores: bool,
    pub(crate) name_email_line: Option<NameEmailLineMode>,
}

pub(crate) struct Scanner {
    engine: ScanEngine,
    config: ScanConfig,
    pub(crate) extract_containers: bool,
    pub(crate) ocr_enabled: bool,
}

/// Units already built in memory; the engine reads them once.
struct Units(Mutex<Option<Vec<ScanUnit>>>);

impl Source for Units {
    fn name(&self) -> &'static str {
        "agent-hook"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let units = self
            .0
            .lock()
            .ok()
            .and_then(|mut u| u.take())
            .ok_or_else(|| SourceError::Config("hook input was already consumed".to_string()))?;
        Ok(Box::new(units.into_iter().map(Ok)))
    }
}

struct NoProgress;
impl ProgressSink for NoProgress {
    fn emit(&self, _event: ProgressEvent) {}
}

/// A blocking finding: rule id, the place inside a document, line.
pub(crate) type Found = (String, Option<String>, Option<u32>);

/// A finding without its value.
pub(crate) struct Hit {
    pub(crate) rule_id: String,
    pub(crate) category: String,
    pub(crate) verdict: Verdict,
    /// Inside a document, the part: `report.docx!/word/document.xml`.
    pub(crate) place: Option<String>,
    /// The file, for units that name one (a diff names several).
    pub(crate) path: String,
    pub(crate) line: Option<u32>,
    /// 1-based byte column of the match in its line.
    pub(crate) column: Option<u32>,
    /// Length of the match in bytes.
    pub(crate) length: usize,
}

impl Hit {
    pub(crate) fn blocks(&self) -> bool {
        matches!(self.verdict, Verdict::Block | Verdict::HardBlock)
    }
}

#[derive(Default)]
struct Collect {
    hits: Vec<Hit>,
    inline_allowed_count: usize,
}

impl Reporter for Collect {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if finding.inline_allowed == Some(true) {
            self.inline_allowed_count = self.inline_allowed_count.saturating_add(1);
            return Ok(());
        }
        if matches!(
            finding.verdict,
            Verdict::Block | Verdict::HardBlock | Verdict::Warn
        ) {
            let place = finding
                .location
                .container
                .is_some()
                .then(|| finding.location.path.display().to_string());
            self.hits.push(Hit {
                rule_id: finding.rule_id.clone(),
                category: finding.category.0.to_string(),
                verdict: finding.verdict,
                place,
                path: finding.location.path.display().to_string(),
                line: finding.location.line,
                column: finding.location.column,
                length: finding.redacted.length,
            });
        }
        Ok(())
    }

    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        Ok(())
    }
}

pub(crate) struct Scan {
    /// Blocking findings, as the hook reports them.
    pub(crate) found: Vec<Found>,
    /// Every finding that is not allowed, warnings included.
    pub(crate) hits: Vec<Hit>,
    /// Count of findings suppressed via inline `veripii:allow`.
    pub(crate) inline_allowed_count: usize,
    /// Parts that were not read, as (place, reason).
    pub(crate) skipped: Vec<(String, String)>,
    /// Whether at least one text unit was read from this source.
    pub(crate) saw_content: bool,
}

impl Scan {
    pub(crate) fn describe(&self) -> String {
        let mut items: Vec<String> = Vec::new();
        for (rule, place, line) in &self.found {
            let item = match (place, line) {
                (Some(place), Some(line)) => format!("{rule} ({place}, line {line})"),
                (Some(place), None) => format!("{rule} ({place})"),
                (None, Some(line)) => format!("{rule} (line {line})"),
                (None, None) => rule.clone(),
            };
            if !items.contains(&item) {
                items.push(item);
            }
        }
        let more = items.len().saturating_sub(10);
        items.truncate(10);
        let mut text = items.join(", ");
        if more > 0 {
            text.push_str(&format!(" and {more} more"));
        }
        text
    }
}

impl Scanner {
    #[allow(dead_code)]
    pub(crate) fn new(cwd: &Path, explicit_config: Option<&Path>) -> Result<Self, String> {
        Self::new_with_overrides(cwd, explicit_config, ScannerOverrides::default())
    }

    pub(crate) fn new_with_overrides(
        cwd: &Path,
        explicit_config: Option<&Path>,
        overrides: ScannerOverrides,
    ) -> Result<Self, String> {
        // The config belongs to the project the agent works in.
        let project_config = cwd.join("veripii.toml");
        let config_path = explicit_config
            .map(Path::to_path_buf)
            .or_else(|| project_config.exists().then_some(project_config));
        let (file_cfg, cats, all_rules) = load_effective_rules_exact(config_path.as_deref())?;
        let scanner = Self::from_loaded_config(file_cfg, cats, all_rules, overrides)?;
        veripii_sources::set_ocr_enabled(scanner.ocr_enabled);
        Ok(scanner)
    }

    /// Builds a fail-closed full-rule `Scanner` using compiled-in default rules
    /// AND custom `[[rules]]` from `veripii.toml`, while ignoring any `preset` or
    /// overrides of built-in `categories` in `veripii.toml`, for zero-leak masking of paths,
    /// branches, and Git authors. It reads only short texts, never images, and
    /// leaves the OCR switch of the process alone: that belongs to the scan.
    pub(crate) fn new_full_masker(
        cwd: &Path,
        explicit_config: Option<&Path>,
    ) -> Result<Self, String> {
        let project_config = cwd.join("veripii.toml");
        let config_path = explicit_config
            .map(Path::to_path_buf)
            .or_else(|| project_config.exists().then_some(project_config));
        let (mut file_cfg, _, _) = load_effective_rules_exact(config_path.as_deref())?;
        file_cfg.scan.preset = None;
        // Overrides of built-in categories are ignored, but categories that the
        // config defines itself stay: its custom `[[rules]]` may refer to them.
        let (builtin_cats, _) = veripii_rules::load_default_rules_and_categories();
        file_cfg.categories.retain(|id, _| {
            veripii_core::CategoryRegistry::get(
                &builtin_cats,
                &veripii_core::CategoryId::new(id.clone()),
            )
            .is_none()
        });
        let (cats, all_rules) = crate::commands::validate_rules(&file_cfg)?;
        let overrides = ScannerOverrides {
            no_ocr: true,
            no_scan_filenames: false,
            no_extract_containers: true,
            decode_base64: false,
            preset: None,
            only: Vec::new(),
            exclude: Vec::new(),
            no_path_ignores: true,
            name_email_line: Some(NameEmailLineMode::Block),
        };
        Self::from_loaded_config(file_cfg, cats, all_rules, overrides)
            .map(|s| s.without_exclude_paths())
    }

    /// Must not change any state of the process: maskers are built here too.
    fn from_loaded_config(
        file_cfg: veripii_rules::config::VeripiiConfig,
        cats: veripii_core::DefaultCategoryRegistry,
        all_rules: Vec<veripii_core::Rule>,
        overrides: ScannerOverrides,
    ) -> Result<Self, String> {
        let parsed_cfg_preset = file_cfg
            .scan
            .preset
            .as_deref()
            .and_then(veripii_rules::ScanPreset::parse);
        let effective_preset = overrides.preset.or(parsed_cfg_preset);
        let preset_defaults = effective_preset
            .map(veripii_rules::ScanPreset::scan_defaults)
            .unwrap_or_default();
        let custom_rule_ids: Vec<String> = file_cfg.rules.iter().map(|r| r.id.clone()).collect();
        let analyzers = veripii_rules::filter_analyzers_with_preset(
            all_rules.clone(),
            &cats,
            &overrides.only,
            effective_preset,
            &custom_rule_ids,
            &overrides.exclude,
        )?;
        let rules = analyzers.rules;
        let name_email_line = match overrides.name_email_line {
            Some(mode) => mode,
            None => match file_cfg.scan.name_email_line.as_deref() {
                Some("block") => NameEmailLineMode::Block,
                Some("warn") => NameEmailLineMode::Warn,
                Some("off") => NameEmailLineMode::Off,
                Some(_) => return Err("invalid scan.name_email_line in config".to_string()),
                None => preset_defaults
                    .name_email_line
                    .unwrap_or(NameEmailLineMode::Block),
            },
        };
        let extract_containers =
            !overrides.no_extract_containers && file_cfg.scan.extract_containers.unwrap_or(true);
        let ocr_enabled = if overrides.no_ocr {
            false
        } else {
            file_cfg.scan.ocr.unwrap_or(true)
        };
        let scan_filenames = if overrides.no_scan_filenames {
            false
        } else {
            file_cfg.scan.scan_filenames.unwrap_or(true)
        };
        let enabled_binary_rules = extract_containers.then(|| {
            BINARY_RULES_KEPT
                .iter()
                .map(|r| r.to_string())
                .collect::<HashSet<_>>()
        });
        let allowlist_key = crate::global_config::load_allowlist_key(&file_cfg.allowlist)?;
        let config = ScanConfig {
            enabled_binary_rules,
            enabled_composite_rules: Some(analyzers.enabled_composite_rules),
            exclude_paths: file_cfg.scan.exclude_paths,
            custom_synthetic_values: file_cfg.allowlist.synthetic_values,
            custom_synthetic_hashes: file_cfg.allowlist.value_hashes.into_iter().collect(),
            allowlist_key,
            decode_base64: overrides.decode_base64
                || file_cfg
                    .scan
                    .decode_base64
                    .unwrap_or(preset_defaults.decode_base64),
            builtin_path_ignores: file_cfg.scan.builtin_path_ignores.unwrap_or(true),
            no_path_ignores: overrides.no_path_ignores,
            path_ignores: file_cfg
                .scan
                .path_ignores
                .into_iter()
                .map(|pi| PathIgnoreRule {
                    paths: pi.paths,
                    rules: pi.rules,
                    reason: pi.reason,
                })
                .collect(),
            name_email_line,
            // Hidden lines are taken from the findings: every one is needed.
            max_findings_per_file: 0,
            scan_filenames,
            ..ScanConfig::default()
        };
        let engine = ScanEngine::new(rules, veripii_validators::default_validators())
            .with_all_rules_context(&all_rules);
        Ok(Self {
            engine,
            config,
            extract_containers,
            ocr_enabled,
        })
    }

    /// Scans `content` with a collector that retains every finding regardless of
    /// `verdict` (`Ignored`, `SuppressedByAi`, `baseline`) or `inline_allowed`,
    /// for Zero-Leak masking in interactive previews and diffs.
    /// Scans a single file on disk using `FsSource` with the same size limits
    /// and container extraction as `scan fs` (10 MiB text chunks, 512 MiB
    /// containers). When container extraction is enabled, archives and
    /// databases are judged by their contents and only `binary.pg_dump` and
    /// `binary.database_backup` alert on their own.
    pub(crate) fn scan_file(&self, path: &Path) -> Result<Scan, String> {
        struct RecordingSource {
            inner: veripii_sources::FsSource,
            skipped: std::sync::Arc<Mutex<Vec<(String, String)>>>,
            saw_content: std::sync::Arc<std::sync::atomic::AtomicBool>,
            opened_datalake_path: Option<std::path::PathBuf>,
        }
        impl Source for RecordingSource {
            fn name(&self) -> &'static str {
                "watch"
            }

            fn stream(
                &self,
            ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError>
            {
                let skipped = std::sync::Arc::clone(&self.skipped);
                let saw_content = std::sync::Arc::clone(&self.saw_content);
                let opened_datalake_path = self.opened_datalake_path.clone();
                let iter = self.inner.stream()?.filter_map(move |item| match item {
                    Ok(ScanUnit::BinaryArtifact {
                        detected_kind: veripii_core::BinaryKind::DatabaseBackup,
                        ref location,
                        ..
                    }) if opened_datalake_path.as_deref() == Some(location.path.as_path()) => None,
                    Ok(ScanUnit::Skipped {
                        ref location,
                        ref reason,
                    }) => {
                        if let Ok(mut list) = skipped.lock() {
                            list.push((location.path.display().to_string(), reason.clone()));
                        }
                        Some(item)
                    }
                    Ok(ScanUnit::Text { .. }) => {
                        saw_content.store(true, std::sync::atomic::Ordering::Relaxed);
                        Some(item)
                    }
                    other => Some(other),
                });
                Ok(Box::new(iter))
            }
        }

        let skipped = std::sync::Arc::new(Mutex::new(Vec::new()));
        let saw_content = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let opened_datalake_path =
            (self.extract_containers && read_head_is_datalake(path)).then(|| path.to_path_buf());
        let source = RecordingSource {
            inner: veripii_sources::FsSource::new(path, None)
                .extract_containers(self.extract_containers),
            skipped: std::sync::Arc::clone(&skipped),
            saw_content: std::sync::Arc::clone(&saw_content),
            opened_datalake_path,
        };
        let mut collect = Collect::default();
        let summary = self
            .engine
            .run(
                &source,
                &NoopVerifier,
                &NoProgress,
                &mut collect,
                &self.config,
            )
            .map_err(|_| "scan failed".to_string())?;
        if summary.scan_errors > 0 {
            return Err("scan failed".to_string());
        }
        let found = collect
            .hits
            .iter()
            .filter(|h| h.blocks())
            .map(|h| (h.rule_id.clone(), h.place.clone(), h.line))
            .collect();
        let skipped = skipped.lock().map(|l| l.clone()).unwrap_or_default();
        Ok(Scan {
            found,
            hits: collect.hits,
            inline_allowed_count: collect.inline_allowed_count,
            skipped,
            saw_content: saw_content.load(std::sync::atomic::Ordering::Relaxed),
        })
    }

    pub(crate) fn scan_all_spans_for_masking(
        &self,
        content: &[u8],
        name: &Path,
    ) -> Result<Vec<Hit>, String> {
        self.scan_all_spans_with_config(content, name, &self.config)
    }

    fn scan_all_spans_with_config(
        &self,
        content: &[u8],
        name: &Path,
        config: &ScanConfig,
    ) -> Result<Vec<Hit>, String> {
        let units =
            StdinSource::from_reader_with(content, name.to_path_buf(), self.extract_containers)
                .map_err(|e| format!("cannot read input: {e}"))?;
        let has_skipped = units.iter().any(|u| matches!(u, ScanUnit::Skipped { .. }));
        if has_skipped {
            return Err("file could not be fully scanned as text".to_string());
        }
        struct AllSpans {
            hits: Vec<Hit>,
        }
        impl Reporter for AllSpans {
            fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
                let place = finding
                    .location
                    .container
                    .is_some()
                    .then(|| finding.location.path.display().to_string());
                self.hits.push(Hit {
                    rule_id: finding.rule_id.clone(),
                    category: finding.category.0.to_string(),
                    verdict: finding.verdict,
                    place,
                    path: finding.location.path.display().to_string(),
                    line: finding.location.line,
                    column: finding.location.column,
                    length: finding.redacted.length,
                });
                Ok(())
            }

            fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
                Ok(())
            }
        }
        let mut collector = AllSpans { hits: Vec::new() };
        let source = Units(Mutex::new(Some(units)));
        self.engine
            .run(&source, &NoopVerifier, &NoProgress, &mut collector, config)
            .map_err(|e| format!("scan failed: {e}"))?;
        Ok(collector.hits)
    }

    pub(crate) fn scan(&self, content: &[u8], name: &Path) -> Result<Scan, String> {
        let mut units =
            StdinSource::from_reader_with(content, name.to_path_buf(), self.extract_containers)
                .map_err(|e| format!("cannot read input: {e}"))?;
        if self.extract_containers && veripii_sources::is_datalake_container(name, content) {
            units.retain(|u| {
                !matches!(
                    u,
                    ScanUnit::BinaryArtifact {
                        detected_kind: veripii_core::BinaryKind::DatabaseBackup,
                        location,
                        ..
                    } if location.path == name
                )
            });
        }
        self.scan_units(units)
    }

    /// Clears `exclude_paths` so non-filesystem sources (such as clipboard text
    /// scanned under a virtual name like `clipboard.txt`) are never skipped.
    pub(crate) fn without_exclude_paths(mut self) -> Self {
        self.config.exclude_paths.clear();
        self
    }

    /// Masks any PII/PCI inside directory names or filenames across all
    /// components of `path` by replacing matched spans with `[REDACTED]`.
    pub(crate) fn mask_path(&self, path: &Path) -> String {
        mask_path_with(&[self], path)
    }

    /// Byte ranges of `original` that this scanner wants hidden. `None` means
    /// that the ranges are not certain and all of `original` must be hidden.
    fn mask_spans(
        &self,
        scan_bytes: &[u8],
        original: &str,
        virtual_path: &Path,
    ) -> Option<Vec<(usize, usize)>> {
        let mut masking_cfg = self.config.clone();
        masking_cfg.exclude_paths.clear();
        masking_cfg.path_ignores.clear();
        masking_cfg.builtin_path_ignores = false;
        masking_cfg.no_path_ignores = true;
        let hits = self
            .scan_all_spans_with_config(scan_bytes, virtual_path, &masking_cfg)
            .ok()?;
        if !hits.is_empty() && scan_bytes.len() != original.len() {
            return None;
        }
        hits.iter()
            .map(|hit| {
                if hit.rule_id.starts_with("composite.") || hit.line != Some(1) || hit.length == 0 {
                    return None;
                }
                let start = (hit.column? as usize).checked_sub(1)?;
                let end = start.checked_add(hit.length)?;
                // `get` also refuses a range outside the text or inside a character.
                original.get(start..end).map(|_| (start, end))
            })
            .collect()
    }
}

/// Masks any PII/PCI inside an arbitrary text string (such as a Git author,
/// branch name, or subject label) by stripping control/bidi characters first
/// and then replacing the spans matched by any of `scanners` with `[REDACTED]`.
pub(crate) fn mask_text_with(scanners: &[&Scanner], text: &str) -> String {
    let clean = crate::git_blame::sanitize_git_text(text);
    mask_spans_with(scanners, clean.as_bytes(), &clean, Path::new("text.txt"))
}

/// `Scanner::mask_path` with the spans matched by any of `scanners`.
pub(crate) fn mask_path_with(scanners: &[&Scanner], path: &Path) -> String {
    let mut out = String::new();
    let mut need_sep = false;
    for comp in path.components() {
        match comp {
            std::path::Component::Prefix(p) => {
                out.push_str(&p.as_os_str().to_string_lossy());
                need_sep = false;
            }
            std::path::Component::RootDir => {
                out.push(std::path::MAIN_SEPARATOR);
                need_sep = false;
            }
            std::path::Component::CurDir => {
                if need_sep {
                    out.push(std::path::MAIN_SEPARATOR);
                }
                out.push('.');
                need_sep = true;
            }
            std::path::Component::ParentDir => {
                if need_sep {
                    out.push(std::path::MAIN_SEPARATOR);
                }
                out.push_str("..");
                need_sep = true;
            }
            std::path::Component::Normal(os_str) => {
                if need_sep {
                    out.push(std::path::MAIN_SEPARATOR);
                }
                let raw = os_str.to_string_lossy();
                out.push_str(&mask_path_component(scanners, &raw));
                need_sep = true;
            }
        }
    }
    out
}

fn mask_path_component(scanners: &[&Scanner], component: &str) -> String {
    let clean = crate::git_blame::sanitize_git_text(component);
    let normalized = veripii_core::normalize_component_for_scan(&clean);
    mask_spans_with(scanners, &normalized, &clean, Path::new("filename.txt"))
}

/// Every scanner reads the same original text, and the spans are merged before
/// anything is replaced. Masking step by step would let one rule destroy a part
/// of the text that another rule needs for its match, and leave the rest visible.
fn mask_spans_with(
    scanners: &[&Scanner],
    scan_bytes: &[u8],
    original: &str,
    virtual_path: &Path,
) -> String {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for scanner in scanners {
        match scanner.mask_spans(scan_bytes, original, virtual_path) {
            Some(spans) => ranges.extend(spans),
            None => return "[REDACTED]".to_string(),
        }
    }
    ranges.sort_unstable();
    let mut masked = String::with_capacity(original.len());
    let mut hidden_to = 0usize;
    for (idx, (start, end)) in ranges.into_iter().enumerate() {
        // Overlapping, nested and touching spans share one marker.
        if idx == 0 || start > hidden_to {
            masked.push_str(&original[hidden_to..start]);
            masked.push_str("[REDACTED]");
        }
        hidden_to = hidden_to.max(end);
    }
    masked.push_str(&original[hidden_to..]);
    masked
}

impl Scanner {
    /// Checks whether `path` is excluded by `exclude_paths` in the loaded config.
    /// Fails closed (returns `true`) if glob compilation or matching fails.
    pub(crate) fn is_excluded(&self, path: &Path) -> bool {
        veripii_core::is_path_excluded(path, &self.config.exclude_paths).unwrap_or(true)
    }

    /// Scans units built elsewhere, such as the files of a diff.
    pub(crate) fn scan_units(&self, units: Vec<ScanUnit>) -> Result<Scan, String> {
        let skipped = units
            .iter()
            .filter_map(|u| match u {
                ScanUnit::Skipped { location, reason } => {
                    Some((location.path.display().to_string(), reason.clone()))
                }
                _ => None,
            })
            .collect();
        let saw_content = units.iter().any(|u| matches!(u, ScanUnit::Text { .. }));
        let mut collect = Collect::default();
        let summary = self
            .engine
            .run(
                &Units(Mutex::new(Some(units))),
                &NoopVerifier,
                &NoProgress,
                &mut collect,
                &self.config,
            )
            .map_err(|_| "scan failed".to_string())?;
        if summary.scan_errors > 0 {
            return Err("scan failed".to_string());
        }
        let found = collect
            .hits
            .iter()
            .filter(|h| h.blocks())
            .map(|h| (h.rule_id.clone(), h.place.clone(), h.line))
            .collect();
        Ok(Scan {
            found,
            hits: collect.hits,
            inline_allowed_count: collect.inline_allowed_count,
            skipped,
            saw_content,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_uses_project_config_and_ignores_unrelated_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        assert!(scanner.extract_containers);

        std::fs::write(
            dir.path().join("veripii.toml"),
            "[scan]\nextract_containers = false\n",
        )
        .unwrap();
        let scanner_off = Scanner::new(dir.path(), None).unwrap();
        assert!(!scanner_off.extract_containers);
    }

    #[test]
    fn scanner_overrides_disable_ocr_and_scan_filenames() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("veripii.toml"),
            "[scan]\nocr = true\nscan_filenames = true\n",
        )
        .unwrap();
        let scanner = Scanner::new_with_overrides(
            dir.path(),
            None,
            ScannerOverrides {
                no_ocr: true,
                no_scan_filenames: true,
                ..ScannerOverrides::default()
            },
        )
        .unwrap();
        assert!(!scanner.config.scan_filenames);
        assert!(!scanner.ocr_enabled);
        veripii_sources::set_ocr_enabled(true);
    }

    /// The OCR switch belongs to the whole process, and other tests set it at the
    /// same time, so the check runs alone in a process of its own.
    #[test]
    fn building_a_masker_keeps_the_ocr_switch() {
        const CHILD: &str = "VERIPII_TEST_OCR_SWITCH_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "scanner::tests::building_a_masker_keeps_the_ocr_switch",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{stdout}");
            assert!(stdout.contains("1 passed"), "{stdout}");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("veripii.toml");
        for text in ["", "[scan]\nocr = true\n", "[scan]\nocr = false\n"] {
            std::fs::write(&config, text).unwrap();
            for enabled in [true, false] {
                veripii_sources::set_ocr_enabled(enabled);
                Scanner::new_full_masker(dir.path(), None).unwrap();
                assert_eq!(veripii_sources::ocr_enabled(), enabled, "{text:?}");
                crate::git_blame::build_full_masker(dir.path(), Some(&config)).unwrap();
                assert_eq!(veripii_sources::ocr_enabled(), enabled, "{text:?}");
            }
        }
    }
}
