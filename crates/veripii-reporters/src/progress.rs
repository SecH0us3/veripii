use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressStyle};
use owo_colors::OwoColorize;
use veripii_core::{ProgressEvent, ProgressSink, Verdict};

#[derive(Default)]
struct ProgressState {
    units_scanned: u64,
    bytes_scanned: u64,
    by_category: BTreeMap<String, usize>,
    hard_blocks: usize,
    warns: usize,
    last_print: Option<Instant>,
}

impl ProgressState {
    fn format_categories(&self) -> String {
        if self.by_category.is_empty() {
            return "none".to_string();
        }
        self.by_category
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

pub struct TtyProgressSink {
    bar: ProgressBar,
    use_color: bool,
    state: Mutex<ProgressState>,
}

impl TtyProgressSink {
    pub fn new(use_color: bool) -> Self {
        let bar = ProgressBar::new_spinner();
        bar.set_style(
            ProgressStyle::with_template("{spinner:.cyan} {msg}")
                .unwrap_or_else(|_| ProgressStyle::default_spinner()),
        );
        bar.enable_steady_tick(Duration::from_millis(80));
        Self {
            bar,
            use_color,
            state: Mutex::new(ProgressState::default()),
        }
    }
}

impl ProgressSink for TtyProgressSink {
    fn emit(&self, event: ProgressEvent) {
        let mut st = self.state.lock().unwrap();
        match event {
            ProgressEvent::ScanStarted {
                source_name,
                effective_flags,
                ..
            } => {
                self.bar
                    .println(format!("[Config] source={source_name} {effective_flags}"));
                self.bar
                    .set_message(format!("[Pass 1/2] Scanning {source_name}..."));
            }
            ProgressEvent::UnitScanned {
                current_path,
                bytes_delta,
            } => {
                st.units_scanned += 1;
                st.bytes_scanned += bytes_delta;
                let mb = st.bytes_scanned as f64 / (1024.0 * 1024.0);
                let cats = st.format_categories();
                let status = if self.use_color {
                    format!(
                        "{} units={} ({:.2} MB) | {} | {} {} | {}",
                        "[Pass 1/2]".cyan().bold(),
                        st.units_scanned,
                        mb,
                        current_path.display(),
                        "BLOCK:".red().bold(),
                        st.hard_blocks,
                        cats.yellow()
                    )
                } else {
                    format!(
                        "[Pass 1/2] units={} ({:.2} MB) | {} | BLOCK:{} | {}",
                        st.units_scanned,
                        mb,
                        current_path.display(),
                        st.hard_blocks,
                        cats
                    )
                };
                self.bar.set_message(status);
            }
            ProgressEvent::FindingDetected { category, verdict } => {
                if !matches!(verdict, Verdict::Ignored | Verdict::SuppressedByAi) {
                    *st.by_category
                        .entry(category.as_str().to_string())
                        .or_insert(0) += 1;
                }
                match verdict {
                    Verdict::HardBlock | Verdict::Block => st.hard_blocks += 1,
                    Verdict::Warn => st.warns += 1,
                    _ => {}
                }
            }
            ProgressEvent::AiPhaseStarted { total_uncertain } => {
                self.bar.set_message(format!(
                    "[Pass 2/2] AI Decision Verification (0/{total_uncertain})..."
                ));
            }
            ProgressEvent::AiItemVerified {
                completed,
                total,
                decision,
            } => {
                self.bar.set_message(format!(
                    "[Pass 2/2] AI Decision Verification ({completed}/{total}, last={decision:?})"
                ));
            }
            ProgressEvent::Finished => {
                self.bar.finish_and_clear();
            }
        }
    }
}

pub struct CiLineProgressSink {
    use_color: bool,
    state: Mutex<ProgressState>,
}

impl CiLineProgressSink {
    pub fn new(use_color: bool) -> Self {
        Self {
            use_color,
            state: Mutex::new(ProgressState::default()),
        }
    }
}

impl ProgressSink for CiLineProgressSink {
    fn emit(&self, event: ProgressEvent) {
        let mut st = self.state.lock().unwrap();
        match event {
            ProgressEvent::ScanStarted {
                source_name,
                effective_flags,
                ..
            } => {
                let prefix = if self.use_color {
                    "[Pass 1/2]".cyan().to_string()
                } else {
                    "[Pass 1/2]".to_string()
                };
                eprintln!("[Config] source={source_name} {effective_flags}");
                eprintln!("{prefix} Deterministic scan started (source={source_name})");
                st.last_print = Some(Instant::now());
            }
            ProgressEvent::UnitScanned { bytes_delta, .. } => {
                st.units_scanned += 1;
                st.bytes_scanned += bytes_delta;
                let should_print = st
                    .last_print
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
                if should_print {
                    let mb = st.bytes_scanned as f64 / (1024.0 * 1024.0);
                    eprintln!(
                        "[Pass 1/2] Progress: units={} ({:.2} MB) | {}",
                        st.units_scanned,
                        mb,
                        st.format_categories()
                    );
                    st.last_print = Some(Instant::now());
                }
            }
            ProgressEvent::FindingDetected { category, verdict } => {
                if !matches!(verdict, Verdict::Ignored | Verdict::SuppressedByAi) {
                    *st.by_category
                        .entry(category.as_str().to_string())
                        .or_insert(0) += 1;
                }
                match verdict {
                    Verdict::HardBlock | Verdict::Block => st.hard_blocks += 1,
                    Verdict::Warn => st.warns += 1,
                    _ => {}
                }
            }
            ProgressEvent::AiPhaseStarted { total_uncertain } => {
                eprintln!(
                    "[Pass 2/2] AI Decision Verification started ({total_uncertain} uncertain)"
                );
            }
            ProgressEvent::AiItemVerified {
                completed,
                total,
                decision,
            } => {
                if completed == total || completed.is_multiple_of(5) {
                    eprintln!("[Pass 2/2] Verified {completed}/{total} (last={decision:?})");
                }
            }
            ProgressEvent::Finished => {
                let mb = st.bytes_scanned as f64 / (1024.0 * 1024.0);
                eprintln!(
                    "[Done] Scanned {} units ({:.2} MB) | categories: {}",
                    st.units_scanned,
                    mb,
                    st.format_categories()
                );
            }
        }
    }
}
