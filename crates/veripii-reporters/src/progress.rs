use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressStyle};
use owo_colors::OwoColorize;
use veripii_core::{ProgressEvent, ProgressSink, Verdict};

use crate::heatmap::{clean, clip_start};

/// `head` and as much of the end of `path` as fits next to the spinner.
fn scanned_line(head: &str, path: &str, columns: usize) -> String {
    let room = columns.saturating_sub(console::measure_text_width(head) + 2);
    format!("{head}{}", clip_start(path, room.max(12)))
}

/// Two lines: what is being scanned, then the counters. The first one is cut
/// at the terminal width, so a long path never moves the second.
const TTY_TEMPLATE: &str = "{spinner:.cyan} {wide_msg}\n  {prefix}";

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
            ProgressStyle::with_template(TTY_TEMPLATE)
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
                progress_label,
            } => {
                st.units_scanned += 1;
                st.bytes_scanned += bytes_delta;
                let mb = st.bytes_scanned as f64 / (1024.0 * 1024.0);
                let cats = st.format_categories();
                let path = clean(&current_path.display().to_string());
                let (pass, counters) = if self.use_color {
                    (
                        "[Pass 1/2]".cyan().bold().to_string(),
                        format!(
                            "{} {} | {}",
                            "BLOCK:".red().bold(),
                            st.hard_blocks,
                            cats.yellow()
                        ),
                    )
                } else {
                    (
                        "[Pass 1/2]".to_string(),
                        format!("BLOCK: {} | {cats}", st.hard_blocks),
                    )
                };
                self.bar.set_prefix(counters);
                let head = match progress_label
                    .as_deref()
                    .map(clean)
                    .filter(|s| !s.is_empty())
                {
                    Some(label) => {
                        format!(
                            "{pass} {label} | units={} ({mb:.2} MB) | ",
                            st.units_scanned
                        )
                    }
                    None => format!("{pass} units={} ({mb:.2} MB) | ", st.units_scanned),
                };
                let columns = usize::from(console::Term::stderr().size().1);
                self.bar.set_message(scanned_line(&head, &path, columns));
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
            ProgressEvent::UnitScanned {
                bytes_delta,
                progress_label,
                ..
            } => {
                st.units_scanned += 1;
                st.bytes_scanned += bytes_delta;
                let should_print = st
                    .last_print
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
                if should_print {
                    let mb = st.bytes_scanned as f64 / (1024.0 * 1024.0);
                    match progress_label
                        .as_deref()
                        .map(clean)
                        .filter(|s| !s.is_empty())
                    {
                        Some(label) => eprintln!(
                            "[Pass 1/2] Progress: {label} | units={} ({:.2} MB) | {}",
                            st.units_scanned,
                            mb,
                            st.format_categories()
                        ),
                        None => eprintln!(
                            "[Pass 1/2] Progress: units={} ({:.2} MB) | {}",
                            st.units_scanned,
                            mb,
                            st.format_categories()
                        ),
                    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_path_keeps_the_file_name() {
        let line = scanned_line(
            "units=1 | ",
            "very/long/folders/of/a/project/customers.csv",
            40,
        );
        assert!(line.ends_with("/customers.csv"), "{line}");
        assert!(line.starts_with("units=1 | …"), "{line}");
        assert_eq!(line.chars().count(), 38);
        assert_eq!(scanned_line("u | ", "a.csv", 80), "u | a.csv");
    }

    #[test]
    fn counters_are_on_their_own_line() {
        let sink = TtyProgressSink::new(false);
        sink.emit(ProgressEvent::UnitScanned {
            current_path: "dir/a\nb.csv".into(),
            bytes_delta: 0,
            progress_label: None,
        });
        assert_eq!(
            sink.bar.message(),
            "[Pass 1/2] units=1 (0.00 MB) | dir/a?b.csv"
        );
        assert_eq!(sink.bar.prefix(), "BLOCK: 0 | none");
        assert!(ProgressStyle::with_template(TTY_TEMPLATE).is_ok());
    }

    #[test]
    fn progress_label_is_shown_before_units() {
        let sink = TtyProgressSink::new(false);
        sink.emit(ProgressEvent::UnitScanned {
            current_path: "src/app.cs".into(),
            bytes_delta: 0,
            progress_label: Some("2021-07-14".to_string()),
        });
        assert_eq!(
            sink.bar.message(),
            "[Pass 1/2] 2021-07-14 | units=1 (0.00 MB) | src/app.cs"
        );
    }
}
