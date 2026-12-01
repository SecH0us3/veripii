#![forbid(unsafe_code)]

pub mod html;
pub mod human;
pub mod json;
pub mod jsonl;
pub mod markdown;
pub mod progress;
pub mod registry;
pub mod sarif;

use std::io::IsTerminal;

pub use html::HtmlReporter;
pub use human::HumanReporter;
pub use json::JsonReporter;
pub use jsonl::JsonlReporter;
pub use markdown::MarkdownReporter;
pub use progress::{CiLineProgressSink, TtyProgressSink};
pub use registry::DefaultReporterRegistry;
pub use sarif::SarifReporter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

pub fn should_use_color(choice: ColorChoice, is_tty: bool) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
                return false;
            }
            let in_ci = std::env::var_os("CI").is_some_and(|v| !v.is_empty())
                || std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
                || std::env::var("GITLAB_CI").as_deref() == Ok("true");
            is_tty && !in_ci
        }
    }
}

pub fn create_progress_sink(
    quiet: bool,
    color_choice: ColorChoice,
) -> Box<dyn veripii_core::ProgressSink> {
    if quiet {
        return Box::new(veripii_core::SilentProgressSink);
    }
    let is_tty = std::io::stderr().is_terminal();
    let use_color = should_use_color(color_choice, is_tty);
    if is_tty {
        Box::new(TtyProgressSink::new(use_color))
    } else {
        Box::new(CiLineProgressSink::new(use_color))
    }
}

pub(crate) fn should_display_finding(
    verdict: veripii_core::Verdict,
    ai_enabled: bool,
    show_ai_unconfirmed: bool,
) -> bool {
    match verdict {
        veripii_core::Verdict::HardBlock | veripii_core::Verdict::Block => true,
        veripii_core::Verdict::Warn => !ai_enabled || show_ai_unconfirmed,
        veripii_core::Verdict::SuppressedByAi => ai_enabled && show_ai_unconfirmed,
        veripii_core::Verdict::Ignored => false,
    }
}
