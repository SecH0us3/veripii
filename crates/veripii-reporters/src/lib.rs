#![forbid(unsafe_code)]

pub mod github;
pub mod gitlab_codequality;
mod heatmap;
pub mod html;
pub mod human;
pub mod json;
pub mod jsonl;
pub mod markdown;
pub mod multi;
pub mod progress;
pub mod registry;
pub mod sarif;

use std::io::IsTerminal;
use std::path::Path;

pub use github::GithubReporter;
pub use gitlab_codequality::GitlabCodeQualityReporter;
pub use html::HtmlReporter;
pub use human::HumanReporter;
pub use json::JsonReporter;
pub use jsonl::JsonlReporter;
pub use markdown::MarkdownReporter;
pub use multi::MultiReporter;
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

pub fn should_display_finding(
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

/// `5 of 7 layers skipped`, for `scan image --base-image`; says so when the
/// base matched no layer, which usually means the wrong base was given.
pub(crate) fn base_image_line(summary: &veripii_core::ScanSummary) -> Option<String> {
    let base = summary.base_image?;
    let mut line = format!("{} of {} layers skipped", base.skipped_layers, base.layers);
    if base.skipped_layers == 0 && base.layers > 0 {
        line.push_str(" (no layer matched --base-image; all were scanned)");
    }
    Some(line)
}

/// Groups of findings listed in the text reports before the rest are
/// summed up in one line.
const OMITTED_GROUPS_SHOWN: usize = 20;

fn strip_root_prefix(base: &Path, root: &Path) -> Option<std::path::PathBuf> {
    if let Ok(rel) = base.strip_prefix(root)
        && !rel.as_os_str().is_empty()
    {
        return Some(rel.to_path_buf());
    }
    if let Ok(canon_root) = root.canonicalize() {
        if let Ok(rel) = base.strip_prefix(&canon_root)
            && !rel.as_os_str().is_empty()
        {
            return Some(rel.to_path_buf());
        }
        if let Ok(canon_base) = base.canonicalize()
            && let Ok(rel) = canon_base.strip_prefix(&canon_root)
            && !rel.as_os_str().is_empty()
        {
            return Some(rel.to_path_buf());
        }
    }
    None
}

/// Formats `path` relative to `scan_root` for human-facing display.
///
/// Supports container paths such as `dir/archive.zip!/Sheet1` by stripping
/// `scan_root` from the container file path and preserving the `!/...` suffix.
/// Returns the original path unchanged when `scan_root` is `None`, points to a
/// file, does not match a prefix, or strips to an empty path.
pub fn display_relative_path(path: &Path, scan_root: Option<&Path>) -> String {
    let raw = path.to_string_lossy();
    let Some(root) = scan_root.filter(|r| !r.is_file()) else {
        return raw.into_owned();
    };
    let (base_cow, container_suffix): (std::borrow::Cow<'_, Path>, Option<&str>) =
        if let Some(idx) = raw.find("!/") {
            (
                std::borrow::Cow::Borrowed(Path::new(&raw[..idx])),
                Some(&raw[idx..]),
            )
        } else {
            (std::borrow::Cow::Borrowed(path), None)
        };
    if let Some(rel) = strip_root_prefix(base_cow.as_ref(), root) {
        let rel_str = rel.to_string_lossy();
        if !rel_str.is_empty() {
            return match container_suffix {
                Some(suffix) => format!("{rel_str}{suffix}"),
                None => rel_str.into_owned(),
            };
        }
    }
    raw.into_owned()
}

/// `199900 more contact.email (WARN) in big.csv`, one line per file, rule
/// and verdict whose findings were counted but not listed
/// (`--max-findings-per-file`). Ignored and AI-suppressed ones are left out,
/// as their findings are.
pub(crate) fn omitted_lines(summary: &veripii_core::ScanSummary) -> (usize, Vec<String>) {
    omitted_lines_with_root(summary, None)
}

pub(crate) fn omitted_lines_with_root(
    summary: &veripii_core::ScanSummary,
    display_root: Option<&Path>,
) -> (usize, Vec<String>) {
    use veripii_core::Verdict;
    let shown: Vec<_> = summary
        .omitted
        .iter()
        .filter(|o| {
            matches!(
                o.verdict,
                Verdict::HardBlock | Verdict::Block | Verdict::Warn
            )
        })
        .collect();
    let total: usize = shown.iter().map(|o| o.count).sum();
    let mut lines: Vec<String> = shown
        .iter()
        .take(OMITTED_GROUPS_SHOWN)
        .map(|o| {
            let verdict = match o.verdict {
                Verdict::HardBlock => "HARD_BLOCK",
                Verdict::Block => "BLOCK",
                _ => "WARN",
            };
            let disp_path = display_relative_path(Path::new(&o.path), display_root);
            format!(
                "{} more {} ({verdict}) in {}",
                o.count, o.rule_id, disp_path
            )
        })
        .collect();
    if shown.len() > OMITTED_GROUPS_SHOWN {
        let rest: usize = shown[OMITTED_GROUPS_SHOWN..].iter().map(|o| o.count).sum();
        lines.push(format!(
            "{rest} more in {} other file and rule pairs",
            shown.len() - OMITTED_GROUPS_SHOWN
        ));
    }
    (total, lines)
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

/// Normalizes a path string for display by dropping `./` segments and converting `\` to `/` only on Windows.
pub(crate) fn normalize_display_path_str(raw: &str, is_windows: bool) -> String {
    let slash: std::borrow::Cow<'_, str> = if is_windows {
        std::borrow::Cow::Owned(raw.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    let has_leading_slash = slash.starts_with('/');
    let parts: Vec<&str> = slash
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if parts.is_empty() {
        return if has_leading_slash {
            "/".to_string()
        } else {
            slash.into_owned()
        };
    }
    let joined = parts.join("/");
    if has_leading_slash {
        format!("/{joined}")
    } else {
        joined
    }
}

/// Normalizes a path for display by stripping cwd prefixes, dropping `./` segments, and converting `\` to `/` only on Windows.
pub(crate) fn normalize_display_path(path: &Path) -> String {
    let raw = strip_cwd_prefix(path);
    normalize_display_path_str(&raw, cfg!(windows))
}

/// Normalizes a path string to a relative forward-slash path, converting `\` and stripping drive prefixes only on Windows.
pub(crate) fn normalize_relative_path_str(raw: &str, is_windows: bool) -> String {
    let mut s = if is_windows {
        raw.replace('\\', "/")
    } else {
        raw.to_string()
    };
    if is_windows
        && s.len() >= 3
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.as_bytes()[1] == b':'
        && s.as_bytes()[2] == b'/'
    {
        s = s[3..].to_string();
    }
    let parts: Vec<&str> = s
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if parts.is_empty() {
        s.trim_start_matches('/').to_string()
    } else {
        parts.join("/")
    }
}

/// Normalizes a path to a relative forward-slash path without leading `./`, converting `\` and drive prefixes only on Windows.
pub(crate) fn normalize_relative_path(path: &Path) -> String {
    let raw = strip_cwd_prefix(path);
    normalize_relative_path_str(&raw, cfg!(windows))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{display_relative_path, normalize_display_path_str, normalize_relative_path_str};

    #[test]
    fn backslash_is_converted_only_on_windows() {
        assert_eq!(
            normalize_display_path_str(r".\dir\a\b.txt", true),
            "dir/a/b.txt"
        );
        assert_eq!(
            normalize_relative_path_str(r"C:\repo\dir\a.txt", true),
            "repo/dir/a.txt"
        );
        assert_eq!(
            normalize_display_path_str(r"./dir/a\b.txt", false),
            r"dir/a\b.txt"
        );
        assert_eq!(
            normalize_relative_path_str(r"./dir/a\b.txt", false),
            r"dir/a\b.txt"
        );
    }

    #[test]
    fn display_relative_path_handles_files_containers_outside_and_none() {
        let root = Path::new("/tmp/scan_root");
        assert_eq!(
            display_relative_path(Path::new("/tmp/scan_root/README.md"), Some(root)),
            "README.md"
        );
        assert_eq!(
            display_relative_path(Path::new("/tmp/scan_root/sub/app.rs"), Some(root)),
            "sub/app.rs"
        );
        assert_eq!(
            display_relative_path(Path::new("/tmp/scan_root/dump.zip!/users.csv"), Some(root)),
            "dump.zip!/users.csv"
        );
        assert_eq!(
            display_relative_path(Path::new("/other/place/secret.txt"), Some(root)),
            "/other/place/secret.txt"
        );
        assert_eq!(
            display_relative_path(Path::new("/tmp/scan_root/README.md"), None),
            "/tmp/scan_root/README.md"
        );
        assert_eq!(
            display_relative_path(Path::new("/tmp/scan_root"), Some(root)),
            "/tmp/scan_root"
        );
    }

    #[cfg(unix)]
    #[test]
    fn display_relative_path_never_panics_on_non_utf8() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let root = Path::new("/tmp/scan_root");
        let bad = Path::new(OsStr::from_bytes(b"/tmp/scan_root/bad_\xff_name.txt"));
        let res = display_relative_path(bad, Some(root));
        assert!(res.starts_with("bad_"), "{res}");
        assert!(res.ends_with("_name.txt"), "{res}");
    }
}
