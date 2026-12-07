//! Locates the `veripii` CLI.
//!
//! The current directory is deliberately never searched: the app may be started
//! from inside an untrusted checkout that ships its own `target/release/veripii`.

use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) fn cli_exe_name() -> &'static str {
    if cfg!(windows) {
        "veripii.exe"
    } else {
        "veripii"
    }
}

/// Candidates in priority order. `repo_root` is the source checkout the app was
/// built from, and is passed by debug builds only.
fn candidates(
    env_bin: Option<&str>,
    exe_dir: Option<&Path>,
    repo_root: Option<&Path>,
) -> Vec<String> {
    let exe_name = cli_exe_name();
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(env_bin) = env_bin.map(str::trim).filter(|s| !s.is_empty()) {
        files.push(PathBuf::from(env_bin));
    }
    if let Some(dir) = exe_dir {
        files.push(dir.join(exe_name));
    }
    if let Some(root) = repo_root {
        for profile in ["release", "debug"] {
            files.push(root.join("target").join(profile).join(exe_name));
        }
    }
    let mut out: Vec<String> = files
        .into_iter()
        .filter(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    out.push("veripii".to_string());
    out
}

fn first_working(candidates: Vec<String>, works: impl Fn(&str) -> bool) -> String {
    candidates
        .into_iter()
        .find(|c| works(c))
        .unwrap_or_else(|| "veripii".to_string())
}

fn answers_as_veripii(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success() && out.stdout.starts_with(b"veripii "))
}

pub(crate) fn discover_binary() -> String {
    let env_bin = std::env::var("VERIPII_BIN").ok();
    let current_exe = std::env::current_exe().ok();
    let repo_root = cfg!(debug_assertions)
        .then(|| Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2))
        .flatten();
    first_working(
        candidates(
            env_bin.as_deref(),
            current_exe.as_deref().and_then(Path::parent),
            repo_root,
        ),
        answers_as_veripii,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_is_env_sibling_repo_path_and_first_working_wins() {
        let tmp = tempfile::tempdir().unwrap();
        let env_bin = tmp.path().join("from-env");
        let sibling_dir = tmp.path().join("app");
        let repo = tmp.path().join("repo");
        let sibling = sibling_dir.join(cli_exe_name());
        let built = repo.join("target/release").join(cli_exe_name());
        for file in [&env_bin, &sibling, &built] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"x").unwrap();
        }
        let s = |p: &Path| p.to_string_lossy().into_owned();

        let all = candidates(env_bin.to_str(), Some(&sibling_dir), Some(&repo));
        assert_eq!(all[..2], [s(&env_bin), s(&sibling)]);
        assert_eq!(all.last().unwrap(), "veripii");
        assert_eq!(first_working(all.clone(), |_| true), s(&env_bin));
        assert_eq!(first_working(all, |c| c != s(&env_bin)), s(&sibling));

        // A release build passes no repo root, so nothing under target/ is used.
        assert_eq!(candidates(None, None, None), ["veripii"]);
    }
}
