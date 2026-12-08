//! Asks `git` what kind of repository a target is.

use std::path::Path;
use std::process::Command;

use serde::Serialize;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GitKind {
    /// Root of a work tree.
    Root,
    /// A folder below the root of a work tree.
    Subdir,
    /// Bare or mirror repository (history only, no index).
    Bare,
    #[default]
    None,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct GitInfo {
    pub(crate) kind: GitKind,
    /// Work tree root, for `Subdir`.
    pub(crate) root: Option<String>,
    /// Why `kind` is `None`.
    pub(crate) error: Option<String>,
}

fn rev_parse(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .arg("rev-parse")
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn detect(dir: &Path) -> Result<(GitKind, Option<String>), String> {
    if !dir.is_dir() {
        return Err("A Git audit needs a repository folder.".to_string());
    }
    let flags = rev_parse(dir, &["--is-bare-repository", "--is-inside-work-tree"])?;
    let mut flags = flags.lines();
    let bare = flags.next() == Some("true");
    let in_work_tree = flags.next() == Some("true");
    if bare || !in_work_tree {
        return Ok((GitKind::Bare, None));
    }
    let top = rev_parse(dir, &["--show-toplevel"])?;
    let same = match (dir.canonicalize(), Path::new(&top).canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    Ok(if same {
        (GitKind::Root, None)
    } else {
        (GitKind::Subdir, Some(top))
    })
}

pub(crate) fn git_info(dir: &Path) -> GitInfo {
    match detect(dir) {
        Ok((kind, root)) => GitInfo {
            kind,
            root,
            error: None,
        },
        Err(error) => GitInfo {
            error: Some(error),
            ..GitInfo::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git_init(dir: &Path, extra: &[&str]) {
        let ok = Command::new("git")
            .arg("init")
            .arg("--quiet")
            .args(extra)
            .arg(dir)
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }

    #[test]
    fn detects_root_subdir_bare_and_plain_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let bare = tmp.path().join("mirror.git");
        let plain = tmp.path().join("plain");
        git_init(&work, &[]);
        git_init(&bare, &["--bare"]);
        std::fs::create_dir_all(work.join("sub")).unwrap();
        std::fs::create_dir_all(&plain).unwrap();

        assert_eq!(git_info(&work).kind, GitKind::Root);
        let sub = git_info(&work.join("sub"));
        assert_eq!(sub.kind, GitKind::Subdir);
        assert!(sub.root.unwrap().ends_with("work"));
        assert_eq!(git_info(&bare).kind, GitKind::Bare);
        let none = git_info(&plain);
        assert_eq!(none.kind, GitKind::None);
        assert!(none.error.is_some());
    }
}
