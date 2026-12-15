//! Shared atomic, symlink-safe file writes.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Controls how [`write_bytes`] handles an existing destination file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OverwritePolicy {
    /// Atomically fail if the destination already exists.
    RefuseExisting,
    /// Atomically replace an existing regular file.
    Force,
}

/// Errors produced when safely writing a file into place.
#[derive(Debug)]
pub(crate) enum AtomicWriteError {
    InvalidPath(PathBuf),
    AlreadyExists(PathBuf),
    Symlink(PathBuf),
    IsDirectory(PathBuf),
    Io {
        path: PathBuf,
        context: &'static str,
        source: std::io::Error,
    },
    #[cfg(any(windows, test))]
    BackupRestoreFailed {
        path: PathBuf,
        backup: PathBuf,
        write_err: std::io::Error,
        restore_err: std::io::Error,
    },
}

impl std::fmt::Display for AtomicWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath(path) => write!(f, "'{}' does not name a file", path.display()),
            Self::AlreadyExists(path) => write!(f, "'{}' already exists", path.display()),
            Self::Symlink(path) => {
                write!(
                    f,
                    "'{}' is a symlink; refusing to overwrite",
                    path.display()
                )
            }
            Self::IsDirectory(path) => {
                write!(f, "'{}' is a directory; refusing to write", path.display())
            }
            Self::Io {
                path,
                context,
                source,
            } => write!(f, "{context} '{}': {source}", path.display()),
            #[cfg(any(windows, test))]
            Self::BackupRestoreFailed {
                path,
                backup,
                write_err,
                restore_err,
            } => write!(
                f,
                "cannot write '{}': {write_err}; restoring backup '{}' also failed: {restore_err}",
                path.display(),
                backup.display()
            ),
        }
    }
}

impl std::error::Error for AtomicWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            #[cfg(any(windows, test))]
            Self::BackupRestoreFailed { write_err, .. } => Some(write_err),
            _ => None,
        }
    }
}

/// Writes `content` to `dest` via a synced sibling temporary file.
///
/// Refuses symlinks (including dangling symlinks) and directories. Under
/// [`OverwritePolicy::RefuseExisting`], publication never clobbers a file
/// created concurrently after the initial check. Under
/// [`OverwritePolicy::Force`], Windows replacements preserve the original via a
/// rollback-protected backup rename instead of deleting before renaming.
pub(crate) fn write_bytes(
    dest: &Path,
    content: &[u8],
    policy: OverwritePolicy,
) -> Result<(), AtomicWriteError> {
    write_bytes_with_hook(dest, content, policy, || {})
}

fn write_bytes_with_hook(
    dest: &Path,
    content: &[u8],
    policy: OverwritePolicy,
    before_publish: impl FnOnce(),
) -> Result<(), AtomicWriteError> {
    if dest.file_name().is_none() {
        return Err(AtomicWriteError::InvalidPath(dest.to_path_buf()));
    }

    check_destination(dest, policy)?;

    let parent = parent_dir(dest);
    if !parent.exists() {
        std::fs::create_dir_all(parent).map_err(|source| AtomicWriteError::Io {
            path: parent.to_path_buf(),
            context: "cannot create parent directory",
            source,
        })?;
    }

    let (tmp, mut file) = allocate_temp_file(parent, dest)?;
    if let Err(source) = file.write_all(content).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(AtomicWriteError::Io {
            path: dest.to_path_buf(),
            context: "cannot write",
            source,
        });
    }
    drop(file);

    before_publish();

    match policy {
        OverwritePolicy::RefuseExisting => publish_no_clobber(&tmp, dest, content),
        OverwritePolicy::Force => publish_force(&tmp, dest, parent),
    }
}

fn parent_dir(dest: &Path) -> &Path {
    dest.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn check_destination(dest: &Path, policy: OverwritePolicy) -> Result<(), AtomicWriteError> {
    match std::fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AtomicWriteError::Symlink(dest.to_path_buf()));
            }
            if meta.is_dir() {
                return Err(AtomicWriteError::IsDirectory(dest.to_path_buf()));
            }
            if policy == OverwritePolicy::RefuseExisting {
                return Err(AtomicWriteError::AlreadyExists(dest.to_path_buf()));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(AtomicWriteError::Io {
            path: dest.to_path_buf(),
            context: "cannot inspect",
            source,
        }),
    }
}

fn unique_suffix(attempt: u32) -> String {
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{pid}-{nanos}-{seq}-{attempt}")
}

fn allocate_temp_file(
    parent: &Path,
    dest: &Path,
) -> Result<(PathBuf, std::fs::File), AtomicWriteError> {
    for attempt in 0u32..32 {
        let candidate = parent.join(format!(".veripii-tmp-{}", unique_suffix(attempt)));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(AtomicWriteError::Io {
                    path: dest.to_path_buf(),
                    context: "cannot create temporary file for",
                    source,
                });
            }
        }
    }
    Err(AtomicWriteError::Io {
        path: dest.to_path_buf(),
        context: "could not allocate temporary file for",
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "exhausted temporary file attempts",
        ),
    })
}

fn classify_already_exists(dest: &Path) -> AtomicWriteError {
    match std::fs::symlink_metadata(dest) {
        Ok(meta) if meta.file_type().is_symlink() => AtomicWriteError::Symlink(dest.to_path_buf()),
        Ok(meta) if meta.is_dir() => AtomicWriteError::IsDirectory(dest.to_path_buf()),
        _ => AtomicWriteError::AlreadyExists(dest.to_path_buf()),
    }
}

fn publish_no_clobber(tmp: &Path, dest: &Path, content: &[u8]) -> Result<(), AtomicWriteError> {
    publish_no_clobber_with(tmp, dest, content, |src, dst| std::fs::hard_link(src, dst))
}

fn publish_no_clobber_with(
    tmp: &Path,
    dest: &Path,
    content: &[u8],
    link_fn: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), AtomicWriteError> {
    match link_fn(tmp, dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(tmp);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(tmp);
            Err(classify_already_exists(dest))
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            let _ = std::fs::remove_file(tmp);
            write_create_new_fallback(dest, content)
        }
        Err(source) => {
            let _ = std::fs::remove_file(tmp);
            Err(AtomicWriteError::Io {
                path: dest.to_path_buf(),
                context: "cannot write",
                source,
            })
        }
    }
}

/// Fallback for filesystems without hard-link support (e.g. FAT32/exFAT):
/// `create_new(true)` (`O_CREAT | O_EXCL` / `CREATE_NEW`) still atomically
/// refuses existing files and symlinks.
fn write_create_new_fallback(dest: &Path, content: &[u8]) -> Result<(), AtomicWriteError> {
    let mut file = match OpenOptions::new().write(true).create_new(true).open(dest) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(classify_already_exists(dest));
        }
        Err(source) => {
            return Err(AtomicWriteError::Io {
                path: dest.to_path_buf(),
                context: "cannot write",
                source,
            });
        }
    };

    if let Err(source) = file.write_all(content).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(dest);
        return Err(AtomicWriteError::Io {
            path: dest.to_path_buf(),
            context: "cannot write",
            source,
        });
    }
    Ok(())
}

fn publish_force(tmp: &Path, dest: &Path, parent: &Path) -> Result<(), AtomicWriteError> {
    if let Err(err) = check_destination(dest, OverwritePolicy::Force) {
        let _ = std::fs::remove_file(tmp);
        return Err(err);
    }

    if let Err(source) = std::fs::rename(tmp, dest) {
        #[cfg(windows)]
        {
            match std::fs::symlink_metadata(dest) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let _ = std::fs::remove_file(tmp);
                    return Err(AtomicWriteError::Symlink(dest.to_path_buf()));
                }
                Ok(meta) if meta.is_dir() => {
                    let _ = std::fs::remove_file(tmp);
                    return Err(AtomicWriteError::IsDirectory(dest.to_path_buf()));
                }
                Ok(_) => {
                    let backup = match allocate_backup_path(parent, dest) {
                        Ok(path) => path,
                        Err(err) => {
                            let _ = std::fs::remove_file(tmp);
                            return Err(err);
                        }
                    };
                    return replace_via_backup(tmp, dest, &backup, |from, to| {
                        std::fs::rename(from, to)
                    });
                }
                Err(_) => {}
            }
        }
        let _ = parent;
        let _ = std::fs::remove_file(tmp);
        return Err(AtomicWriteError::Io {
            path: dest.to_path_buf(),
            context: "cannot write",
            source,
        });
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn allocate_backup_path(parent: &Path, dest: &Path) -> Result<PathBuf, AtomicWriteError> {
    for attempt in 0u32..32 {
        let candidate = parent.join(format!(".veripii-bak-{}", unique_suffix(attempt)));
        match std::fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(source) => {
                return Err(AtomicWriteError::Io {
                    path: dest.to_path_buf(),
                    context: "cannot allocate backup path for",
                    source,
                });
            }
        }
    }
    Err(AtomicWriteError::Io {
        path: dest.to_path_buf(),
        context: "could not allocate backup path for",
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "exhausted backup path attempts",
        ),
    })
}

/// Moves `target` aside to `backup`, renames `tmp` into `target`, and restores
/// `backup` if the second rename fails (used on Windows where `rename` does not
/// overwrite an existing file).
#[cfg(any(windows, test))]
fn replace_via_backup(
    tmp: &Path,
    target: &Path,
    backup: &Path,
    mut rename_fn: impl FnMut(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), AtomicWriteError> {
    if let Err(source) = rename_fn(target, backup) {
        let _ = std::fs::remove_file(tmp);
        return Err(AtomicWriteError::Io {
            path: target.to_path_buf(),
            context: "cannot back up",
            source,
        });
    }
    match rename_fn(tmp, target) {
        Ok(()) => {
            let _ = std::fs::remove_file(backup);
            Ok(())
        }
        Err(write_err) => {
            let restore_res = rename_fn(backup, target);
            let _ = std::fs::remove_file(tmp);
            match restore_res {
                Ok(()) => Err(AtomicWriteError::Io {
                    path: target.to_path_buf(),
                    context: "cannot write",
                    source: write_err,
                }),
                Err(restore_err) => Err(AtomicWriteError::BackupRestoreFailed {
                    path: target.to_path_buf(),
                    backup: backup.to_path_buf(),
                    write_err,
                    restore_err,
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_entries(dir: &Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }

    #[test]
    fn write_bytes_creates_new_file_and_leaves_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("nested/veripii.toml");

        write_bytes(
            &target,
            b"[scan]\nocr = true\n",
            OverwritePolicy::RefuseExisting,
        )
        .unwrap();

        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "[scan]\nocr = true\n"
        );
        assert_eq!(
            dir_entries(target.parent().unwrap()),
            vec![std::ffi::OsString::from("veripii.toml")]
        );
    }

    #[test]
    fn write_bytes_refuses_overwrite_without_force_even_on_concurrent_creation() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("veripii.toml");

        let err = write_bytes_with_hook(
            &target,
            b"[scan]\nfrom = \"new\"\n",
            OverwritePolicy::RefuseExisting,
            || {
                std::fs::write(&target, b"[scan]\nfrom = \"concurrent\"\n").unwrap();
            },
        )
        .unwrap_err();

        assert!(matches!(err, AtomicWriteError::AlreadyExists(ref p) if p == &target));
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "[scan]\nfrom = \"concurrent\"\n"
        );
        assert_eq!(
            dir_entries(dir.path()),
            vec![std::ffi::OsString::from("veripii.toml")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_bytes_refuses_concurrent_symlink_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.toml");
        std::fs::write(&real, b"keep-me").unwrap();
        let link = dir.path().join("veripii.toml");

        let err = write_bytes_with_hook(
            &link,
            b"overwrite-attempt",
            OverwritePolicy::RefuseExisting,
            || {
                std::os::unix::fs::symlink(&real, &link).unwrap();
            },
        )
        .unwrap_err();

        assert!(matches!(err, AtomicWriteError::Symlink(ref p) if p == &link));
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "keep-me");
        let mut entries = dir_entries(dir.path());
        entries.sort();
        assert_eq!(
            entries,
            vec![
                std::ffi::OsString::from("real.toml"),
                std::ffi::OsString::from("veripii.toml"),
            ]
        );
    }

    #[test]
    fn write_bytes_refuses_directory_and_symlinks_under_both_policies() {
        let dir = tempfile::tempdir().unwrap();
        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).unwrap();

        for policy in [OverwritePolicy::RefuseExisting, OverwritePolicy::Force] {
            let err = write_bytes(&subdir, b"x", policy).unwrap_err();
            assert!(matches!(err, AtomicWriteError::IsDirectory(_)));
        }

        #[cfg(unix)]
        {
            let target = dir.path().join("real.toml");
            std::fs::write(&target, b"real").unwrap();
            let link = dir.path().join("link.toml");
            std::os::unix::fs::symlink(&target, &link).unwrap();

            let dangling = dir.path().join("dangling.toml");
            std::os::unix::fs::symlink(dir.path().join("missing.toml"), &dangling).unwrap();

            for path in [&link, &dangling] {
                for policy in [OverwritePolicy::RefuseExisting, OverwritePolicy::Force] {
                    let err = write_bytes(path, b"new", policy).unwrap_err();
                    assert!(matches!(err, AtomicWriteError::Symlink(_)));
                }
            }
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "real");
            assert!(!dir.path().join("missing.toml").exists());
        }
    }

    #[test]
    fn write_bytes_force_overwrites_existing_file_without_leaking_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("veripii.toml");
        write_bytes(&target, b"old", OverwritePolicy::RefuseExisting).unwrap();

        write_bytes(&target, b"new", OverwritePolicy::Force).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
        assert_eq!(
            dir_entries(dir.path()),
            vec![std::ffi::OsString::from("veripii.toml")]
        );
    }

    #[test]
    fn publish_no_clobber_falls_back_to_create_new_when_hard_link_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("veripii.toml");
        let tmp_create = dir.path().join(".veripii-tmp-create");
        std::fs::write(&tmp_create, b"from-fallback").unwrap();

        publish_no_clobber_with(&tmp_create, &target, b"from-fallback", |_, _| {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "from-fallback");
        assert!(!tmp_create.exists());

        // Fallback must still refuse existing target atomically.
        let tmp_refuse = dir.path().join(".veripii-tmp-refuse");
        std::fs::write(&tmp_refuse, b"overwrite").unwrap();
        let err = publish_no_clobber_with(&tmp_refuse, &target, b"overwrite", |_, _| {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        })
        .unwrap_err();
        assert!(matches!(err, AtomicWriteError::AlreadyExists(_)));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "from-fallback");
        assert!(!tmp_refuse.exists());
    }

    #[test]
    fn replace_via_backup_swaps_existing_file_and_removes_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("veripii.toml");
        let tmp = dir.path().join(".veripii-tmp");
        let backup = allocate_backup_path(dir.path(), &target).unwrap();
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(&tmp, b"new").unwrap();

        replace_via_backup(&tmp, &target, &backup, |from, to| std::fs::rename(from, to)).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
        assert!(!tmp.exists());
        assert!(!backup.exists());
    }

    #[test]
    fn replace_via_backup_preserves_target_when_first_rename_fails() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("veripii.toml");
        let tmp = dir.path().join(".veripii-tmp");
        let backup = allocate_backup_path(dir.path(), &target).unwrap();
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(&tmp, b"new").unwrap();

        let err = replace_via_backup(&tmp, &target, &backup, |_, _| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "simulated backup rename failure",
            ))
        })
        .unwrap_err();

        assert!(matches!(err, AtomicWriteError::Io { .. }));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");
        assert!(!tmp.exists());
        assert!(!backup.exists());
    }

    #[test]
    fn replace_via_backup_restores_original_when_second_rename_fails() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("veripii.toml");
        let tmp = dir.path().join(".veripii-tmp");
        let backup = allocate_backup_path(dir.path(), &target).unwrap();
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(&tmp, b"new").unwrap();

        let mut calls = 0u32;
        let err = replace_via_backup(&tmp, &target, &backup, |from, to| {
            calls += 1;
            if calls == 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated second rename failure",
                ));
            }
            std::fs::rename(from, to)
        })
        .unwrap_err();

        assert!(matches!(err, AtomicWriteError::Io { .. }));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");
        assert!(!tmp.exists());
        assert!(!backup.exists());
    }

    #[test]
    fn replace_via_backup_keeps_backup_and_reports_path_when_restore_also_fails() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("veripii.toml");
        let tmp = dir.path().join(".veripii-tmp");
        let backup = allocate_backup_path(dir.path(), &target).unwrap();
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(&tmp, b"new").unwrap();

        let mut calls = 0u32;
        let err = replace_via_backup(&tmp, &target, &backup, |from, to| {
            calls += 1;
            if calls >= 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated rename failure",
                ));
            }
            std::fs::rename(from, to)
        })
        .unwrap_err();

        assert!(matches!(
            err,
            AtomicWriteError::BackupRestoreFailed {
                backup: ref b,
                ..
            } if b == &backup
        ));
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "old");
        assert!(!tmp.exists());
        assert!(!target.exists());
    }
}
