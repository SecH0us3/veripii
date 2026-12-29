use tempfile::tempdir;

use super::*;
use veripii_core::BinaryKind;

const GIT_NULL_CONFIG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

fn test_git_cmd(repo: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo)
        .env("GIT_CONFIG_GLOBAL", GIT_NULL_CONFIG)
        .env("GIT_CONFIG_NOSYSTEM", "1");
    cmd
}

fn git(repo: &Path, args: &[&str]) {
    let status = test_git_cmd(repo).args(args).status().unwrap();
    assert!(status.success(), "git {:?} failed", args);
}

#[test]
fn per_commit_catches_deleted_pii_in_intermediate_commit_while_net_diff_misses_it() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);

    std::fs::write(repo.join("app.txt"), "init\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "initial"]);

    // Commit 1: adds PII
    std::fs::write(repo.join("app.txt"), "card=4532015112830366\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "leak in commit 1"]);

    // Commit 2: removes PII
    std::fs::write(repo.join("app.txt"), "clean\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "remove leak"]);

    let per_commit = GitDiffSource::new(repo, "main~2", "HEAD", GitDiffMode::PerCommit);
    let units: Vec<ScanUnit> = per_commit.stream().unwrap().map(|r| r.unwrap()).collect();
    let found_in_history = units_contain(&units, "4532015112830366");
    assert!(found_in_history);

    let net_diff = GitDiffSource::new(repo, "main~2", "HEAD", GitDiffMode::NetDiff);
    let net_units: Vec<ScanUnit> = net_diff.stream().unwrap().map(|r| r.unwrap()).collect();
    let found_in_net = units_contain(&net_units, "4532015112830366");
    assert!(!found_in_net);
}

#[test]
fn missing_base_commit_returns_shallow_clone_error() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    std::fs::write(repo.join("a.txt"), "hi\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "init"]);

    let src = GitDiffSource::new(
        repo,
        "0000000000000000000000000000000000000000",
        "HEAD",
        GitDiffMode::PerCommit,
    );
    let err = match src.stream() {
        Ok(_) => panic!("expected ShallowClone error"),
        Err(e) => e,
    };
    assert!(matches!(err, SourceError::ShallowClone(_)));
}

#[test]
fn git_history_source_deduplicates_blobs_and_detects_old_pii_messages_and_sqlite() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);

    // Commit 1: PII в файле и в commit message
    std::fs::write(repo.join("same.txt"), "shared-content\n").unwrap();
    std::fs::write(repo.join("old_leak.txt"), "ssn=123-45-6780\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "msg leak card=4532015112830366"]);

    // Commit 2: удаляем old_leak.txt, добавляем sqlite дамп, same.txt не меняется (тот же OID)
    std::fs::remove_file(repo.join("old_leak.txt")).unwrap();
    let mut sqlite = b"SQLite format 3\0".to_vec();
    sqlite.extend_from_slice(&[0u8; 32]);
    std::fs::write(repo.join("dump.bin"), sqlite).unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "cleanup and dump"]);

    let src = GitHistorySource::new(repo, None);
    let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();

    let same_count = units
        .iter()
        .filter(|u| matches!(u, ScanUnit::Text { location, .. } if location.path == Path::new("same.txt")))
        .count();
    assert_eq!(same_count, 1, "identical blob OID must be deduplicated");

    let has_old_ssn = units.iter().any(|u| match u {
        ScanUnit::Text { content, .. } => String::from_utf8_lossy(content).contains("123-45-6780"),
        _ => false,
    });
    assert!(has_old_ssn);

    let has_msg_pan = units.iter().any(|u| match u {
        ScanUnit::GitMessage {
            location, content, ..
        } => {
            location.path == Path::new("<commit-message>")
                && String::from_utf8_lossy(content).contains("4532015112830366")
        }
        _ => false,
    });
    assert!(has_msg_pan);

    let has_sqlite = units.iter().any(|u| {
        matches!(
            u,
            ScanUnit::BinaryArtifact {
                detected_kind: BinaryKind::SqliteDb,
                ..
            }
        )
    });
    assert!(has_sqlite);
}

fn init_repo(repo: &Path) {
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    std::fs::write(repo.join("init.txt"), "init\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "initial"]);
}

fn units_contain(units: &[ScanUnit], needle: &str) -> bool {
    units.iter().any(|u| match u {
        ScanUnit::Text { content, .. } => String::from_utf8_lossy(content).contains(needle),
        ScanUnit::DiffLines { lines, .. } => lines
            .iter()
            .any(|(_, line, is_added)| *is_added && String::from_utf8_lossy(line).contains(needle)),
        _ => false,
    })
}

#[test]
fn p0_1_git_config_options_and_non_ascii_filenames_do_not_break_scan() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    init_repo(repo);

    // Non-ASCII filename + diff.noprefix + diff.mnemonicPrefix + color.ui=always
    git(repo, &["config", "diff.noprefix", "true"]);
    git(repo, &["config", "diff.mnemonicPrefix", "true"]);
    git(repo, &["config", "color.ui", "always"]);

    std::fs::write(repo.join("файл.txt"), "card=4532015112830366\n").unwrap();
    git(repo, &["add", "файл.txt"]);

    let staged = GitDiffSource::new(repo, "HEAD", "HEAD", GitDiffMode::Staged);
    let staged_units: Vec<ScanUnit> = staged.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        units_contain(&staged_units, "4532015112830366"),
        "staged scan must catch PII in non-ASCII filename even with noprefix/mnemonicPrefix/color.ui"
    );

    git(repo, &["commit", "-m", "add non-ascii"]);
    let per_commit = GitDiffSource::new(repo, "main~1", "HEAD", GitDiffMode::PerCommit);
    let pc_units: Vec<ScanUnit> = per_commit.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        units_contain(&pc_units, "4532015112830366"),
        "per-commit scan must catch PII in non-ASCII filename"
    );
}

#[test]
fn p0_1_unquoted_octal_quoted_path_and_unrecognized_header_error() {
    let decoded = unescape_git_path(br#""b/\321\204\320\260\320\271\320\273.txt""#).unwrap();
    assert_eq!(decoded, "b/файл.txt");

    let bad_diff = b"diff --git a/x b/x\n--- a/x\n+++ i/x\n@@ -0,0 +1,1 @@\n+hi\n";
    let err = match parse_unified_diff(bad_diff, None, None, ":", &|_| Ok(Vec::new())) {
        Err(e) => e,
        Ok(_) => panic!("expected SourceError::Git for unrecognized +++ header"),
    };
    assert!(matches!(err, SourceError::Git(_)));
}

#[test]
fn p0_2_diff_content_and_commit_message_markers_do_not_break_parsing() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    init_repo(repo);

    let tricky =
        "++ 4532015112830366\n++ /dev/null\nVERIPII_COMMIT:deadbeef\ncard=4532015112830366\n";
    std::fs::write(repo.join("tricky.txt"), tricky).unwrap();
    git(repo, &["add", "tricky.txt"]);
    git(
        repo,
        &[
            "commit",
            "-m",
            "before VERIPII_END_MSG after 4532015112830366",
        ],
    );

    let per_commit = GitDiffSource::new(repo, "main~1", "HEAD", GitDiffMode::PerCommit);
    let units: Vec<ScanUnit> = per_commit.stream().unwrap().map(|r| r.unwrap()).collect();

    let file_unit = units
        .iter()
        .find(|u| matches!(u, ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. } if location.path == Path::new("tricky.txt")))
        .expect("tricky.txt must be scanned");
    let (joined, added_line_nos) = match file_unit {
        ScanUnit::Text {
            content,
            added_lines: Some(added),
            ..
        } => (String::from_utf8_lossy(content).into_owned(), added.clone()),
        ScanUnit::DiffLines { lines, .. } => (
            lines
                .iter()
                .map(|(_, l, _)| String::from_utf8_lossy(l).into_owned())
                .collect::<Vec<_>>()
                .join("\n"),
            lines
                .iter()
                .filter(|(_, _, is_added)| *is_added)
                .map(|(n, _, _)| *n)
                .collect(),
        ),
        _ => unreachable!(),
    };
    assert!(
        joined.contains("++ 4532015112830366"),
        "line starting with +++ in diff must be kept"
    );
    assert!(
        joined.contains("card=4532015112830366"),
        "lines after ++ /dev/null and VERIPII_COMMIT must be kept"
    );
    assert_eq!(added_line_nos, vec![1, 2, 3, 4]);

    let msg_unit = units
        .iter()
        .find(|u| matches!(u, ScanUnit::GitMessage { location, .. } if location.path == Path::new("<commit-message>")))
        .expect("commit message must be scanned");
    let ScanUnit::GitMessage {
        content: msg_bytes, ..
    } = msg_unit
    else {
        unreachable!();
    };
    assert!(
        String::from_utf8_lossy(msg_bytes).contains("4532015112830366"),
        "commit message containing VERIPII_END_MSG must not be truncated"
    );
}

#[test]
fn p0_3_gitattributes_minus_diff_and_binary_magic_bytes_in_diff() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    init_repo(repo);

    std::fs::write(repo.join(".gitattributes"), "*.csv -diff\n").unwrap();
    std::fs::write(repo.join("data.csv"), "pan\n4532015112830366\n").unwrap();
    let mut sqlite = b"SQLite format 3\0".to_vec();
    sqlite.extend_from_slice(&[0u8; 32]);
    std::fs::write(repo.join("backup.dat"), sqlite).unwrap();
    git(repo, &["add", "."]);
    git(
        repo,
        &["commit", "-m", "add csv with -diff and sqlite as .dat"],
    );

    let per_commit = GitDiffSource::new(repo, "main~1", "HEAD", GitDiffMode::PerCommit);
    let units: Vec<ScanUnit> = per_commit.stream().unwrap().map(|r| r.unwrap()).collect();

    assert!(
        units_contain(&units, "4532015112830366"),
        "*.csv with -diff attribute must still be scanned"
    );
    let has_sqlite_dat = units.iter().any(|u| {
        matches!(
            u,
            ScanUnit::BinaryArtifact {
                location,
                detected_kind: BinaryKind::SqliteDb,
                ..
            } if location.path == Path::new("backup.dat")
        )
    });
    assert!(
        has_sqlite_dat,
        "SQLite magic bytes in backup.dat must be detected in git diff"
    );
}

#[test]
fn p0_4_evil_merge_commit_pii_is_detected() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    init_repo(repo);

    git(repo, &["checkout", "-b", "feature"]);
    std::fs::write(repo.join("feat.txt"), "feature clean\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "feature commit"]);

    git(repo, &["checkout", "main"]);
    std::fs::write(repo.join("main.txt"), "main clean\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "main commit"]);

    git(repo, &["merge", "--no-commit", "--no-ff", "feature"]);
    std::fs::write(repo.join("evil.txt"), "card=4532015112830366\n").unwrap();
    git(repo, &["add", "evil.txt"]);
    git(repo, &["commit", "-m", "evil merge"]);

    let per_commit = GitDiffSource::new(repo, "main~1", "HEAD", GitDiffMode::PerCommit);
    let units: Vec<ScanUnit> = per_commit.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        units_contain(&units, "4532015112830366"),
        "PII introduced directly in merge commit must be detected"
    );
}

#[test]
fn p0_5_git_history_handles_5000_blobs_without_deadlock() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);

    let mut child = test_git_cmd(repo)
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "commit refs/heads/main").unwrap();
        writeln!(
            stdin,
            "committer Tester <test@example.com> 1700000000 +0000"
        )
        .unwrap();
        writeln!(stdin, "data 4\ninit").unwrap();
        for i in 0..5000usize {
            let body = format!("file-{i:05}\n");
            writeln!(stdin, "M 100644 inline dir/file_{i:05}.txt").unwrap();
            writeln!(stdin, "data {}\n{body}", body.len()).unwrap();
        }
        writeln!(stdin, "done").unwrap();
    }
    assert!(child.wait().unwrap().success());

    let repo_path = repo.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let src = GitHistorySource::new(&repo_path, None);
        let count = src.stream().unwrap().filter_map(|r| r.ok()).count();
        let _ = tx.send(count);
    });

    let count = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("GitHistorySource::stream deadlocked or timed out on 5000 blobs");
    assert!(count >= 5000, "expected >= 5000 units, got {count}");
}

#[test]
fn p1_11_single_commit_repo_and_vendor_dir_in_git() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);

    std::fs::create_dir_all(repo.join("vendor")).unwrap();
    std::fs::write(repo.join("vendor/lib.rs"), "card=4532015112830366\n").unwrap();
    std::fs::write(repo.join("app.rs"), "card=4532015112830366\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "only commit"]);

    let src = GitDiffSource::new(repo, "HEAD~1", "HEAD", GitDiffMode::PerCommit);
    let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        units.iter().any(|u| matches!(u, ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. } if location.path == Path::new("app.rs"))),
        "single-commit repo must scan root commit"
    );
    assert!(
        !units.iter().any(|u| matches!(u, ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. } if location.path == Path::new("vendor/lib.rs"))),
        "vendor/lib.rs must be ignored in git just like fs"
    );
}

#[test]
fn p3_8_diff_at_high_line_number_does_not_pad_empty_lines() {
    let diff = b"diff --git a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n@@ -100000,1 +100000,2 @@\n context\n+card=4532015112830366\n";
    let units = parse_unified_diff(diff, None, None, "HEAD:", &|_| Ok(Vec::new())).unwrap();
    assert_eq!(units.len(), 1);
    match &units[0] {
        ScanUnit::DiffLines { lines, .. } => {
            assert!(
                lines.len() <= 5,
                "diff at line 100000 must not pad empty lines: got {} lines",
                lines.len()
            );
            assert_eq!(lines.last().map(|(n, _, a)| (*n, *a)), Some((100001, true)));
        }
        _ => panic!("expected ScanUnit::DiffLines"),
    }
}

#[test]
fn stage0_item3_git_decodes_utf16_and_emits_skipped_for_binary_and_large() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);

    let mut utf16_le = vec![0xFF, 0xFE];
    for u in "card=4532015112830366\n".encode_utf16() {
        utf16_le.extend_from_slice(&u.to_le_bytes());
    }
    std::fs::write(repo.join("utf16.txt"), utf16_le).unwrap();
    std::fs::write(
        repo.join("blob.bin"),
        [0x00, 0x01, 0x02, 0x03, 0x00, 0xFF, 0xFE, 0x00, 0x11, 0x22],
    )
    .unwrap();
    std::fs::write(repo.join("big.txt"), "A".repeat(1024)).unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "utf16 and binary"]);

    // PerCommit mode
    let diff_src = GitDiffSource::new(repo, "HEAD~1", "HEAD", GitDiffMode::PerCommit);
    let diff_units: Vec<ScanUnit> = diff_src.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        diff_units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, content, .. }
                if location.path == Path::new("utf16.txt")
                    && String::from_utf8_lossy(content).contains("4532015112830366")
        )),
        "PerCommit must decode UTF-16LE file"
    );
    assert!(
        diff_units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { location, reason }
                if location.path == Path::new("blob.bin") && reason == "binary"
        )),
        "PerCommit must emit Skipped for binary file"
    );

    // History mode with small limit (512 bytes)
    let hist_src = GitHistorySource::new(repo, Some(512));
    let hist_units: Vec<ScanUnit> = hist_src.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        hist_units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, content, .. }
                if location.path == Path::new("utf16.txt")
                    && String::from_utf8_lossy(content).contains("4532015112830366")
        )),
        "all-history must decode UTF-16LE file"
    );
    assert!(
        hist_units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { location, reason }
                if location.path == Path::new("blob.bin") && reason == "binary"
        )),
        "all-history must emit Skipped for binary file"
    );
    assert!(
        hist_units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { location, reason }
                if location.path == Path::new("big.txt") && reason == "too_large"
        )),
        "all-history must emit Skipped(too_large) for oversized file"
    );
}

#[test]
fn stage0_items_4_5_6_8_11_git_fixes() {
    // Item 11: brand-new repo with 0 commits, staged mode must not fail on missing HEAD
    let dir11 = tempdir().unwrap();
    let repo11 = dir11.path();
    git(repo11, &["init", "-b", "main"]);
    std::fs::write(repo11.join("staged.txt"), "card=4532015112830366\n").unwrap();
    git(repo11, &["add", "staged.txt"]);
    let staged_src = GitDiffSource::new(repo11, "HEAD~1", "HEAD", GitDiffMode::Staged);
    let staged_units: Vec<ScanUnit> = staged_src.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        staged_units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. } if location.path == Path::new("staged.txt")
        )),
        "staged mode on empty repo (no HEAD) must scan staged.txt"
    );

    // Item 4: git mv vendor/x.txt y.txt -> y.txt must be scanned with --no-renames
    let dir4 = tempdir().unwrap();
    let repo4 = dir4.path();
    git(repo4, &["init", "-b", "main"]);
    git(repo4, &["config", "user.email", "test@example.com"]);
    git(repo4, &["config", "user.name", "Tester"]);
    std::fs::create_dir_all(repo4.join("vendor")).unwrap();
    std::fs::write(repo4.join("vendor/x.txt"), "card=4532015112830366\n").unwrap();
    git(repo4, &["add", "."]);
    git(repo4, &["commit", "-m", "add vendor"]);
    git(repo4, &["mv", "vendor/x.txt", "y.txt"]);
    git(repo4, &["commit", "-m", "move from vendor"]);
    let diff4 = GitDiffSource::new(repo4, "HEAD~1", "HEAD", GitDiffMode::PerCommit);
    let units4: Vec<ScanUnit> = diff4.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        units4.iter().any(|u| match u {
            ScanUnit::Text {
                location,
                content,
                added_lines: Some(added),
                ..
            } => {
                location.path == Path::new("y.txt")
                    && !added.is_empty()
                    && String::from_utf8_lossy(content).contains("4532015112830366")
            }
            ScanUnit::DiffLines { location, lines } => {
                location.path == Path::new("y.txt")
                    && lines.iter().any(|(_, b, added)| {
                        *added && String::from_utf8_lossy(b).contains("4532015112830366")
                    })
            }
            _ => false,
        }),
        "moving file out of vendor/ must show added lines in y.txt"
    );

    // Item 5: identical blob in vendor/a.txt and a.txt -> --all-history must emit a.txt
    let dir5 = tempdir().unwrap();
    let repo5 = dir5.path();
    git(repo5, &["init", "-b", "main"]);
    git(repo5, &["config", "user.email", "test@example.com"]);
    git(repo5, &["config", "user.name", "Tester"]);
    std::fs::create_dir_all(repo5.join("vendor")).unwrap();
    std::fs::write(repo5.join("vendor/a.txt"), "card=4532015112830366\n").unwrap();
    std::fs::write(repo5.join("a.txt"), "card=4532015112830366\n").unwrap();
    git(repo5, &["add", "."]);
    git(repo5, &["commit", "-m", "dup blob"]);
    // Item 8: annotated tag message in --all-history
    git(
        repo5,
        &["tag", "-a", "v1.0", "-m", "tag card 4532015112830366"],
    );
    let hist5 = GitHistorySource::new(repo5, None);
    let units5: Vec<ScanUnit> = hist5.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        units5.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, .. } if location.path == Path::new("a.txt")
        )),
        "all-history must not hide a.txt when vendor/a.txt has the same blob OID"
    );
    assert!(
        units5.iter().any(|u| matches!(
            u,
            ScanUnit::GitMessage { location, content, .. }
                if location.path.to_string_lossy().starts_with("<tag-message:")
                    && String::from_utf8_lossy(content).contains("4532015112830366")
        )),
        "all-history must scan annotated tag messages"
    );

    // Item 6: diff.relative=true with --repo sub must still include files outside sub/
    let dir6 = tempdir().unwrap();
    let repo6 = dir6.path();
    git(repo6, &["init", "-b", "main"]);
    git(repo6, &["config", "user.email", "test@example.com"]);
    git(repo6, &["config", "user.name", "Tester"]);
    git(repo6, &["config", "diff.relative", "true"]);
    std::fs::create_dir_all(repo6.join("sub")).unwrap();
    std::fs::write(repo6.join("sub/keep.txt"), "ok\n").unwrap();
    git(repo6, &["add", "."]);
    git(repo6, &["commit", "-m", "init"]);
    std::fs::write(repo6.join("outside.txt"), "card=4532015112830366\n").unwrap();
    git(repo6, &["add", "."]);
    git(repo6, &["commit", "-m", "add outside"]);
    let diff6 = GitDiffSource::new(repo6.join("sub"), "HEAD~1", "HEAD", GitDiffMode::PerCommit);
    let units6: Vec<ScanUnit> = diff6.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        units6.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. } if location.path == Path::new("outside.txt")
        )),
        "diff.relative=true with --repo sub must still scan outside.txt"
    );
}

#[test]
fn stage0_review_items_3_and_4_tag_errors_and_nested_tags() {
    // Item 4: nested annotated tag (outer tag -> inner tag, inner ref deleted)
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    std::fs::write(repo.join("a.txt"), "ok\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "init"]);

    git(
        repo,
        &["tag", "-a", "v1-inner", "-m", "inner card 4532015112830366"],
    );
    let inner_oid = String::from_utf8(
        test_git_cmd(repo)
            .args(["rev-parse", "refs/tags/v1-inner"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let inner_oid = inner_oid.trim();
    git(
        repo,
        &["tag", "-a", "v1-outer", inner_oid, "-m", "clean outer tag"],
    );
    git(repo, &["tag", "-d", "v1-inner"]);

    let hist = GitHistorySource::new(repo, None);
    let units: Vec<ScanUnit> = hist.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        units.iter().any(|u| match u {
            ScanUnit::GitMessage { content, .. } => {
                String::from_utf8_lossy(content).contains("4532015112830366")
            }
            _ => false,
        }),
        "nested annotated tag message must be scanned even when inner ref is deleted"
    );

    // Item 3: broken tag ref must return Err rather than silently succeeding
    std::fs::write(
        repo.join(".git/refs/tags/broken"),
        "0000000000000000000000000000000000000000\n",
    )
    .unwrap();
    let err_res = GitHistorySource::new(repo, None).stream();
    assert!(
        err_res.is_err(),
        "corrupted tag ref must return an error, not silently succeed"
    );
}

#[test]
fn stage0b_item15_cat_file_missing_returns_error() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    std::fs::write(repo.join("a.txt"), "hello\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "init"]);

    let iter = GitCatFileIterator::spawn(
        repo,
        Vec::new(),
        vec!["0000000000000000000000000000000000000000".to_string()],
        HashMap::new(),
        HashMap::new(),
        Arc::new(Mutex::new(None)),
        1024 * 1024,
        true,
    )
    .unwrap();
    let items: Vec<_> = iter.collect();
    assert!(
        items.iter().any(|r| r.is_err()),
        "missing object from cat-file --batch must yield Err"
    );
}

#[test]
fn stage0b_r2_item6_1500_files_in_commit_is_fast() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    for i in 0..1500 {
        let sub = repo.join(format!("d{:02}", i / 100));
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join(format!("f{i:04}.txt")), format!("line {i}\n")).unwrap();
    }
    for i in 0..5 {
        std::fs::write(
            repo.join(format!("table{i}.csv")),
            format!("id,note\n{i},clean\n"),
        )
        .unwrap();
    }
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "1500 files and 5 csvs"]);

    let spawn_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let src = GitDiffSource::new_with_spawn_counter(
        repo,
        "HEAD~1",
        "HEAD",
        GitDiffMode::PerCommit,
        std::sync::Arc::clone(&spawn_count),
    );
    let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
    let spawns = spawn_count.load(std::sync::atomic::Ordering::Relaxed);
    assert!(units.len() >= 1505);
    assert!(
        spawns <= 10,
        "expected O(1) git spawns (<= 10) for 1505 files, got {spawns}"
    );
}

#[test]
fn stage0b_r3_batch_blob_reader_rejects_non_hex_and_handles_missing() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    std::fs::write(repo.join("a.txt"), "hello world\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "init"]);

    let oid_out = test_git_cmd(repo)
        .args(["rev-parse", "HEAD:a.txt"])
        .output()
        .unwrap();
    assert!(oid_out.status.success());
    let valid_oid = String::from_utf8_lossy(&oid_out.stdout).trim().to_string();

    let mut reader = BatchBlobReader::new(repo);
    // Non-hex / newline injection must fail before touching cat-file --batch
    assert!(reader.read_blob("HEAD:b\nHEAD:a.txt").is_err());
    // Valid-hex missing OID must return Err
    let missing_oid = "1".repeat(valid_oid.len());
    assert!(reader.read_blob(&missing_oid).is_err());
    // Subsequent valid OID must still read cleanly with no protocol shift
    let blob = reader.read_blob(&valid_oid).unwrap();
    assert_eq!(blob, b"hello world\n");
}

#[test]
fn stage0b_r3_merge_commit_with_utf16_and_csv_uses_oid() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);

    std::fs::write(repo.join("base.txt"), "base\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "base"]);

    git(repo, &["checkout", "-b", "feat"]);
    let mut utf16 = vec![0xFFu8, 0xFE];
    for u in "secret=4532015112830366\n".encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    std::fs::write(repo.join("u16.txt"), utf16).unwrap();
    std::fs::write(repo.join("data.csv"), "col1,col2\na,b\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "feat"]);

    git(repo, &["checkout", "main"]);
    std::fs::write(repo.join("main.txt"), "main\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "main"]);

    git(repo, &["merge", "--no-ff", "feat", "-m", "merge feat"]);

    let src = GitDiffSource::new(repo, "HEAD~1", "HEAD", GitDiffMode::PerCommit);
    let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
    let u16_unit = units.iter().find(|u| match u {
        ScanUnit::Text { location, .. } => location.path == Path::new("u16.txt"),
        _ => false,
    });
    assert!(
        u16_unit.is_some(),
        "merge commit must yield decoded u16.txt"
    );
}

#[test]
fn stage1_commit1_100_plain_text_commits_spawns_one_git_per_commit() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);

    std::fs::write(repo.join("f.txt"), "base\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "base"]);

    let base_out = test_git_cmd(repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(base_out.status.success());
    let base_oid = String::from_utf8_lossy(&base_out.stdout).trim().to_string();

    for i in 0..100 {
        std::fs::write(repo.join("f.txt"), format!("line {i}\n")).unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-m", &format!("commit {i}")]);
    }

    let spawn_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let src = GitDiffSource::new_with_spawn_counter(
        repo,
        base_oid,
        "HEAD",
        GitDiffMode::PerCommit,
        std::sync::Arc::clone(&spawn_count),
    );
    let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
    let spawns = spawn_count.load(std::sync::atomic::Ordering::Relaxed);
    assert!(units.len() >= 100);
    assert!(
        spawns <= 110,
        "expected ~1 git spawn per plain-text commit (<= 110 for 100 commits), got {spawns}"
    );
}

#[test]
fn git_cat_file_iterator_drop_kills_child_even_when_finished_flag_is_set() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    std::fs::write(repo.join("a.txt"), "hello\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "init"]);

    // Pass enough OIDs to keep the writer thread active while we drop early with finished=true.
    let oids = vec!["0000000000000000000000000000000000000000".to_string(); 50_000];
    let mut iter = GitCatFileIterator::spawn(
        repo,
        vec![],
        oids,
        HashMap::new(),
        HashMap::new(),
        Arc::new(Mutex::new(None)),
        1024,
        false,
    )
    .unwrap();
    iter.finished = true;
    let started = std::time::Instant::now();
    drop(iter);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "Drop must kill git cat-file even when finished=true"
    );
}

#[test]
fn unescape_git_path_preserves_trailing_space_and_strips_diff_u_timestamp() {
    assert_eq!(unescape_git_path(b"dir/file \t\n").unwrap(), "dir/file ");
    assert_eq!(
        unescape_git_path(b"dir/foo.txt\t2026-01-01 00:00:00 +0000\n").unwrap(),
        "dir/foo.txt"
    );
}

#[test]
fn net_diff_single_commit_supports_sha256_repository() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    let init = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["init", "--object-format=sha256", "-b", "main"])
        .output()
        .unwrap();
    if !init.status.success() {
        // Older git without sha256 support.
        return;
    }
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    std::fs::write(repo.join("a.txt"), "hello world\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "initial"]);

    let src = GitDiffSource::new(repo, "", "HEAD", GitDiffMode::NetDiff);
    let units: Vec<ScanUnit> = src.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(
        units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, .. } | ScanUnit::DiffLines { location, .. }
                if location.path == Path::new("a.txt")
        )),
        "NetDiff must scan single-commit SHA-256 repository"
    );
}

#[test]
fn git_history_exposes_commit_date_progress_label() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    std::fs::write(repo.join("a.txt"), "hello world\n").unwrap();
    git(repo, &["add", "."]);
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["commit", "--no-gpg-sign", "-m", "dated commit"])
        .env("GIT_AUTHOR_DATE", "2021-07-14T12:00:00Z")
        .env("GIT_COMMITTER_DATE", "2021-07-14T12:00:00Z")
        .status()
        .unwrap();
    assert!(status.success());

    let src = GitHistorySource::new(repo, None);
    assert_eq!(src.progress_label(), None);

    let mut iter = src.stream().unwrap();
    let first = iter.next().unwrap().unwrap();
    assert!(matches!(first, ScanUnit::GitMessage { .. }));
    assert_eq!(src.progress_label().as_deref(), Some("2021-07-14"));

    let second = iter.next().unwrap().unwrap();
    assert!(matches!(second, ScanUnit::Text { .. }));
    assert_eq!(src.progress_label().as_deref(), Some("2021-07-14"));
}

#[test]
fn staged_empty_added_file_emits_diff_unit_for_filename_scanning() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    std::fs::write(repo.join("init.txt"), "ok\n").unwrap();
    git(repo, &["add", "init.txt"]);
    git(repo, &["commit", "-m", "initial"]);

    std::fs::write(repo.join("empty_alice@acme.com.txt"), b"").unwrap();
    std::fs::write(repo.join("empty with spaces.txt"), b"").unwrap();
    git(repo, &["add", "."]);

    let staged_src = GitDiffSource::new(repo, "HEAD~1", "HEAD", GitDiffMode::Staged);
    let units: Vec<ScanUnit> = staged_src.stream().unwrap().map(|r| r.unwrap()).collect();
    assert!(units.iter().any(|u| matches!(
        u,
        ScanUnit::DiffLines { location, .. }
            if location.path == Path::new("empty_alice@acme.com.txt")
    )));
    assert!(units.iter().any(|u| matches!(
        u,
        ScanUnit::DiffLines { location, .. }
            if location.path == Path::new("empty with spaces.txt")
    )));
}

/// Thousands of files with the same content are one blob with many paths. Each
/// path is reported once, in the order of the log, also when later commits
/// bring the same version back.
#[test]
fn git_history_keeps_every_path_of_a_blob_once_and_in_order() {
    let mut paths = UniquePaths::default();
    for path in ["b", "a", "b", "c", "a"] {
        paths.push(PathBuf::from(path));
    }
    assert_eq!(paths.into_vec(), ["b", "a", "c"].map(PathBuf::from));

    const FILES: usize = 4000;
    let dir = tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Tester"]);
    let name = |i: usize| format!("f{i:05}.txt");
    let write_all = |content: &str| {
        for i in 0..FILES {
            std::fs::write(repo.join(name(i)), content).unwrap();
        }
        git(repo, &["add", "."]);
        git(repo, &["commit", "-q", "-m", "change"]);
    };
    write_all("same\n");
    write_all("other\n");
    write_all("same\n");

    let found: Vec<PathBuf> = GitHistorySource::new(repo, None)
        .stream()
        .unwrap()
        .filter_map(|unit| match unit.unwrap() {
            ScanUnit::Text {
                ref location,
                ref content,
                ..
            } if content == b"same\n" => Some(location.path.clone()),
            _ => None,
        })
        .collect();
    let expected: Vec<PathBuf> = (0..FILES).map(|i| PathBuf::from(name(i))).collect();
    assert_eq!(found, expected);
}
