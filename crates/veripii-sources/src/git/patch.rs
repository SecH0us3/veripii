//! Reading unified diffs and git paths.

use super::*;

pub(super) fn unescape_git_path(raw: &[u8]) -> Result<String, SourceError> {
    let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    let trimmed = trim_ascii_whitespace(raw);
    if trimmed.len() >= 2 && trimmed.starts_with(b"\"") && trimmed.ends_with(b"\"") {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = Vec::with_capacity(inner.len());
        let mut i = 0;
        while i < inner.len() {
            if inner[i] == b'\\' && i + 1 < inner.len() {
                i += 1;
                match inner[i] {
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'a' => out.push(0x07),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'v' => out.push(0x0b),
                    c if (b'0'..=b'7').contains(&c) => {
                        let mut val = c - b'0';
                        for _ in 0..2 {
                            if i + 1 < inner.len() && (b'0'..=b'7').contains(&inner[i + 1]) {
                                i += 1;
                                val = val.wrapping_mul(8).wrapping_add(inner[i] - b'0');
                            } else {
                                break;
                            }
                        }
                        out.push(val);
                    }
                    other => out.push(other),
                }
            } else {
                out.push(inner[i]);
            }
            i += 1;
        }
        String::from_utf8(out)
            .map_err(|e| SourceError::Git(format!("non-UTF8 quoted git path: {e}")))
    } else {
        // Unquoted `+++ ` headers terminate filenames with `\t` (for trailing spaces or `diff -u` timestamps).
        let unquoted = raw.split(|&b| b == b'\t').next().unwrap_or(raw);
        Ok(String::from_utf8_lossy(unquoted).into_owned())
    }
}

pub(super) fn parse_hunk_header(line: &[u8]) -> Option<(u32, u32, u32)> {
    let hunk = line.strip_prefix(b"@@ ")?;
    let end_marker = hunk.windows(3).position(|w| w == b" @@")?;
    let header_body = std::str::from_utf8(&hunk[..end_marker]).ok()?;
    let mut parts = header_body.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;

    let old_count = match old_part.split_once(',') {
        Some((_, cnt)) => cnt.parse::<u32>().ok()?,
        None => 1,
    };
    let (new_start, new_count) = match new_part.split_once(',') {
        Some((st, cnt)) => (st.parse::<u32>().ok()?, cnt.parse::<u32>().ok()?),
        None => (new_part.parse::<u32>().ok()?, 1),
    };
    Some((old_count, new_start, new_count))
}

pub(super) fn parse_numstat_z_binary_paths(raw: &[u8]) -> VecDeque<String> {
    let mut out = VecDeque::new();
    for entry in raw.split(|&b| b == 0) {
        if let Some(path_bytes) = entry.strip_prefix(b"-\t-\t") {
            let p = String::from_utf8_lossy(path_bytes).into_owned();
            if !p.is_empty() {
                out.push_back(p);
            }
        }
    }
    out
}

/// Units of a unified diff given as text, without the repository it came
/// from: the added lines of each file. Binary files are skipped as
/// `binary`, since a patch does not hold their contents.
pub fn units_from_patch(raw: &[u8]) -> Result<Vec<ScanUnit>, SourceError> {
    parse_unified_diff_with_bins(raw, None, None, "", None, None, false, &|_| {
        Err(SourceError::Config(
            "a patch holds no file contents".to_string(),
        ))
    })
}

#[cfg(test)]
pub(super) fn parse_unified_diff(
    raw: &[u8],
    commit_oid: Option<&str>,
    old_blob_rev_prefix: Option<&str>,
    blob_rev_prefix: &str,
    read_blob: &dyn Fn(&str) -> Result<Vec<u8>, SourceError>,
) -> Result<Vec<ScanUnit>, SourceError> {
    parse_unified_diff_with_bins(
        raw,
        commit_oid,
        old_blob_rev_prefix,
        blob_rev_prefix,
        None,
        None,
        true,
        read_blob,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_unified_diff_with_bins(
    raw: &[u8],
    commit_oid: Option<&str>,
    old_blob_rev_prefix: Option<&str>,
    blob_rev_prefix: &str,
    mut binary_paths: Option<&mut VecDeque<String>>,
    path_oids: Option<&PathOidMap>,
    extract_containers: bool,
    read_blob: &dyn Fn(&str) -> Result<Vec<u8>, SourceError>,
) -> Result<Vec<ScanUnit>, SourceError> {
    let resolve_new_blob = |rel: &str| -> Result<Vec<u8>, SourceError> {
        if let Some(oids) = path_oids {
            let oid = oids
                .get(rel)
                .and_then(|(_, new_oid)| new_oid.as_deref())
                .ok_or_else(|| SourceError::Git(format!("missing blob oid for '{rel}'")))?;
            read_blob(oid)
        } else {
            read_blob(&format!("{blob_rev_prefix}{rel}"))
        }
    };
    let resolve_old_blob = |old_rel: &str| -> Option<Result<Vec<u8>, SourceError>> {
        if let Some(oids) = path_oids {
            let oid = oids
                .get(old_rel)
                .and_then(|(old_oid, _)| old_oid.as_deref())?;
            Some(read_blob(oid))
        } else {
            old_blob_rev_prefix.map(|prefix| read_blob(&format!("{prefix}{old_rel}")))
        }
    };

    let mut units = Vec::new();
    let mut current_file: Option<PathBuf> = None;
    let mut diff_git_rest: Option<&[u8]> = None;
    let mut is_new_file = false;
    let mut current_line: u32 = 0;
    let mut old_remaining: u32 = 0;
    let mut new_remaining: u32 = 0;
    let mut diff_lines: Vec<(u32, Vec<u8>, bool)> = Vec::new();
    let mut has_added = false;

    let flush_file = |file: &mut Option<PathBuf>,
                      git_rest: &mut Option<&[u8]>,
                      new_flag: &mut bool,
                      lines: &mut Vec<(u32, Vec<u8>, bool)>,
                      has_add: &mut bool,
                      out: &mut Vec<ScanUnit>| {
        if let Some(path) = file.take() {
            if *has_add && !is_ignored_dir_or_file(&path) {
                let needs_csv_header = is_csv_or_tsv_path(&path);
                let rel = path.to_string_lossy();
                if needs_csv_header
                    && let Ok(full_blob) = resolve_new_blob(&rel)
                    && !full_blob.is_empty()
                    && !is_probably_binary(&full_blob[..full_blob.len().min(8192)])
                    && added_lines_match_blob(lines, &full_blob)
                {
                    let added_line_nos: Vec<u32> = lines
                        .iter()
                        .filter_map(|(no, _, is_added)| is_added.then_some(*no))
                        .collect();
                    out.push(ScanUnit::Text {
                        location: Location {
                            path,
                            line: None,
                            column: None,
                            commit_oid: commit_oid.map(String::from),
                            is_binary: false,
                            container: None,
                        },
                        content: full_blob,
                        added_lines: Some(added_line_nos),
                        csv_header: None,
                    });
                } else {
                    out.push(ScanUnit::DiffLines {
                        location: Location {
                            path,
                            line: None,
                            column: None,
                            commit_oid: commit_oid.map(String::from),
                            is_binary: false,
                            container: None,
                        },
                        lines: std::mem::take(lines),
                    });
                }
            }
        } else if *new_flag
            && let Some(rest) = git_rest.take()
            && let Some(path) = parse_diff_git_new_file_path(rest)
            && !is_ignored_dir_or_file(&path)
        {
            out.push(ScanUnit::DiffLines {
                location: Location {
                    path,
                    line: None,
                    column: None,
                    commit_oid: commit_oid.map(String::from),
                    is_binary: false,
                    container: None,
                },
                lines: Vec::new(),
            });
        }
        *git_rest = None;
        *new_flag = false;
        lines.clear();
        *has_add = false;
    };

    for raw_line in raw.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);

        if old_remaining > 0 || new_remaining > 0 {
            if let Some(added) = line.strip_prefix(b"+") {
                if current_file.is_some() {
                    diff_lines.push((current_line, added.to_vec(), true));
                    has_added = true;
                    current_line += 1;
                }
                new_remaining = new_remaining.saturating_sub(1);
                continue;
            }
            if line.starts_with(b"-") {
                old_remaining = old_remaining.saturating_sub(1);
                continue;
            }
            if let Some(ctx) = line.strip_prefix(b" ") {
                if current_file.is_some() {
                    diff_lines.push((current_line, ctx.to_vec(), false));
                    current_line += 1;
                }
                old_remaining = old_remaining.saturating_sub(1);
                new_remaining = new_remaining.saturating_sub(1);
                continue;
            }
            if line.starts_with(b"\\") {
                // "\ No newline at end of file" does not consume hunk lines
                continue;
            }
            // Unexpected header inside hunk: reset remaining counters and fall through
            old_remaining = 0;
            new_remaining = 0;
        }

        if let Some(rest) = line.strip_prefix(b"diff --git ") {
            flush_file(
                &mut current_file,
                &mut diff_git_rest,
                &mut is_new_file,
                &mut diff_lines,
                &mut has_added,
                &mut units,
            );
            diff_git_rest = Some(rest);
            continue;
        }
        if line.starts_with(b"new file mode ") && !line.starts_with(b"new file mode 160000") {
            is_new_file = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix(b"+++ ") {
            let decoded = unescape_git_path(rest)?;
            if decoded == "/dev/null" {
                current_file = None;
            } else if let Some(rel) = decoded.strip_prefix("b/") {
                current_file = Some(PathBuf::from(rel));
            } else {
                return Err(SourceError::Git(format!(
                    "unrecognized diff destination path header: '+++ {decoded}'"
                )));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix(b"Binary files ")
            && let Some(without_suffix) = rest.strip_suffix(b" differ")
        {
            let is_deleted = without_suffix.ends_with(b" and /dev/null");
            let is_new = without_suffix.starts_with(b"/dev/null and ");

            let (old_rel_opt, rel) = if let Some(ref mut queue) = binary_paths {
                let Some(numstat_path) = queue.pop_front() else {
                    return Err(SourceError::Git(
                        "binary diff entry missing from numstat".to_string(),
                    ));
                };
                if !binary_header_matches_numstat_path(
                    without_suffix,
                    &numstat_path,
                    is_new,
                    is_deleted,
                )? {
                    return Err(SourceError::Git(format!(
                        "binary diff path mismatch with numstat for '{numstat_path}'"
                    )));
                }
                if is_deleted {
                    continue;
                }
                let old_opt = (!is_new).then(|| numstat_path.clone());
                (old_opt, numstat_path)
            } else if let Some(and_pos) = without_suffix.windows(5).rposition(|w| w == b" and ") {
                let src_raw = &without_suffix[..and_pos];
                let src_decoded = unescape_git_path(src_raw)?;
                let dst_raw = &without_suffix[and_pos + 5..];
                let decoded = unescape_git_path(dst_raw)?;
                if decoded == "/dev/null" {
                    continue;
                }
                let rel = decoded
                    .strip_prefix("b/")
                    .ok_or_else(|| {
                        SourceError::Git(format!(
                            "unrecognized binary diff destination path: '{decoded}'"
                        ))
                    })?
                    .to_string();
                let old_opt = if src_decoded == "/dev/null" {
                    None
                } else {
                    src_decoded.strip_prefix("a/").map(String::from)
                };
                (old_opt, rel)
            } else {
                continue;
            };

            is_new_file = false;
            diff_git_rest = None;
            let p = PathBuf::from(&rel);
            if is_ignored_dir_or_file(&p) {
                continue;
            }
            let blob = match resolve_new_blob(&rel) {
                Ok(blob) => blob,
                // A patch on its own has no file contents to read.
                Err(_) if path_oids.is_none() && blob_rev_prefix.is_empty() => {
                    units.push(ScanUnit::Skipped {
                        location: Location {
                            path: p,
                            line: None,
                            column: None,
                            commit_oid: commit_oid.map(String::from),
                            is_binary: true,
                            container: None,
                        },
                        reason: "binary".to_string(),
                    });
                    continue;
                }
                Err(error) => return Err(error),
            };
            let file = p.clone();
            let mut found = classify_in_memory_blob(
                p,
                commit_oid.map(String::from),
                blob,
                None,
                extract_containers,
            );
            // Only a plain text file can be narrowed to its added lines.
            // A Terraform state file comes with a second, flattened view.
            let narrowable = found.len() == 1
                || matches!(&found[0], ScanUnit::Text { location, .. } if location.path == file);
            if narrowable
                && let Some(unit) = found.first_mut()
                && let ScanUnit::Text {
                    content: new_bytes,
                    added_lines: added_out,
                    ..
                } = unit
                && let Some(old_rel) = old_rel_opt
                && let Some(Ok(old_blob)) = resolve_old_blob(&old_rel)
            {
                let old_head = &old_blob[..old_blob.len().min(8192)];
                let old_decoded = if let Some(enc) = detect_utf16(old_head) {
                    decode_utf16_bytes(&old_blob, enc)
                } else if !is_probably_binary(old_head) {
                    Some(old_blob)
                } else {
                    None
                };
                if let Some(old_bytes) = old_decoded {
                    *added_out = Some(compute_added_line_numbers(&old_bytes, new_bytes));
                }
            }
            units.append(&mut found);
            continue;
        }
        if let Some((old_cnt, new_start, new_cnt)) = parse_hunk_header(line) {
            old_remaining = old_cnt;
            new_remaining = new_cnt;
            current_line = new_start;
            continue;
        }
    }

    flush_file(
        &mut current_file,
        &mut diff_git_rest,
        &mut is_new_file,
        &mut diff_lines,
        &mut has_added,
        &mut units,
    );
    Ok(units)
}

fn parse_diff_git_new_file_path(rest: &[u8]) -> Option<PathBuf> {
    let rest = trim_ascii_whitespace(rest);
    if !rest.starts_with(b"\"") && rest.len() >= 5 && (rest.len() - 1).is_multiple_of(2) {
        let half = (rest.len() - 1) / 2;
        if rest[half] == b' '
            && rest.starts_with(b"a/")
            && rest[half + 1..].starts_with(b"b/")
            && rest[2..half] == rest[half + 3..]
        {
            return Some(PathBuf::from(
                String::from_utf8_lossy(&rest[half + 3..]).into_owned(),
            ));
        }
    }
    let dst_raw = if rest.starts_with(b"\"") {
        let mut i = 1usize;
        while i < rest.len() {
            if rest[i] == b'\\' {
                i += 2;
                continue;
            }
            if rest[i] == b'"' {
                i += 1;
                break;
            }
            i += 1;
        }
        trim_ascii_whitespace(&rest[i..])
    } else {
        let pos = rest.windows(3).position(|w| w == b" b/")?;
        &rest[pos + 1..]
    };
    let decoded = unescape_git_path(dst_raw).ok()?;
    let rel = decoded.strip_prefix("b/")?;
    Some(PathBuf::from(rel))
}

pub(super) fn is_csv_or_tsv_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .is_some_and(|ext| matches!(ext.as_str(), "csv" | "tsv"))
}

pub(super) fn added_lines_match_blob(lines: &[(u32, Vec<u8>, bool)], full_blob: &[u8]) -> bool {
    let blob_lines: Vec<&[u8]> = full_blob
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .collect();
    for (line_no, patch_bytes, is_added) in lines {
        if !*is_added {
            continue;
        }
        let Some(idx) = line_no.checked_sub(1).map(|n| n as usize) else {
            return false;
        };
        let Some(&blob_line) = blob_lines.get(idx) else {
            return false;
        };
        let patch_trimmed = patch_bytes.strip_suffix(b"\r").unwrap_or(patch_bytes);
        if blob_line != patch_trimmed {
            return false;
        }
    }
    true
}

pub(super) fn binary_header_matches_numstat_path(
    without_suffix: &[u8],
    numstat_path: &str,
    is_new: bool,
    is_deleted: bool,
) -> Result<bool, SourceError> {
    if is_deleted {
        let src_raw = without_suffix
            .strip_suffix(b" and /dev/null")
            .unwrap_or(without_suffix);
        let src = unescape_git_path(src_raw)?;
        return Ok(src == format!("a/{numstat_path}"));
    }
    if is_new {
        let dst_raw = without_suffix
            .strip_prefix(b"/dev/null and ")
            .unwrap_or(without_suffix);
        let dst = unescape_git_path(dst_raw)?;
        return Ok(dst == format!("b/{numstat_path}"));
    }
    let expected_plain = format!("a/{numstat_path} and b/{numstat_path}");
    if without_suffix == expected_plain.as_bytes() {
        return Ok(true);
    }
    if let Some(and_pos) = without_suffix.windows(5).rposition(|w| w == b" and ") {
        let src = unescape_git_path(&without_suffix[..and_pos])?;
        let dst = unescape_git_path(&without_suffix[and_pos + 5..])?;
        if src == format!("a/{numstat_path}") && dst == format!("b/{numstat_path}") {
            return Ok(true);
        }
    }
    Ok(false)
}
