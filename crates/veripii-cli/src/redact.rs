//! Text redaction shared by the MCP server (`redact_text`) and the `veripii redact` CLI command.

use std::fs::{File, Permissions};
use std::io::{Read, Write};
use std::path::Path;

use tempfile::{Builder, PathPersistError, TempPath};
use zeroize::Zeroizing;

use crate::scanner::{Hit, Scan, Scanner, ScannerOverrides};

pub(crate) const HIDDEN_TEXT: &str = "[veripii: text hidden, it could not be checked]";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum RedactMode {
    #[default]
    Marker,
    Pseudonymize,
}

#[derive(Clone, Default)]
pub(crate) struct RedactOptions<'a> {
    pub(crate) placeholder: Option<&'a str>,
    pub(crate) block_only: bool,
    pub(crate) mode: RedactMode,
    pub(crate) pseudonym_key: Option<&'a [u8; 32]>,
}

pub(crate) struct RedactResult {
    pub(crate) text: String,
    pub(crate) redacted_count: usize,
}

/// `text` with every finding replaced using default options.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn redact(scanner: &Scanner, text: &str, name: &Path, scan: &Scan) -> String {
    redact_with_options(scanner, text, name, scan, &RedactOptions::default()).text
}

/// `text` with findings replaced according to `opts`. Matches are replaced where they are;
/// what a second scan still finds is hidden by line, and if that is not enough, the whole text
/// is hidden.
pub(crate) fn redact_with_options(
    scanner: &Scanner,
    text: &str,
    name: &Path,
    scan: &Scan,
    opts: &RedactOptions<'_>,
) -> RedactResult {
    if !scan.skipped.is_empty() {
        return RedactResult {
            text: opts.placeholder.unwrap_or(HIDDEN_TEXT).to_string(),
            redacted_count: 0,
        };
    }

    let relevant_hits: Vec<&Hit> = scan
        .hits
        .iter()
        .filter(|h| !opts.block_only || h.blocks())
        .collect();

    if relevant_hits.is_empty() {
        return RedactResult {
            text: text.to_string(),
            redacted_count: 0,
        };
    }

    let redacted_count = relevant_hits.len();
    let hidden_all = || {
        opts.placeholder
            .map(str::to_string)
            .unwrap_or_else(|| format!("[veripii: text hidden, {}]", rules_of(&relevant_hits)))
    };

    if relevant_hits.iter().any(|h| h.place.is_some()) {
        return RedactResult {
            text: hidden_all(),
            redacted_count,
        };
    }

    let mut lines: Vec<Zeroizing<String>> = text
        .split('\n')
        .map(|l| Zeroizing::new(l.to_string()))
        .collect();

    let owned_key = (opts.mode == RedactMode::Pseudonymize && opts.pseudonym_key.is_none())
        .then(veripii_core::pseudonym_key);
    let active_key: Option<&[u8; 32]> = if opts.mode == RedactMode::Pseudonymize {
        opts.pseudonym_key.or(owned_key.as_deref())
    } else {
        None
    };

    let has_table_dump = relevant_hits
        .iter()
        .any(|h| h.rule_id == "composite.pii_table_dump");
    let mut multi_pii_lines: Vec<usize> = Vec::new();
    let mut spans: Vec<Vec<(usize, usize, &str)>> = vec![Vec::new(); lines.len()];

    for hit in &relevant_hits {
        if hit.rule_id == "composite.pii_table_dump" {
            // Handled at the table/column level below; never treat metadata length as a span.
            continue;
        }
        if hit.rule_id == "composite.multi_pii_line" {
            if let Some(line) = hit.line
                && let Some(idx) = (line as usize).checked_sub(1)
                && idx < lines.len()
            {
                multi_pii_lines.push(idx);
            }
            continue;
        }
        if let (Some(line), Some(column)) = (hit.line, hit.column)
            && let Some(slot) = (line as usize)
                .checked_sub(1)
                .and_then(|i| spans.get_mut(i))
            && let Some(start) = (column as usize).checked_sub(1)
            && hit.length > 0
        {
            slot.push((start, start + hit.length, &hit.rule_id));
        }
    }

    let is_json = name
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "json" | "jsonl" | "ndjson"));

    // For composite.pii_table_dump, redact/pseudonymize PII columns by header while preserving the
    // header row itself. If the table cannot be safely parsed, fail closed.
    let mut table_header_preserved = false;
    if has_table_dump {
        match redact_table_dump_lines(&mut lines, opts.placeholder, active_key) {
            Some(true) => table_header_preserved = true,
            _ => {
                return RedactResult {
                    text: hidden_all(),
                    redacted_count,
                };
            }
        }
    }

    let mut line_had_span = vec![false; lines.len()];
    for (idx, (line, line_spans)) in lines.iter_mut().zip(spans).enumerate() {
        if has_table_dump && idx == 0 && table_header_preserved {
            continue;
        }
        if !line_spans.is_empty() {
            line_had_span[idx] = true;
            // If table dump already rewrote data rows, skip byte-offset spans from the original
            // line so offsets never drift or corrupt CSV structure.
            if has_table_dump {
                continue;
            }
            let replaced = replace_spans_with_mode_ctx(
                line,
                line_spans,
                opts.placeholder,
                active_key,
                is_json,
            )
            .unwrap_or_else(|| {
                opts.placeholder
                    .unwrap_or("[veripii: line hidden]")
                    .to_string()
            });
            *line = Zeroizing::new(replaced);
        }
    }

    // For composite.multi_pii_line with no underlying span hits on that line, hide the whole line.
    if !has_table_dump {
        for idx in multi_pii_lines {
            if !line_had_span[idx] {
                lines[idx] = Zeroizing::new(
                    opts.placeholder
                        .unwrap_or("[veripii: line hidden, composite.multi_pii_line]")
                        .to_string(),
                );
            }
        }
    }

    let mut cleaned = Zeroizing::new(
        lines
            .iter()
            .map(|l| l.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
    );
    drop(lines);

    // When composite.pii_table_dump was handled structurally by header column, the second scan
    // will still see the preserved PII header names (with pseudonymized/redacted cell values) and
    // re-emit composite.pii_table_dump. Verify there are no non-table findings left on rescan.
    for _ in 0..2 {
        let Ok(again) = scanner.scan(cleaned.as_bytes(), name) else {
            return RedactResult {
                text: hidden_all(),
                redacted_count,
            };
        };
        let again_hits: Vec<&Hit> = again
            .hits
            .iter()
            .filter(|h| !opts.block_only || h.blocks())
            .filter(|h| !(table_header_preserved && h.rule_id == "composite.pii_table_dump"))
            .collect();
        if again_hits.is_empty() && again.skipped.is_empty() {
            return RedactResult {
                text: std::mem::take(&mut *cleaned),
                redacted_count,
            };
        }
        // Rules over several lines or a whole table: hide the lines.
        let mut next_lines: Vec<Zeroizing<String>> = cleaned
            .split('\n')
            .map(|l| Zeroizing::new(l.to_string()))
            .collect();
        for hit in &again_hits {
            match hit
                .line
                .and_then(|n| next_lines.get_mut((n as usize).checked_sub(1)?))
            {
                Some(slot) => {
                    let replacement = opts
                        .placeholder
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("[veripii: line hidden, {}]", hit.rule_id));
                    *slot = Zeroizing::new(replacement);
                }
                None => {
                    return RedactResult {
                        text: hidden_all(),
                        redacted_count,
                    };
                }
            }
        }
        cleaned = Zeroizing::new(
            next_lines
                .iter()
                .map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }

    RedactResult {
        text: hidden_all(),
        redacted_count,
    }
}

/// Detects the delimiter of a CSV/TSV header line (`,`, `\t`, or `;`).
fn detect_table_delimiter(header: &str) -> Option<char> {
    [',', '\t', ';']
        .into_iter()
        .filter(|d| header.contains(*d))
        .max_by_key(|d| header.matches(*d).count())
}

type CsvField = (usize, usize, bool);

/// Splits one CSV/TSV line into `(start, end, was_quoted)` byte ranges for each field.
/// Returns `None` on unclosed quotes so the caller fails closed.
fn split_csv_fields(line: &str, delim: char) -> Option<Vec<CsvField>> {
    let mut fields = Vec::new();
    let bytes = line.as_bytes();
    let delim_b = delim as u8;
    let mut i = 0usize;
    let end_limit = if line.ends_with('\r') {
        bytes.len() - 1
    } else {
        bytes.len()
    };

    loop {
        if i <= end_limit && bytes.get(i) == Some(&b'"') {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < end_limit {
                if bytes[i] == b'"' {
                    if i + 1 < end_limit && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return None;
            }
            let end = i;
            if i < end_limit && bytes[i] != delim_b {
                return None;
            }
            fields.push((start, end, true));
            if i == end_limit {
                break;
            }
            i += 1;
        } else {
            let start = i;
            while i < end_limit && bytes[i] != delim_b {
                i += 1;
            }
            fields.push((start, i, false));
            if i == end_limit {
                break;
            }
            i += 1;
        }
    }
    Some(fields)
}

/// Redacts/pseudonymizes every non-empty cell in PII columns of a CSV/TSV table while
/// keeping line 0 (the header, including any leading UTF-8 BOM) intact. Individual data
/// rows that cannot be parsed cleanly or have a mismatched field count are hidden rather
/// than failing the entire file. Returns `Some(true)` on success or `None` if the header
/// itself cannot be parsed safely (caller must fail closed).
fn redact_table_dump_lines(
    lines: &mut [Zeroizing<String>],
    placeholder: Option<&str>,
    pseudonym_key: Option<&[u8; 32]>,
) -> Option<bool> {
    if lines.len() < 2 {
        return None;
    }
    let header_raw = lines[0].as_str();
    let bom_len = header_raw
        .strip_prefix('\u{FEFF}')
        .map_or(0, |_| '\u{FEFF}'.len_utf8());
    let header = &header_raw[bom_len..];
    let delim = detect_table_delimiter(header)?;
    let header_fields = split_csv_fields(header, delim)?;
    let num_cols = header_fields.len();
    if num_cols == 0 {
        return None;
    }
    let pii_cols: Vec<(usize, &'static str)> = header_fields
        .iter()
        .enumerate()
        .filter_map(|(idx, (start, end, _))| {
            let col = header.get(*start..*end)?;
            let kind = veripii_core::pii_header_column_kind(col)?;
            // Distinguish iban vs pan/card so table tokens match pci.iban / pci.pan.
            let norm_name = col
                .trim_start_matches('\u{FEFF}')
                .trim()
                .trim_matches(|c| matches!(c, '"' | '\''))
                .to_lowercase();
            let refined_kind = if kind == "pci" && norm_name == "iban" {
                "iban"
            } else if kind == "pci" {
                "pan"
            } else {
                kind
            };
            Some((idx, refined_kind))
        })
        .collect();
    if pii_cols.is_empty() {
        return None;
    }

    let cell_marker = placeholder.unwrap_or("[veripii:composite.pii_table_dump]");
    let hidden_row = placeholder.unwrap_or("[veripii: line hidden, composite.pii_table_dump]");
    for line in lines.iter_mut().skip(1) {
        if line.trim_ascii().is_empty() {
            continue;
        }
        let Some(fields) = split_csv_fields(line, delim) else {
            *line = Zeroizing::new(hidden_row.to_string());
            continue;
        };
        if fields.len() != num_cols {
            *line = Zeroizing::new(hidden_row.to_string());
            continue;
        }
        let orig = line.as_str();
        let mut out = Zeroizing::new(String::with_capacity(orig.len()));
        let mut at = 0usize;
        let mut ok = true;
        for &(col_idx, kind) in &pii_cols {
            let (start, end, was_quoted) = fields[col_idx];
            let (Some(prefix), Some(raw_field)) = (orig.get(at..start), orig.get(start..end))
            else {
                ok = false;
                break;
            };
            out.push_str(prefix);
            let inner = if was_quoted && raw_field.len() >= 2 {
                &raw_field[1..raw_field.len() - 1]
            } else {
                raw_field
            };
            if inner.trim().is_empty() {
                out.push_str(raw_field);
            } else {
                let replacement = if let Some(key) = pseudonym_key {
                    veripii_core::pseudonym_for(&format!("table.{kind}"), inner, key)
                } else {
                    cell_marker.to_string()
                };
                if was_quoted {
                    out.push('"');
                    out.push_str(&replacement);
                    out.push('"');
                } else {
                    out.push_str(&replacement);
                }
            }
            at = end;
        }
        if ok && let Some(tail) = orig.get(at..) {
            out.push_str(tail);
            *line = out;
        } else {
            *line = Zeroizing::new(hidden_row.to_string());
        }
    }
    Some(true)
}

/// `line` with each byte range `start..end` replaced by `placeholder` (or `[veripii:<rule>]` when
/// `None`); overlapping ranges become one marker. `None` when a range is not on character
/// boundaries of the line.
#[cfg(test)]
pub(crate) fn replace_spans(
    line: &str,
    spans: Vec<(usize, usize, &str)>,
    placeholder: Option<&str>,
) -> Option<String> {
    replace_spans_with_mode(line, spans, placeholder, None)
}

/// Like [`replace_spans`], but when `pseudonym_key` is `Some(key)` replaces each span with a
/// deterministic, format-safe pseudonym derived from `(rule_id, raw_value, key)`.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn replace_spans_with_mode(
    line: &str,
    spans: Vec<(usize, usize, &str)>,
    placeholder: Option<&str>,
    pseudonym_key: Option<&[u8; 32]>,
) -> Option<String> {
    replace_spans_with_mode_ctx(line, spans, placeholder, pseudonym_key, false)
}

/// Advances `(in_string, escaped)` state incrementally over a slice of JSON source bytes.
fn advance_json_string_state(slice: &str, in_string: &mut bool, escaped: &mut bool) {
    for b in slice.bytes() {
        if *escaped {
            *escaped = false;
            continue;
        }
        if *in_string && b == b'\\' {
            *escaped = true;
            continue;
        }
        if b == b'"' {
            *in_string = !*in_string;
        }
    }
}

/// Returns `true` if `raw` looks like a JSON numeric literal (digits only, with
/// optional sign, decimal point, or exponent).
fn is_json_number(raw: &str) -> bool {
    !raw.is_empty()
        && raw.bytes().any(|b| b.is_ascii_digit())
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
}

/// Internal span replacement that also wraps unquoted JSON numeric literals in quotes
/// when `is_json` is true so `{"card": ...}` (including at end of line) stays valid
/// JSON without touching values inside JSON strings. Tracks JSON string state incrementally
/// so replacement runs in O(n) time even with tens of thousands of findings on one line.
fn replace_spans_with_mode_ctx(
    line: &str,
    mut spans: Vec<(usize, usize, &str)>,
    placeholder: Option<&str>,
    pseudonym_key: Option<&[u8; 32]>,
    is_json: bool,
) -> Option<String> {
    spans.sort_by_key(|s| s.0);
    let mut out = String::with_capacity(line.len());
    let mut at = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (start, end, rule) in spans {
        let raw = line.get(start..end)?;
        if start < at {
            // Overlaps a match that is already replaced: extend it and advance state over the
            // newly covered original bytes.
            if end > at {
                if is_json {
                    advance_json_string_state(line.get(at..end)?, &mut in_string, &mut escaped);
                }
                at = end;
            }
            continue;
        }
        let gap = line.get(at..start)?;
        if is_json {
            advance_json_string_state(gap, &mut in_string, &mut escaped);
        }
        out.push_str(gap);
        let replacement = if let Some(key) = pseudonym_key {
            veripii_core::pseudonym_for(rule, raw, key)
        } else {
            match placeholder {
                Some(text) => text.to_string(),
                None => format!("[veripii:{rule}]"),
            }
        };
        let needs_json_quotes = is_json && is_json_number(raw) && !in_string && {
            let prev = line[..start].trim_end().as_bytes().last().copied();
            let next = line[end..].trim_start().as_bytes().first().copied();
            matches!(prev, None | Some(b':' | b'[' | b','))
                && matches!(next, None | Some(b',' | b'}' | b']'))
        };
        if needs_json_quotes {
            out.push('"');
            out.push_str(&replacement);
            out.push('"');
        } else {
            out.push_str(&replacement);
        }
        if is_json {
            advance_json_string_state(raw, &mut in_string, &mut escaped);
        }
        at = end;
    }
    out.push_str(line.get(at..)?);
    Some(out)
}

fn rules_of(hits: &[&Hit]) -> String {
    let mut rules: Vec<&str> = Vec::new();
    for hit in hits {
        if !rules.contains(&hit.rule_id.as_str()) {
            rules.push(&hit.rule_id);
        }
    }
    rules.join(", ")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    path: Option<&Path>,
    output: Option<&Path>,
    in_place: bool,
    placeholder: Option<&str>,
    mode: RedactMode,
    block_only: bool,
    quiet: bool,
    explicit_config: Option<&Path>,
    overrides: ScannerOverrides,
) -> i32 {
    let is_stdin = path.is_none_or(|p| p == Path::new("-"));

    let mut in_place_perms: Option<Permissions> = None;
    if in_place {
        let Some(target) = path else {
            eprintln!("error: --in-place requires a file path");
            return 2;
        };
        if target == Path::new("-") {
            eprintln!("error: --in-place cannot be used with stdin ('-')");
            return 2;
        }
        match std::fs::symlink_metadata(target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    eprintln!(
                        "error: refusing to redact symlink '{}' in place",
                        target.display()
                    );
                    return 2;
                }
                if meta.is_dir() {
                    eprintln!("error: '{}' is a directory", target.display());
                    return 2;
                }
                if !meta.file_type().is_file() {
                    eprintln!("error: '{}' is not a regular file", target.display());
                    return 2;
                }
                in_place_perms = Some(meta.permissions());
            }
            Err(e) => {
                eprintln!("error: cannot access '{}': {e}", target.display());
                return 2;
            }
        }
    }

    let mut output_perms: Option<Permissions> = None;
    if let Some(dest) = output {
        match check_write_target(dest) {
            Ok(perms) => output_perms = perms,
            Err(msg) => {
                eprintln!("error: {msg}");
                return 2;
            }
        }
    }

    if !is_stdin && !in_place {
        let input_path = path.expect("non-stdin must have path");
        if let Ok(meta) = std::fs::symlink_metadata(input_path)
            && meta.is_dir()
        {
            eprintln!("error: '{}' is a directory", input_path.display());
            return 2;
        }
    }

    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("error: cannot determine current directory: {e}");
            return 2;
        }
    };

    let scanner = match Scanner::new_with_overrides(&cwd, explicit_config, overrides.clone()) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };

    let raw = if is_stdin {
        let mut buf = Zeroizing::new(Vec::new());
        if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
            eprintln!("error: cannot read stdin: {e}");
            return 2;
        }
        buf
    } else {
        let input_path = path.expect("non-stdin must have path");
        match std::fs::read(input_path) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(e) => {
                eprintln!("error: cannot read '{}': {e}", input_path.display());
                return 2;
            }
        }
    };

    if crate::redact_image::is_supported_image_bytes(&raw) {
        if is_stdin {
            eprintln!(
                "error: binary image input on stdin cannot be redacted here; save it to a file and run `veripii redact-image <FILE> --out <PATH>`"
            );
            return 2;
        }
        if mode == RedactMode::Pseudonymize {
            eprintln!(
                "error: --mode pseudonymize is not supported for image redaction (images are destructively overwritten with solid boxes)"
            );
            return 2;
        }
        if !in_place && output.is_none() {
            eprintln!(
                "error: image redaction writes binary output; pass --output <PATH> / --in-place, or use `veripii redact-image <FILE> --out <PATH>`"
            );
            return 2;
        }
        let input_path = path.expect("non-stdin must have path");
        let mut img_overrides = overrides;
        img_overrides.no_extract_containers = false;
        let img_scanner = match Scanner::new_with_overrides(&cwd, explicit_config, img_overrides) {
            Ok(s) => s,
            Err(msg) => {
                eprintln!("error: {msg}");
                return 2;
            }
        };
        if img_scanner.is_excluded(input_path) {
            eprintln!(
                "error: '{}' is excluded by exclude_paths and cannot be redacted safely",
                input_path.display()
            );
            return 2;
        }
        let opts = crate::redact_image::ImageRedactOptions {
            block_only,
            ..crate::redact_image::ImageRedactOptions::default()
        };
        return match crate::redact_image::redact_image_file(
            &img_scanner,
            input_path,
            output,
            in_place,
            &opts,
        ) {
            Ok((report, dest)) => {
                if !quiet {
                    let meta_msg = if report.metadata_stripped {
                        ", stripped metadata"
                    } else {
                        ""
                    };
                    eprintln!(
                        "Redacted {} region(s){meta_msg} -> {}",
                        report.redacted_regions,
                        dest.display()
                    );
                    if report.inline_allowed_count > 0 {
                        eprintln!(
                            "warning: {} finding(s) were suppressed by inline veripii:allow and not redacted",
                            report.inline_allowed_count
                        );
                    }
                    if report.redacted_regions == 0 {
                        eprintln!(
                            "warning: OCR found no PII/PCI regions to redact; visually inspect '{}' to confirm nothing sensitive remains",
                            dest.display()
                        );
                    }
                }
                0
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                2
            }
        };
    }

    if raw.contains(&0) {
        eprintln!("error: binary input cannot be redacted (contains NUL bytes)");
        return 2;
    }

    let text = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("error: input is not valid UTF-8 text (binary input cannot be redacted)");
            return 2;
        }
    };

    let scan_name = if is_stdin {
        Path::new("<stdin>")
    } else {
        path.expect("non-stdin must have path")
    };

    if !is_stdin && scanner.is_excluded(scan_name) {
        eprintln!(
            "error: '{}' is excluded by exclude_paths and cannot be redacted safely",
            scan_name.display()
        );
        return 2;
    }

    let scan = match scanner.scan(text.as_bytes(), scan_name) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };

    if !scan.skipped.is_empty() {
        eprintln!("error: input could not be scanned as text (binary or unsupported input)");
        return 2;
    }

    if placeholder.is_some() && mode == RedactMode::Pseudonymize {
        eprintln!("error: --placeholder cannot be used with --mode pseudonymize");
        return 2;
    }

    let key = (mode == RedactMode::Pseudonymize).then(veripii_core::pseudonym_key);
    let opts = RedactOptions {
        placeholder,
        block_only,
        mode,
        pseudonym_key: key.as_deref(),
    };
    let result = redact_with_options(&scanner, text, scan_name, &scan, &opts);
    drop(raw);

    if in_place {
        let target = path.expect("in_place requires path");
        if let Err(msg) = atomic_write(target, result.text.as_bytes(), in_place_perms) {
            eprintln!("error: {msg}");
            return 2;
        }
    } else if let Some(dest) = output {
        if let Err(msg) = atomic_write(dest, result.text.as_bytes(), output_perms) {
            eprintln!("error: {msg}");
            return 2;
        }
    } else {
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        if let Err(e) = handle
            .write_all(result.text.as_bytes())
            .and_then(|()| handle.flush())
        {
            eprintln!("error: cannot write to stdout: {e}");
            return 2;
        }
    }

    if !quiet {
        eprintln!("Redacted {} finding(s)", result.redacted_count);
    }

    0
}

fn check_write_target(path: &Path) -> Result<Option<Permissions>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to write to symlink '{}'", path.display()));
            }
            if meta.is_dir() {
                return Err(format!("output path '{}' is a directory", path.display()));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "output path '{}' is not a regular file",
                    path.display()
                ));
            }
            Ok(Some(meta.permissions()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot access '{}': {e}", path.display())),
    }
}

fn atomic_write(path: &Path, content: &[u8], perms: Option<Permissions>) -> Result<(), String> {
    atomic_write_with(
        path,
        content,
        perms,
        |file, bytes| {
            file.write_all(bytes)?;
            file.sync_all()
        },
        |temp_path, dest| temp_path.persist(dest),
    )
}

fn atomic_write_with<W, P>(
    path: &Path,
    content: &[u8],
    perms: Option<Permissions>,
    write_fn: W,
    persist_fn: P,
) -> Result<(), String>
where
    W: FnOnce(&mut File, &[u8]) -> std::io::Result<()>,
    P: FnOnce(TempPath, &Path) -> Result<(), PathPersistError>,
{
    let existing_perms = check_write_target(path)?;
    let target_perms = perms.or(existing_perms);

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create directory '{}': {e}", parent.display()))?;
    }

    let mut builder = Builder::new();
    builder.prefix(".veripii-redact-").suffix(".tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(Permissions::from_mode(0o600));
    }

    let mut tmp = builder.tempfile_in(parent).map_err(|err| {
        format!(
            "cannot create temporary file in '{}': {err}",
            parent.display()
        )
    })?;

    if let Err(err) = write_fn(tmp.as_file_mut(), content) {
        let tmp_display = tmp.path().display().to_string();
        drop(tmp);
        return Err(format!(
            "failed writing temporary file '{tmp_display}': {err}"
        ));
    }

    #[cfg(unix)]
    if let Some(ref p) = target_perms
        && let Err(err) = tmp.as_file().set_permissions(p.clone())
    {
        let tmp_display = tmp.path().display().to_string();
        drop(tmp);
        return Err(format!(
            "failed setting permissions on '{tmp_display}': {err}"
        ));
    }

    // Close the open handle before persisting so Windows MoveFileExW replaces
    // the destination atomically without deleting the original first.
    let temp_path = tmp.into_temp_path();
    if let Err(err) = persist_fn(temp_path, path) {
        // Dropping `err.path` removes only the temporary file; any existing
        // destination file stays intact.
        return Err(format!("cannot write '{}': {}", path.display(), err.error));
    }

    #[cfg(not(unix))]
    if let Some(ref p) = target_perms
        && let Err(err) = std::fs::set_permissions(path, p.clone())
    {
        return Err(format!(
            "failed setting permissions on '{}': {err}",
            path.display()
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::Path;

    use tempfile::PathPersistError;

    use super::{
        RedactOptions, atomic_write, atomic_write_with, redact_with_options, replace_spans,
    };
    use crate::scanner::Scanner;

    #[test]
    fn spans_are_replaced_in_place() {
        assert_eq!(
            replace_spans("pay 1234 now", vec![(4, 8, "pci.pan")], None).as_deref(),
            Some("pay [veripii:pci.pan] now")
        );
        // Two matches, given out of order.
        assert_eq!(
            replace_spans("a 12 b 34", vec![(7, 9, "y"), (2, 4, "x")], None).as_deref(),
            Some("a [veripii:x] b [veripii:y]")
        );
        // Custom placeholder.
        assert_eq!(
            replace_spans("pay 1234 now", vec![(4, 8, "pci.pan")], Some("[REDACTED]")).as_deref(),
            Some("pay [REDACTED] now")
        );
    }

    #[test]
    fn overlapping_spans_become_one_marker() {
        assert_eq!(
            replace_spans("x 123456 y", vec![(2, 6, "a"), (4, 8, "b")], None).as_deref(),
            Some("x [veripii:a] y")
        );
        // The second ends inside a two-byte letter.
        assert_eq!(
            replace_spans("x 12é y", vec![(2, 4, "a"), (3, 5, "b")], None),
            None
        );
    }

    #[test]
    fn ranges_off_the_line_or_inside_a_letter_are_refused() {
        assert_eq!(replace_spans("short", vec![(2, 40, "a")], None), None);
        assert_eq!(replace_spans("é1234", vec![(1, 3, "a")], None), None);
        assert_eq!(
            replace_spans("é1234", vec![(2, 6, "a")], None).as_deref(),
            Some("é[veripii:a]")
        );
    }

    #[test]
    fn redact_with_options_handles_clean_custom_placeholder_and_block_only() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let name = Path::new("<text>");

        let clean_text = "nothing sensitive here";
        let clean_scan = scanner.scan(clean_text.as_bytes(), name).unwrap();
        let clean_res = redact_with_options(
            &scanner,
            clean_text,
            name,
            &clean_scan,
            &RedactOptions::default(),
        );
        assert_eq!(clean_res.text, clean_text);
        assert_eq!(clean_res.redacted_count, 0);

        let email_text = "contact: alice.smith@acme-corp.io";
        let email_scan = scanner.scan(email_text.as_bytes(), name).unwrap();
        assert!(!email_scan.hits.is_empty());

        let default_res = redact_with_options(
            &scanner,
            email_text,
            name,
            &email_scan,
            &RedactOptions::default(),
        );
        assert!(!default_res.text.contains("alice.smith@acme-corp.io"));
        assert!(default_res.text.contains("[veripii:"));
        assert_eq!(default_res.redacted_count, email_scan.hits.len());

        let custom_res = redact_with_options(
            &scanner,
            email_text,
            name,
            &email_scan,
            &RedactOptions {
                placeholder: Some("***"),
                block_only: false,
                mode: super::RedactMode::Marker,
                pseudonym_key: None,
            },
        );
        assert_eq!(custom_res.text, "contact: ***");
        assert_eq!(custom_res.redacted_count, email_scan.hits.len());

        // Email alone is WARN; --block-only leaves WARN findings untouched.
        let block_only_res = redact_with_options(
            &scanner,
            email_text,
            name,
            &email_scan,
            &RedactOptions {
                placeholder: None,
                block_only: true,
                mode: super::RedactMode::Marker,
                pseudonym_key: None,
            },
        );
        assert_eq!(block_only_res.text, email_text);
        assert_eq!(block_only_res.redacted_count, 0);
    }

    fn has_temp_files(dir: &Path) -> bool {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with(".veripii-redact-") && name.ends_with(".tmp")
            })
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_preserves_existing_permissions_and_defaults_new_to_0600() {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();

        let new_file = dir.path().join("new.txt");
        atomic_write(&new_file, b"secret", None).unwrap();
        let new_mode = std::fs::metadata(&new_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(new_mode, 0o600);
        assert_eq!(std::fs::read(&new_file).unwrap(), b"secret");

        let existing = dir.path().join("existing.txt");
        std::fs::write(&existing, b"old").unwrap();
        std::fs::set_permissions(&existing, Permissions::from_mode(0o640)).unwrap();

        atomic_write(&existing, b"updated", None).unwrap();
        let kept_mode = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(kept_mode, 0o640);
        assert_eq!(std::fs::read(&existing).unwrap(), b"updated");

        atomic_write(&existing, b"explicit", Some(Permissions::from_mode(0o644))).unwrap();
        let explicit_mode = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(explicit_mode, 0o644);
        assert_eq!(std::fs::read(&existing).unwrap(), b"explicit");
        assert!(!has_temp_files(dir.path()));
    }

    #[test]
    fn atomic_write_write_failure_cleans_temp_and_preserves_original() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("dest.txt");
        std::fs::write(&dest, b"original content").unwrap();

        #[cfg(unix)]
        {
            use std::fs::Permissions;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest, Permissions::from_mode(0o640)).unwrap();
        }

        let err = atomic_write_with(
            &dest,
            b"new content",
            None,
            |file, _bytes| {
                file.write_all(b"partial")?;
                Err(std::io::Error::other("simulated disk full"))
            },
            |temp_path, target| temp_path.persist(target),
        )
        .unwrap_err();
        assert!(err.contains("simulated disk full"), "{err}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"original content");
        assert!(!has_temp_files(dir.path()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
        }
    }

    #[test]
    fn atomic_write_persist_failure_cleans_temp_and_preserves_original() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("dest.txt");
        std::fs::write(&dest, b"original content").unwrap();

        #[cfg(unix)]
        {
            use std::fs::Permissions;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest, Permissions::from_mode(0o640)).unwrap();
        }

        let err = atomic_write_with(
            &dest,
            b"new content",
            None,
            |file, bytes| {
                file.write_all(bytes)?;
                file.sync_all()
            },
            |temp_path, _target| {
                Err(PathPersistError {
                    error: std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated replace failure",
                    ),
                    path: temp_path,
                })
            },
        )
        .unwrap_err();
        assert!(err.contains("simulated replace failure"), "{err}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"original content");
        assert!(!has_temp_files(dir.path()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
        }
    }

    #[test]
    fn pseudonymize_is_deterministic_json_csv_safe_and_clean_on_rescan() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let key = [0x42u8; 32];
        let opts = RedactOptions {
            placeholder: None,
            block_only: false,
            mode: super::RedactMode::Pseudonymize,
            pseudonym_key: Some(&key),
        };

        let pan1 = format!("{}{}", "45320151", "12830366");
        let pan2 = format!("{}{}", "41111111", "11111111");
        let json_input = format!(
            r#"[{{"email":"alice.smith@acme-corp.io","pan":"{pan1}"}},{{"email":"alice.smith@acme-corp.io","pan":"{pan2}"}},{{"email":"bob.jones@acme-corp.io","pan":"{pan1}"}}]"#
        );
        let name = Path::new("customers.json");
        let scan = scanner.scan(json_input.as_bytes(), name).unwrap();
        let res = redact_with_options(&scanner, &json_input, name, &scan, &opts);

        assert!(!res.text.contains("alice.smith@acme-corp.io"));
        assert!(!res.text.contains("bob.jones@acme-corp.io"));
        assert!(!res.text.contains(&pan1));

        let parsed: serde_json::Value =
            serde_json::from_str(&res.text).expect("pseudonymized JSON must remain valid JSON");
        let rows = parsed.as_array().unwrap();
        assert_eq!(rows[0]["email"], rows[1]["email"]);
        assert_ne!(rows[0]["email"], rows[2]["email"]);
        assert_eq!(rows[0]["pan"], rows[2]["pan"]);
        assert_ne!(rows[0]["pan"], rows[1]["pan"]);
        assert!(
            rows[0]["email"]
                .as_str()
                .unwrap()
                .ends_with("@example.invalid")
        );

        let rescan = scanner.scan(res.text.as_bytes(), name).unwrap();
        assert!(
            rescan.hits.is_empty(),
            "pseudonymized text must have 0 hits on rescan, got: {:?}",
            rescan.hits.iter().map(|h| &h.rule_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn no_builtin_rule_pseudonym_triggers_rescan() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let key = [0x99u8; 32];
        let (_, rules) = veripii_rules::load_default_rules_and_categories();
        assert!(!rules.is_empty());

        let mut lines = Vec::new();
        for rule in &rules {
            let token = veripii_core::pseudonym_for(&rule.id, "synthetic-input-value", &key);
            assert!(
                token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'.' | b'-')),
                "unsafe chars in token for rule {}: {token}",
                rule.id
            );
            lines.push(format!("{}: {token}", rule.id));
        }
        let doc = lines.join("\n");
        let rescan = scanner
            .scan(doc.as_bytes(), Path::new("tokens.txt"))
            .unwrap();
        assert!(
            rescan.hits.is_empty(),
            "pseudonym tokens triggered rules: {:?}",
            rescan
                .hits
                .iter()
                .map(|h| (&h.rule_id, h.line))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn composite_table_dump_preserves_header_and_pseudonymizes_all_rows() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let key = [0x77u8; 32];
        let opts = RedactOptions {
            placeholder: None,
            block_only: false,
            mode: super::RedactMode::Pseudonymize,
            pseudonym_key: Some(&key),
        };

        let mut csv1 = String::from("first_name,last_name,dob,passport_number,salary\n");
        for i in 1..=30 {
            csv1.push_str(&format!(
                "First{i},Last{i},1990-01-{:02},PP{i:06},{}\n",
                (i % 28) + 1,
                50000 + i
            ));
        }
        let scan1 = scanner.scan(csv1.as_bytes(), Path::new("hr.csv")).unwrap();
        assert!(
            scan1
                .hits
                .iter()
                .any(|h| h.rule_id == "composite.pii_table_dump"),
            "expected composite.pii_table_dump"
        );
        let res1 = redact_with_options(&scanner, &csv1, Path::new("hr.csv"), &scan1, &opts);
        let out_lines1: Vec<&str> = res1.text.lines().collect();
        assert_eq!(
            out_lines1[0],
            "first_name,last_name,dob,passport_number,salary"
        );
        assert_eq!(out_lines1.len(), 31);
        for i in 1..=30 {
            assert!(!res1.text.contains(&format!("First{i},")));
            assert!(!res1.text.contains(&format!("PP{i:06}")));
        }

        let mut csv2 = String::from("full_name,dob,address\n");
        for i in 1..=30 {
            csv2.push_str(&format!(
                "Person {i},1985-05-{:02},{} Main St\n",
                (i % 28) + 1,
                i
            ));
        }
        let scan2 = scanner
            .scan(csv2.as_bytes(), Path::new("addr.csv"))
            .unwrap();
        let res2 = redact_with_options(&scanner, &csv2, Path::new("addr.csv"), &scan2, &opts);
        let out_lines2: Vec<&str> = res2.text.lines().collect();
        assert_eq!(out_lines2[0], "full_name,dob,address");
        assert_eq!(out_lines2.len(), 31);
        for i in 1..=30 {
            assert!(!res2.text.contains(&format!("Person {i},")));
            assert!(!res2.text.contains(&format!("{i} Main St")));
        }
    }

    #[test]
    fn single_line_json_with_multiple_pii_preserves_keys_and_valid_json() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let key = [0x88u8; 32];
        let opts = RedactOptions {
            placeholder: None,
            block_only: false,
            mode: super::RedactMode::Pseudonymize,
            pseudonym_key: Some(&key),
        };
        let email = format!("{}@{}", "alice.smith", "acme-corp.io");
        let phone = format!("+1415{}{}", "555", "0199");
        let ssn = format!("{}-{}-{}", "123", "45", "6789");
        let pan = format!("{}{}", "45320151", "12830366");
        let line = format!(r#"{{"email":"{email}","phone":"{phone}","ssn":"{ssn}","card":{pan}}}"#);
        let name = Path::new("record.json");
        let scan = scanner.scan(line.as_bytes(), name).unwrap();
        let res = redact_with_options(&scanner, &line, name, &scan, &opts);
        let parsed: serde_json::Value =
            serde_json::from_str(&res.text).expect("single-line JSON must stay valid JSON");
        assert!(parsed.get("email").is_some());
        assert!(parsed.get("phone").is_some());
        assert!(parsed.get("ssn").is_some());
        assert!(parsed.get("card").is_some());
        assert!(!res.text.contains(&email));
        assert!(!res.text.contains(&pan));
    }

    #[test]
    fn csv_with_utf8_bom_redacts_first_column_and_preserves_bom() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let key = [0x33u8; 32];
        let opts = RedactOptions {
            placeholder: None,
            block_only: false,
            mode: super::RedactMode::Pseudonymize,
            pseudonym_key: Some(&key),
        };
        let email = format!("{}@{}", "bom.user", "acme-corp.io");

        for header in [
            "\u{FEFF}first_name,dob,address,email",
            "\u{FEFF}\"first_name\",dob,address,email",
        ] {
            let mut csv = format!("{header}\n");
            for i in 1..=5 {
                csv.push_str(&format!("Name{i},1990-02-{:02},{i} Oak Ave,{email}\n", i));
            }
            let scan = scanner.scan(csv.as_bytes(), Path::new("bom.csv")).unwrap();
            let res = redact_with_options(&scanner, &csv, Path::new("bom.csv"), &scan, &opts);
            assert!(
                res.text.starts_with('\u{FEFF}'),
                "UTF-8 BOM must be preserved"
            );
            let lines: Vec<&str> = res.text.lines().collect();
            assert_eq!(lines[0], header);
            for i in 1..=5 {
                assert!(!res.text.contains(&format!("Name{i},")));
                assert!(!res.text.contains(&format!("{i} Oak Ave")));
            }
            assert!(!res.text.contains(&email));
        }
    }

    #[test]
    fn json_string_values_and_multiline_numbers_stay_valid_in_both_modes() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let key = [0x44u8; 32];
        let email = format!("{}@{}", "alice.smith", "acme-corp.io");
        let pan = format!("{}{}", "45320151", "12830366");

        let cases = [
            format!(r#"{{"msg": "user {email} paid"}}"#),
            format!(r#"{{"note": "card: {pan}, thanks"}}"#),
            format!(r#"{{"note": "cards: a, {pan}, b"}}"#),
            format!("{{\n  \"card_number\": {pan}\n}}"),
            format!("[\n  {pan},\n  {pan}\n]"),
        ];
        for mode in [super::RedactMode::Marker, super::RedactMode::Pseudonymize] {
            let opts = RedactOptions {
                placeholder: None,
                block_only: false,
                mode,
                pseudonym_key: (mode == super::RedactMode::Pseudonymize).then_some(&key),
            };
            for (idx, input) in cases.iter().enumerate() {
                let ext = if idx == 4 { "data.ndjson" } else { "data.json" };
                let name = Path::new(ext);
                let scan = scanner.scan(input.as_bytes(), name).unwrap();
                let res = redact_with_options(&scanner, input, name, &scan, &opts);
                let _: serde_json::Value = serde_json::from_str(&res.text).unwrap_or_else(|e| {
                    panic!(
                        "invalid JSON in mode {mode:?} for case {idx}: {e}\n{}",
                        res.text
                    )
                });
                assert!(!res.text.contains(&email));
                assert!(!res.text.contains(&pan));
            }
        }
    }

    #[test]
    fn table_and_log_pseudonyms_match_for_email_phone_card_and_iban() {
        let key = [0x55u8; 32];
        let email = format!("{}@{}", "Alice.Smith", "Acme-Corp.io");
        let phone = format!("+1 (415) {}-{}", "555", "0199");
        let pan = format!("{}-{}-{}-{}", "4532", "0151", "1283", "0366");
        let iban = "DE89 3704 0044 0532 0130 00";

        assert_eq!(
            veripii_core::pseudonym_for("table.email", &email, &key),
            veripii_core::pseudonym_for("contact.email", &email.to_ascii_lowercase(), &key)
        );
        assert_eq!(
            veripii_core::pseudonym_for("table.phone", &phone, &key),
            veripii_core::pseudonym_for("contact.phone_e164", "+14155550199", &key)
        );
        assert_eq!(
            veripii_core::pseudonym_for("table.pan", &pan, &key),
            veripii_core::pseudonym_for("pci.pan", &pan.replace('-', ""), &key)
        );
        assert_eq!(
            veripii_core::pseudonym_for("table.iban", iban, &key),
            veripii_core::pseudonym_for("pci.iban", &iban.replace(' ', ""), &key)
        );
        assert!(veripii_core::pseudonym_for("table.iban", iban, &key).starts_with("IBAN_"));
        assert!(veripii_core::pseudonym_for("table.pan", &pan, &key).starts_with("CARD_"));
    }

    #[test]
    fn table_dump_hides_only_malformed_row() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let key = [0x66u8; 32];
        let opts = RedactOptions {
            placeholder: None,
            block_only: false,
            mode: super::RedactMode::Pseudonymize,
            pseudonym_key: Some(&key),
        };
        let csv = "first_name,dob,address\nAlice,1990-01-01,1 Main St\nbad,row\nBob,1991-02-02,2 Oak St\nCharlie,1992-03-03,3 Elm St\n";
        let scan = scanner.scan(csv.as_bytes(), Path::new("mix.csv")).unwrap();
        let res = redact_with_options(&scanner, csv, Path::new("mix.csv"), &scan, &opts);
        let lines: Vec<&str> = res.text.lines().collect();
        assert_eq!(lines[0], "first_name,dob,address");
        assert!(lines[1].starts_with("PERSON_"));
        assert_eq!(lines[2], "[veripii: line hidden, composite.pii_table_dump]");
        assert!(lines[3].starts_with("PERSON_"));
        assert!(!res.text.contains("Alice"));
        assert!(!res.text.contains("Bob"));
    }

    #[test]
    fn table_dump_marker_mode_preserves_csv_column_count() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let opts = RedactOptions {
            placeholder: None,
            block_only: false,
            mode: super::RedactMode::Marker,
            pseudonym_key: None,
        };
        let csv = "first_name,dob,address\nAlice,1990-01-01,1 Main St\nBob,1991-02-02,2 Oak St\nCharlie,1992-03-03,3 Elm St\n";
        let scan = scanner.scan(csv.as_bytes(), Path::new("hr.csv")).unwrap();
        let res = redact_with_options(&scanner, csv, Path::new("hr.csv"), &scan, &opts);
        let lines: Vec<&str> = res.text.lines().collect();
        let header_cols = lines[0].split(',').count();
        assert_eq!(header_cols, 3);
        for line in &lines[1..] {
            assert_eq!(
                line.split(',').count(),
                header_cols,
                "row column count must match header: {line}"
            );
            assert!(line.contains("[veripii:composite.pii_table_dump]"));
        }
        assert!(!res.text.contains("Alice"));
        assert!(!res.text.contains("Bob"));
    }

    #[test]
    fn single_line_json_with_many_spans_is_linear_and_valid() {
        let count = 20_000usize;
        let num = format!("{}{}", "45320151", "12830366");
        let mut line = String::with_capacity(count * 24 + 2);
        let mut spans = Vec::with_capacity(count);
        line.push('[');
        for i in 0..count {
            if i > 0 {
                line.push(',');
            }
            let start = line.len();
            line.push_str(&num);
            let end = line.len();
            spans.push((start, end, "pci.pan"));
        }
        line.push(']');

        let key = [0x22u8; 32];
        let out = super::replace_spans_with_mode_ctx(&line, spans, None, Some(&key), true)
            .expect("replacement must succeed");
        let parsed: serde_json::Value =
            serde_json::from_str(&out).expect("large single-line JSON must remain valid JSON");
        assert_eq!(parsed.as_array().unwrap().len(), count);
        assert!(!out.contains(&num));
    }
}
