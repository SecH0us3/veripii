//! Shared formatting, sanitization, and attachment helpers for data-lake
//! container extractors (`avro`, `orc`, `arrow`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::{Reason, Walker, is_container, join};

/// Upper bound on formatted decimal scale to prevent DoS via padding zeroes.
pub(super) const MAX_DECIMAL_SCALE: usize = 1000;

/// Minimum budget charge per decoded element/row/cell inside nested loops.
pub(super) const VALUE_COST: usize = 16;

pub(super) fn push_sanitized(out: &mut String, s: &str) {
    out.extend(s.chars().map(|c| match c {
        '\t' | '\n' | '\r' | '\0' => ' ',
        other => other,
    }));
}

pub(super) fn sanitize_cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    push_sanitized(&mut out, s);
    out
}

pub(super) fn format_date(days: i64, out: &mut String) {
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = (z.saturating_sub(era.saturating_mul(146_097))) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64).saturating_add(era.saturating_mul(400));
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y.saturating_add(1) } else { y };
    let _ = write!(out, "{y:04}-{m:02}-{d:02}");
}

pub(super) fn format_time_millis(ms: i64, out: &mut String) {
    let total = ms.max(0);
    let h = total / 3_600_000;
    let m = (total / 60_000) % 60;
    let s = (total / 1_000) % 60;
    let rem = total % 1_000;
    let _ = write!(out, "{h:02}:{m:02}:{s:02}.{rem:03}");
}

pub(super) fn format_timestamp_millis(ms: i64, out: &mut String) {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    format_date(days, out);
    out.push('T');
    format_time_millis(rem, out);
    out.push('Z');
}

/// Formats a signed 128-bit integer with a bounded decimal scale.
pub(super) fn format_i128_decimal(val: i128, scale: usize, out: &mut String) -> Result<(), Reason> {
    if scale > MAX_DECIMAL_SCALE {
        return Err("unsupported");
    }
    let neg = val < 0;
    let abs = val.unsigned_abs().to_string();
    if neg {
        out.push('-');
    }
    if scale == 0 {
        out.push_str(&abs);
    } else if abs.len() <= scale {
        out.push_str("0.");
        for _ in 0..(scale - abs.len()) {
            out.push('0');
        }
        out.push_str(&abs);
    } else {
        let split = abs.len() - scale;
        out.push_str(&abs[..split]);
        out.push('.');
        out.push_str(&abs[split..]);
    }
    Ok(())
}

/// Collects nested container blobs and binary-skip flags while scanning rows.
pub(super) struct AttachmentCollector {
    pub(super) binary_skipped: bool,
    pub(super) attachments: Vec<(PathBuf, Zeroizing<Vec<u8>>)>,
    bytes_left: u64,
    max_entries: usize,
    capped: Option<Reason>,
}

impl AttachmentCollector {
    pub(super) fn new(walker: &Walker) -> Self {
        Self {
            binary_skipped: false,
            attachments: Vec::new(),
            bytes_left: walker.bytes_left,
            max_entries: walker.attachment_entries_left,
            capped: None,
        }
    }

    pub(super) fn handle_blob(
        &mut self,
        address: &Path,
        line: u32,
        col: usize,
        raw: &[u8],
        out: &mut String,
    ) {
        if is_container(Path::new("blob"), raw) {
            if self.capped.is_some() {
                return;
            }
            if self.attachments.len() >= self.max_entries {
                self.capped = Some("limit_entries");
                return;
            }
            let Some(rem) = self.bytes_left.checked_sub(raw.len() as u64) else {
                self.capped = Some("limit_size");
                return;
            };
            self.bytes_left = rem;
            let name = format!("row-{line}-column-{col}");
            self.attachments
                .push((join(address, &name), Zeroizing::new(raw.to_vec())));
        } else if !raw.contains(&0)
            && let Ok(text) = std::str::from_utf8(raw)
        {
            push_sanitized(out, text);
        } else if !raw.is_empty() {
            self.binary_skipped = true;
        }
    }

    pub(super) fn flush(self, walker: &mut Walker, path: &Path, address: &Path, depth: usize) {
        if self.binary_skipped {
            walker.skip(address, "binary");
        }
        for (att_path, data) in self.attachments {
            if !walker.open_attachment(path, att_path, data, depth) {
                break;
            }
        }
        if let Some(reason) = self.capped
            && !walker.attachment_exhausted
        {
            if matches!(reason, "limit_size" | "limit_entries") {
                walker.attachment_exhausted = true;
            }
            walker.note_skipped(path, reason);
        }
    }
}
