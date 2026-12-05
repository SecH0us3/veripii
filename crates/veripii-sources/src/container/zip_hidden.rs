//! Data that a ZIP file keeps outside the entries its directory lists.
//!
//! The directory names each entry once: an older copy with the same name
//! (Python's append mode writes one), an entry left out of a rewritten
//! directory, and bytes appended after the end record are all still in the
//! file. They are found from the bytes no listed entry or directory record
//! covers. Comments of the archive and of its entries are read as text.

use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::ops::Range;
use std::path::Path;

use zeroize::Zeroizing;

use super::{Walker, format_of, is_ignored_entry, join, push_line};
use crate::binary::{detect_utf16, is_probably_binary};

type Archive<'a> = zip::ZipArchive<Cursor<&'a [u8]>>;

const LOCAL_HEADER: &[u8] = b"PK\x03\x04";
const DESCRIPTOR: &[u8] = b"PK\x07\x08";
/// Directory records of an older directory: names only, nothing to read.
const DIRECTORY_RECORDS: [&[u8]; 3] = [b"PK\x01\x02", b"PK\x05\x06", b"PK\x06\x06"];
const END_RECORD: &[u8] = b"PK\x05\x06";
/// Shorter leftovers are padding or the tail of a data descriptor.
const MIN_LEFTOVER: usize = 16;

const DELETED: &str = " (deleted)";
const OUTSIDE: &str = "(outside entries)";

fn le16(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?).into())
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// A local file header: what it says about the entry after it.
struct Local<'a> {
    flags: u16,
    method: u16,
    crc: u32,
    packed: usize,
    size: usize,
    name: &'a [u8],
    /// Where the entry's data starts.
    data: usize,
}

fn local(bytes: &[u8], at: usize) -> Option<Local<'_>> {
    if bytes.get(at..at + 4)? != LOCAL_HEADER {
        return None;
    }
    let name_len = le16(bytes, at + 26)?;
    let extra_len = le16(bytes, at + 28)?;
    let name = bytes.get(at + 30..at + 30 + name_len)?;
    let data = at + 30 + name_len + extra_len;
    (data <= bytes.len()).then_some(Local {
        flags: le16(bytes, at + 6)? as u16,
        method: le16(bytes, at + 8)? as u16,
        crc: le32(bytes, at + 14)?,
        packed: le32(bytes, at + 18)? as usize,
        size: le32(bytes, at + 22)? as usize,
        name,
        data,
    })
}

/// End of the data descriptor that may follow an entry's data.
fn after_descriptor(bytes: &[u8], end: usize) -> usize {
    let signed = bytes.get(end..end + 4) == Some(DESCRIPTOR);
    (end + if signed { 16 } else { 12 }).min(bytes.len())
}

/// Ranges of `0..len` that `used` does not cover.
fn gaps(mut used: Vec<Range<usize>>, len: usize) -> Vec<Range<usize>> {
    used.sort_by_key(|r| r.start);
    let mut out = Vec::new();
    let mut at = 0;
    for range in used {
        if range.start > at {
            out.push(at..range.start.min(len));
        }
        at = at.max(range.end);
    }
    if at < len {
        out.push(at..len);
    }
    out.retain(|r| !r.is_empty());
    out
}

/// Text or another container. Other binary bytes outside the entries are
/// common (signing blocks, tool indexes) and say nothing a scan can read,
/// so they are passed over rather than reported as skipped.
fn worth_reading(path: &Path, bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(8192)];
    !DIRECTORY_RECORDS.iter().any(|s| bytes.starts_with(s))
        && bytes.iter().filter(|&&b| b != 0).count() >= MIN_LEFTOVER
        && (format_of(path, head).is_some()
            || detect_utf16(head).is_some()
            || !is_probably_binary(head))
}

impl Walker {
    /// Comments, older copies, unlisted entries and bytes outside the
    /// entries of a ZIP file that `archive` was opened from.
    pub(super) fn zip_hidden(
        &mut self,
        archive: &mut Archive,
        path: &Path,
        bytes: &[u8],
        depth: usize,
    ) {
        if self.exhausted {
            return;
        }
        let mut used = Vec::new();
        let mut live = HashSet::new();
        let mut comments = Zeroizing::new(String::new());
        if !archive.comment().is_empty() {
            comments.push_str("archive: ");
            push_line(&mut comments, &String::from_utf8_lossy(archive.comment()));
            comments.push('\n');
        }
        for index in 0..archive.len() {
            let Ok(file) = archive.by_index_raw(index) else {
                continue;
            };
            let name = file.name().map(|n| n.to_string()).unwrap_or_default();
            if !file.comment_raw().is_empty() {
                push_line(&mut comments, &name);
                comments.push_str(": ");
                push_line(&mut comments, &String::from_utf8_lossy(file.comment_raw()));
                comments.push('\n');
            }
            live.insert((file.name_raw().to_vec(), file.crc32(), file.size()));
            let start = usize::try_from(file.header_start()).unwrap_or(usize::MAX);
            let Some(header) = local(bytes, start) else {
                continue;
            };
            let end = header
                .data
                .saturating_add(usize::try_from(file.compressed_size()).unwrap_or(usize::MAX))
                .min(bytes.len());
            let end = if header.flags & 8 != 0 {
                after_descriptor(bytes, end)
            } else {
                end
            };
            used.push(start..end);
        }
        // The directory and the end record with the archive comment.
        let directory = usize::try_from(archive.central_directory_start()).unwrap_or(usize::MAX);
        let comment_len = archive.comment().len();
        let end_record = (directory.min(bytes.len())..bytes.len().saturating_sub(21))
            .rev()
            .find(|&at| {
                bytes[at..].starts_with(END_RECORD) && le16(bytes, at + 20) == Some(comment_len)
            });
        match end_record {
            Some(at) => used.push(directory..at + 22 + comment_len),
            // Without it nothing outside the entries can be told apart.
            None => return,
        }

        if !comments.is_empty() && self.charge(comments.len()).is_ok() {
            let location = self.location(&join(path, "(comments)"), false);
            self.units.push(veripii_core::ScanUnit::Text {
                location,
                content: std::mem::take(&mut *comments).into_bytes(),
                added_lines: None,
                csv_header: None,
            });
        }

        for gap in gaps(used, bytes.len()) {
            if self.exhausted {
                return;
            }
            self.zip_gap(bytes, gap, path, &live, depth);
        }
    }

    /// Entries found by their local headers inside `gap`, then whatever is
    /// left of it as one piece each.
    fn zip_gap(
        &mut self,
        bytes: &[u8],
        gap: Range<usize>,
        path: &Path,
        live: &HashSet<(Vec<u8>, u32, u64)>,
        depth: usize,
    ) {
        let mut taken = Vec::new();
        let mut at = gap.start;
        while at + 4 <= gap.end {
            let Some(found) = bytes[at..gap.end]
                .windows(4)
                .position(|w| w == LOCAL_HEADER)
            else {
                break;
            };
            at += found;
            match self.zip_unlisted(bytes, at, gap.end, path, live, depth) {
                Some(end) => {
                    taken.push(at..end);
                    at = end;
                }
                None if self.exhausted => return,
                None => at += 4,
            }
        }
        let rest: Vec<Range<usize>> = gaps(
            taken
                .iter()
                .map(|r| r.start - gap.start..r.end - gap.start)
                .collect(),
            gap.len(),
        );
        for piece in rest {
            let piece = &bytes[gap.start + piece.start..gap.start + piece.end];
            if !worth_reading(path, piece) {
                continue;
            }
            if !self.take_entry(path) {
                return;
            }
            if let Err(reason) = self.charge(piece.len()) {
                self.skip(path, reason);
                return;
            }
            self.entry(join(path, OUTSIDE), Zeroizing::new(piece.to_vec()), depth);
        }
    }

    /// One entry that the directory does not list, at `at`. Returns where it
    /// ends, or `None` when its bytes cannot be read as an entry; they are
    /// then read as a piece outside the entries.
    fn zip_unlisted(
        &mut self,
        bytes: &[u8],
        at: usize,
        limit: usize,
        path: &Path,
        live: &HashSet<(Vec<u8>, u32, u64)>,
        depth: usize,
    ) -> Option<usize> {
        let header = local(bytes, at)?;
        if header.data > limit {
            return None;
        }
        let streamed = header.flags & 8 != 0 && header.packed == 0;
        let name = String::from_utf8_lossy(header.name).into_owned();
        let address = join(path, &format!("{name}{DELETED}"));
        let known_end = header
            .data
            .checked_add(header.packed)
            .filter(|&e| e <= limit);
        if header.flags & 1 != 0 || !matches!(header.method, 0 | 8) {
            // Its end is only known from the header.
            let end = known_end?;
            if self.take_entry(path) {
                let reason = if header.flags & 1 != 0 {
                    "encrypted"
                } else {
                    "unsupported"
                };
                self.skip(&address, reason);
            }
            return Some(end);
        }

        let (data, end) = if header.method == 0 {
            // A stored entry written as a stream has no length anywhere.
            let end = known_end.filter(|_| !streamed)?;
            let data = &bytes[header.data..end];
            let mut crc = flate2::Crc::new();
            crc.update(data);
            if crc.sum() != header.crc || data.len() != header.size {
                return None;
            }
            if !self.take_entry(path) {
                return None;
            }
            if let Err(reason) = self.charge(data.len()) {
                self.skip(&address, reason);
                return None;
            }
            (Zeroizing::new(data.to_vec()), end)
        } else {
            let input = match known_end {
                Some(end) if !streamed => &bytes[header.data..end],
                _ => &bytes[header.data..limit],
            };
            // A deflate stream that does not even start is not an entry.
            let mut probe = [0u8; 1];
            if flate2::read::DeflateDecoder::new(input)
                .read(&mut probe)
                .is_err()
            {
                return None;
            }
            if !self.take_entry(path) {
                return None;
            }
            let mut decoder = flate2::read::DeflateDecoder::new(input);
            match self.read(&mut decoder, input.len() as u64) {
                Ok(data) => {
                    let end = header.data + decoder.total_in() as usize;
                    (data, end)
                }
                Err("corrupt") => return None,
                Err(reason) => {
                    self.skip(&address, reason);
                    return Some(known_end.unwrap_or(limit));
                }
            }
        };
        let end = if header.flags & 8 != 0 {
            after_descriptor(bytes, end).min(limit)
        } else {
            end
        };

        if !streamed {
            let mut crc = flate2::Crc::new();
            crc.update(&data);
            if crc.sum() != header.crc || data.len() != header.size {
                // Overwritten in part: the bytes are read as they are.
                return None;
            }
        }
        let mut crc = flate2::Crc::new();
        crc.update(&data);
        let same_as_live = live.contains(&(header.name.to_vec(), crc.sum(), data.len() as u64));
        if !same_as_live && !is_ignored_entry(&name) {
            self.entry(address, data, depth);
        }
        Some(end)
    }
}
