//! Records that deleted or changed rows leave behind in SQLite pages.
//!
//! SQLite does not wipe a deleted row unless `secure_delete` is on. Its cell
//! stays in the page as a free block (the first four bytes overwritten with
//! the free-block header) or in the unused gap of the page, and whole pages
//! go to the free list. Old versions of pages also sit in `-wal` and
//! `-journal` files. This module reads records back from such bytes.
//!
//! Nothing here trusts the bytes: every read is bounds-checked, every loop
//! moves forward, and a reading is kept only when all its text is valid and
//! its value types fit the table.

use std::cell::Cell;

use super::sqlite::{Encoding, Value, be16, value, varint};

/// Steps of work allowed for reading deleted rows of one file. A crafted
/// page can make every byte look like the start of a record with thousands
/// of columns; the budget stops that, and the caller reports what is left
/// unread as `deleted_rows`.
pub(super) struct Work(Cell<u64>);

impl Work {
    /// Enough for many passes over every byte of a normal file.
    pub(super) fn for_bytes(bytes: usize) -> Self {
        Self(Cell::new((bytes as u64).saturating_mul(16).max(1 << 20)))
    }

    fn spend(&self, steps: u64) -> bool {
        let left = self.0.get();
        self.0.set(left.saturating_sub(steps));
        left >= steps
    }

    pub(super) fn exhausted(&self) -> bool {
        self.0.get() == 0
    }
}

/// One bit per kind of value, so a column can allow several.
pub(super) const NULL: u8 = 1;
const INTEGER: u8 = 2;
const REAL: u8 = 4;
const TEXT: u8 = 8;
const BLOB: u8 = 16;

/// Allowed kinds per column, in storage order.
pub(super) type Pattern = Vec<u8>;

/// SQLite's limit on columns in a table (`SQLITE_MAX_COLUMN`, highest setting).
pub(super) const MAX_COLUMNS: usize = 32_767;

/// The kind bit of a serial type, `None` for the reserved types 10 and 11.
pub(super) fn kind_of(serial: u64) -> Option<u8> {
    Some(match serial {
        0 => NULL,
        1..=6 | 8 | 9 => INTEGER,
        7 => REAL,
        10 | 11 => return None,
        n if n % 2 == 0 => BLOB,
        _ => TEXT,
    })
}

fn size_of(serial: u64) -> Option<usize> {
    match serial {
        0 | 8 | 9 => Some(0),
        1..=4 => Some(serial as usize),
        5 => Some(6),
        6 | 7 => Some(8),
        10 | 11 => None,
        n => usize::try_from((n - 12) / 2).ok(),
    }
}

/// A row read back from a page.
pub(super) struct Recovered<'a> {
    /// Known when the cell header survived.
    pub rowid: Option<i64>,
    pub types: Vec<u64>,
    pub values: Vec<Value<'a>>,
}

/// Text that a program wrote: valid in the database encoding, no control
/// characters other than tab and line breaks.
fn plausible(encoding: Encoding, raw: &[u8]) -> bool {
    let fine = |c: char| !c.is_control() || matches!(c, '\t' | '\n' | '\r');
    match encoding {
        Encoding::Utf8 => std::str::from_utf8(raw).is_ok_and(|s| s.chars().all(fine)),
        Encoding::Utf16(order) => {
            let (pairs, rest) = raw.as_chunks::<2>();
            rest.is_empty()
                && char::decode_utf16(pairs.iter().map(|&p| match order {
                    crate::binary::Utf16Encoding::Le => u16::from_le_bytes(p),
                    crate::binary::Utf16Encoding::Be => u16::from_be_bytes(p),
                }))
                .all(|c| c.is_ok_and(fine))
        }
    }
}

/// Whether the types fit a table: not more columns, and each kind allowed.
pub(super) fn fits(types: &[u64], pattern: &[u8]) -> bool {
    types.len() <= pattern.len()
        && types
            .iter()
            .zip(pattern)
            .all(|(&t, &allowed)| kind_of(t).is_some_and(|k| k == NULL || allowed & k != 0))
}

/// Values for `types` from `body`; text must be plausible.
fn decode<'a>(
    types: &[u64],
    body: &'a [u8],
    encoding: Encoding,
) -> Option<(Vec<Value<'a>>, usize)> {
    let mut at = 0usize;
    let mut out = Vec::with_capacity(types.len());
    for &serial in types {
        let size = size_of(serial)?;
        let raw = body.get(at..at.checked_add(size)?)?;
        if kind_of(serial)? == TEXT && !plausible(encoding, raw) {
            return None;
        }
        at += size;
        out.push(value(serial, raw));
    }
    Some((out, at))
}

/// Reads a cell header and the record after it: payload length, rowid when
/// the cell belongs to a table, record header, values. The payload must fit
/// before `end` and be used up exactly.
fn cell<'a>(
    page: &'a [u8],
    at: usize,
    end: usize,
    with_rowid: bool,
    max_columns: usize,
    encoding: Encoding,
    work: &Work,
) -> Option<(Recovered<'a>, usize)> {
    if !work.spend(1) {
        return None;
    }
    let mut i = at;
    let length = usize::try_from(varint(page, &mut i).ok()?).ok()?;
    let rowid = if with_rowid {
        Some(varint(page, &mut i).ok()? as i64)
    } else {
        None
    };
    let stop = i.checked_add(length)?;
    if length < 2 || stop > end {
        return None;
    }
    let record = &page[i..stop];
    let mut j = 0usize;
    let header = usize::try_from(varint(record, &mut j).ok()?).ok()?;
    if header < 2 || header > record.len() {
        return None;
    }
    let mut types = Vec::new();
    while j < header {
        if types.len() == max_columns || !work.spend(1) {
            return None;
        }
        types.push(varint(record, &mut j).ok()?);
    }
    if j != header {
        return None;
    }
    let (values, used) = decode(&types, &record[header..], encoding)?;
    if header + used != record.len() {
        return None;
    }
    Some((
        Recovered {
            rowid,
            types,
            values,
        },
        stop,
    ))
}

/// A cell whose first four bytes were overwritten by a free-block header:
/// the payload length, the rowid, the record header length and maybe the
/// first types are gone. The places the types most likely start are tried
/// first; lost leading types count as NULL. The first reading that fits the
/// table and holds some text wins.
fn headless<'a>(
    page: &'a [u8],
    at: usize,
    end: usize,
    pattern: &[u8],
    encoding: Encoding,
    work: &Work,
) -> Option<(Recovered<'a>, usize)> {
    if pattern.is_empty() {
        return None;
    }
    for start in [at + 4, at + 5, at + 3, at + 6, at + 2] {
        if start >= end {
            continue;
        }
        for lost in [1usize, 0, 2] {
            if lost >= pattern.len() || pattern[..lost].iter().any(|&k| k & NULL == 0) {
                continue;
            }
            let mut types = vec![0u64; lost];
            let mut i = start;
            let mut complete = true;
            while types.len() < pattern.len() {
                if i >= end || !work.spend(1) {
                    complete = false;
                    break;
                }
                match varint(&page[..end], &mut i) {
                    Ok(t) => types.push(t),
                    Err(_) => {
                        complete = false;
                        break;
                    }
                }
            }
            if !complete || !fits(&types, pattern) {
                continue;
            }
            let Some((values, used)) = decode(&types, &page[i..end], encoding) else {
                continue;
            };
            let has_text = values
                .iter()
                .any(|v| matches!(v, Value::Text(raw) if !raw.is_empty()));
            if used == 0 || !has_text {
                continue;
            }
            return Some((
                Recovered {
                    rowid: None,
                    types,
                    values,
                },
                i + used,
            ));
        }
    }
    None
}

/// Whole cells lying one after another in `start..end`. Bytes that start no
/// cell are stepped over one at a time.
#[allow(clippy::too_many_arguments)]
fn gap<'a>(
    page: &'a [u8],
    start: usize,
    end: usize,
    pattern: Option<&[u8]>,
    max_columns: usize,
    encoding: Encoding,
    work: &Work,
    out: &mut Vec<Recovered<'a>>,
) {
    let mut at = start;
    while at < end && !work.exhausted() {
        match cell(page, at, end, true, max_columns, encoding, work) {
            Some((found, next))
                if pattern.is_none_or(|p| fits(&found.types, p))
                    && found.values.iter().any(|v| !matches!(v, Value::Null)) =>
            {
                out.push(found);
                at = next;
            }
            _ => at += 1,
        }
    }
}

/// Whole cells anywhere in `start..end` of an old page, such as a free-list
/// trunk page whose start was overwritten.
pub(super) fn cells_in<'a>(
    page: &'a [u8],
    start: usize,
    end: usize,
    max_columns: usize,
    encoding: Encoding,
    work: &Work,
) -> Vec<Recovered<'a>> {
    let mut out = Vec::new();
    gap(
        page,
        start,
        end,
        None,
        max_columns,
        encoding,
        work,
        &mut out,
    );
    out
}

/// Header offset of a b-tree page: page 1 starts with the database header.
pub(super) fn header_offset(number: usize) -> usize {
    if number == 1 { 100 } else { 0 }
}

/// Rows of a table leaf page through its cell pointers. Only payloads that
/// fit in the page are read: overflow chains of old pages are not followed.
pub(super) fn leaf_cells<'a>(
    page: &'a [u8],
    header: usize,
    max_columns: usize,
    encoding: Encoding,
    work: &Work,
) -> Vec<Recovered<'a>> {
    let mut out = Vec::new();
    if page.get(header) != Some(&13) {
        return out;
    }
    let Ok(count) = be16(page, header + 3) else {
        return out;
    };
    for i in 0..count {
        let Ok(at) = be16(page, header + 8 + 2 * i) else {
            break;
        };
        if let Some((found, _)) = cell(page, at, page.len(), true, max_columns, encoding, work) {
            out.push(found);
        }
    }
    out
}

/// Kinds seen per column in `rows`; NULL is always allowed.
pub(super) fn pattern_of(rows: &[Recovered]) -> Pattern {
    let mut pattern: Pattern = Vec::new();
    for row in rows {
        for (index, &serial) in row.types.iter().enumerate() {
            if index == pattern.len() {
                pattern.push(NULL);
            }
            pattern[index] |= kind_of(serial).unwrap_or(0);
        }
    }
    pattern
}

/// What deleted cells left in a table leaf page: the gap between the cell
/// pointers and the cell content, and the chain of free blocks.
pub(super) fn leftovers<'a>(
    page: &'a [u8],
    header: usize,
    pattern: &[u8],
    max_columns: usize,
    encoding: Encoding,
    work: &Work,
) -> Vec<Recovered<'a>> {
    let mut out = Vec::new();
    if page.get(header) != Some(&13) {
        return out;
    }
    let (Ok(count), Ok(content)) = (be16(page, header + 3), be16(page, header + 5)) else {
        return out;
    };
    let content = if content == 0 { 65_536 } else { content };
    let pointers_end = header + 8 + 2 * count;
    let known = (!pattern.is_empty()).then_some(pattern);
    gap(
        page,
        pointers_end,
        content.min(page.len()),
        known,
        max_columns,
        encoding,
        work,
        &mut out,
    );

    // Free blocks are chained in increasing order of offset.
    let mut block = be16(page, header + 1).unwrap_or(0);
    let mut previous = 0usize;
    while block > previous && block >= pointers_end && block + 4 <= page.len() {
        let (Ok(next), Ok(size)) = (be16(page, block), be16(page, block + 2)) else {
            break;
        };
        let end = (block + size).min(page.len());
        if size >= 4 {
            let mut rest = block + 4;
            if let Some((found, after)) = headless(page, block, end, pattern, encoding, work) {
                out.push(found);
                rest = after;
            }
            // Deleted neighbours merged into this block keep their cell header.
            gap(
                page,
                rest,
                end,
                known,
                max_columns,
                encoding,
                work,
                &mut out,
            );
        }
        previous = block;
        block = next;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(types: &[u64], body: &[u8]) -> Vec<u8> {
        let mut out = vec![(types.len() + 1) as u8];
        out.extend(types.iter().map(|&t| t as u8));
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn a_cell_with_its_header_is_read() {
        let mut page = vec![0u8; 64];
        let rec = record(&[0, 23], b"hello");
        page[10] = rec.len() as u8;
        page[11] = 7;
        page[12..12 + rec.len()].copy_from_slice(&rec);
        let (found, end) = cell(
            &page,
            10,
            64,
            true,
            10,
            Encoding::Utf8,
            &Work::for_bytes(64),
        )
        .unwrap();
        assert_eq!(found.rowid, Some(7));
        assert!(matches!(found.values[1], Value::Text(b"hello")));
        assert_eq!(end, 12 + rec.len());
    }

    #[test]
    fn a_cell_with_a_lost_head_is_read_when_it_fits() {
        // Payload length, rowid, header length and the first type (NULL)
        // were overwritten by a free-block header.
        let mut page = vec![0u8; 64];
        let rec = record(&[0, 23, 21], b"hellocard");
        page[10..12].copy_from_slice(&[9, 3]);
        page[12..12 + rec.len()].copy_from_slice(&rec);
        page[10..14].copy_from_slice(&[0, 0, 0, 30]);
        let pattern = vec![NULL | INTEGER, TEXT, TEXT];
        let (found, _) = headless(
            &page,
            10,
            40,
            &pattern,
            Encoding::Utf8,
            &Work::for_bytes(64),
        )
        .unwrap();
        assert!(matches!(found.values[1], Value::Text(b"hello")));
        assert!(matches!(found.values[2], Value::Text(b"card")));
        // A table of integers does not accept this reading.
        let numbers = vec![NULL | INTEGER, INTEGER, INTEGER];
        assert!(
            headless(
                &page,
                10,
                40,
                &numbers,
                Encoding::Utf8,
                &Work::for_bytes(64)
            )
            .is_none()
        );
    }

    #[test]
    fn hostile_free_blocks_end() {
        let mut page = vec![0u8; 512];
        page[0] = 13;
        // Content starts at 100; the first free block at 200 points back to itself.
        page[5..7].copy_from_slice(&100u16.to_be_bytes());
        page[1..3].copy_from_slice(&200u16.to_be_bytes());
        page[200..204].copy_from_slice(&[0, 200, 0xff, 0xff]);
        assert!(
            leftovers(
                &page,
                0,
                &[NULL, TEXT],
                10,
                Encoding::Utf8,
                &Work::for_bytes(512)
            )
            .is_empty()
        );
        // A block that claims to run past the page.
        page[200..204].copy_from_slice(&[0, 0, 0xff, 0xf0]);
        assert!(
            leftovers(
                &page,
                0,
                &[NULL, TEXT],
                10,
                Encoding::Utf8,
                &Work::for_bytes(512)
            )
            .is_empty()
        );
        // Control characters are not text a program wrote.
        assert!(!plausible(Encoding::Utf8, b"a\x01b"));
        assert!(plausible(Encoding::Utf8, "card\tnote".as_bytes()));
    }

    /// Every byte of this page starts a cell whose record header claims many
    /// one-byte types: without a budget each offset costs thousands of steps.
    #[test]
    fn crafted_gaps_use_up_the_budget() {
        let mut page = vec![0x01u8; 65_536];
        page[0] = 13;
        page[3..5].copy_from_slice(&0u16.to_be_bytes());
        page[5..7].copy_from_slice(&0u16.to_be_bytes());
        let work = Work::for_bytes(page.len());
        let started = std::time::Instant::now();
        let _ = leftovers(&page, 0, &[], MAX_COLUMNS, Encoding::Utf8, &work);
        let _ = cells_in(&page, 8, page.len(), MAX_COLUMNS, Encoding::Utf8, &work);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn short_freeblock_in_one_or_two_column_table_does_not_panic() {
        let mut page = vec![0u8; 512];
        page[0] = 13;
        // First freeblock at offset 200, next = 0, size = 4 (and also test size = 5).
        page[1..3].copy_from_slice(&200u16.to_be_bytes());
        page[5..7].copy_from_slice(&400u16.to_be_bytes());
        for size in [4u16, 5u16] {
            page[200..202].copy_from_slice(&0u16.to_be_bytes());
            page[202..204].copy_from_slice(&size.to_be_bytes());
            for pattern in [&[NULL | TEXT][..], &[NULL | TEXT, NULL | TEXT][..]] {
                let rows = leftovers(&page, 0, pattern, 10, Encoding::Utf8, &Work::for_bytes(512));
                assert!(rows.is_empty());
            }
        }
    }
}
