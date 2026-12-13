//! A small read-only reader of the SQLite file format
//! (<https://www.sqlite.org/fileformat2.html>). No SQL is executed.
//!
//! Every page is visited at most once, so damaged or hostile page links end.
//! Deleted rows are read back from free blocks, unused gaps and free pages
//! (see `sqlite_pages`), and old page versions from `-wal` and `-journal` files.

use std::collections::HashSet;
use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::sqlite_pages::{
    self, MAX_COLUMNS as MAX_RECORD_COLUMNS, NULL, Pattern, Recovered, Work, fits, header_offset,
    kind_of, leaf_cells, leftovers, pattern_of,
};
use super::{CHUNK_BYTES, Reason, Walker, format_of, join, push_line};
use crate::binary::{Utf16Encoding, decode_utf16_bytes};

pub(super) const MAGIC: &[u8] = b"SQLite format 3\0";
/// Write-ahead log, with big-endian or little-endian checksums.
pub(super) const WAL_MAGIC: [&[u8]; 2] = [&[0x37, 0x7f, 0x06, 0x82], &[0x37, 0x7f, 0x06, 0x83]];
/// Rollback journal header.
pub(super) const JOURNAL_MAGIC: &[u8] = &[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
/// Values of live rows remembered to leave out their old copies; past this,
/// copies may be reported twice.
const MAX_LIVE_VALUES: usize = 4_000_000;
/// Integers this large may be a card or an ID; smaller ones are counters.
const LARGE_INTEGER: i64 = 100_000;

/// Most columns `CREATE TABLE` can declare.
const MAX_COLUMNS: usize = 32_767;

#[derive(Clone, Copy)]
pub(super) enum Encoding {
    Utf8,
    Utf16(Utf16Encoding),
}

struct Database<'a> {
    bytes: &'a [u8],
    page_size: usize,
    /// Page size without the reserved tail.
    usable: usize,
    encoding: Encoding,
    visited: Vec<bool>,
    /// Payload bytes that may still be copied: many cells can point at one record.
    budget: u64,
    /// Table leaf pages seen by the last `walk`.
    leaves: Vec<usize>,
}

/// Receives the rowid (if the table has one) and the record of a row.
type RowVisitor<'a> = dyn FnMut(Option<i64>, &[u8]) -> Result<(), Reason> + 'a;

pub(super) enum Value<'a> {
    Null,
    Integer(i64),
    Real(f64),
    Text(&'a [u8]),
    Blob(&'a [u8]),
}

pub(super) fn be16(bytes: &[u8], at: usize) -> Result<usize, Reason> {
    match bytes.get(at..at + 2) {
        Some(b) => Ok(usize::from(u16::from_be_bytes([b[0], b[1]]))),
        None => Err("corrupt"),
    }
}

fn be32(bytes: &[u8], at: usize) -> Result<usize, Reason> {
    match bytes.get(at..at + 4) {
        Some(b) => Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize),
        None => Err("corrupt"),
    }
}

/// SQLite's big-endian variable integer of up to nine bytes.
pub(super) fn varint(bytes: &[u8], at: &mut usize) -> Result<u64, Reason> {
    let mut value = 0u64;
    for i in 0..9 {
        let byte = *bytes.get(*at).ok_or("corrupt")?;
        *at += 1;
        if i == 8 {
            return Ok((value << 8) | u64::from(byte));
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            break;
        }
    }
    Ok(value)
}

impl<'a> Database<'a> {
    fn open(bytes: &'a [u8], budget: u64) -> Result<Self, Reason> {
        if bytes.len() < 100 || !bytes.starts_with(MAGIC) {
            return Err("corrupt");
        }
        let page_size = match be16(bytes, 16)? {
            1 => 65_536,
            n if n >= 512 && n.is_power_of_two() => n,
            _ => return Err("corrupt"),
        };
        let usable = page_size - usize::from(bytes[20]);
        if usable < 480 {
            return Err("corrupt");
        }
        let encoding = match be32(bytes, 56)? {
            0 | 1 => Encoding::Utf8,
            2 => Encoding::Utf16(Utf16Encoding::Le),
            3 => Encoding::Utf16(Utf16Encoding::Be),
            _ => return Err("corrupt"),
        };
        Ok(Self {
            bytes,
            page_size,
            usable,
            encoding,
            visited: vec![false; bytes.len() / page_size + 1],
            budget,
            leaves: Vec::new(),
        })
    }

    fn pages(&self) -> usize {
        self.bytes.len() / self.page_size
    }

    /// A page as it is, without marking it used.
    fn raw_page(&self, number: usize) -> Option<&'a [u8]> {
        let start = number.checked_sub(1)?.checked_mul(self.page_size)?;
        self.bytes.get(start..start + self.page_size)
    }

    /// Pages on the free list that no table uses, and whether each is a trunk
    /// page (with how many leaf numbers it lists).
    fn free_pages(&self) -> Vec<(usize, Option<usize>)> {
        let mut out = Vec::new();
        let mut seen = vec![false; self.pages() + 1];
        let mut trunk = be32(self.bytes, 32).unwrap_or(0);
        while let Some(page) = self.raw_page(trunk) {
            if std::mem::replace(&mut seen[trunk], true) {
                break;
            }
            let listed = be32(page, 4).unwrap_or(0).min((self.usable - 8) / 4);
            out.push((trunk, Some(listed)));
            for i in 0..listed {
                let leaf = be32(page, 8 + 4 * i).unwrap_or(0);
                if (1..=self.pages()).contains(&leaf) && !std::mem::replace(&mut seen[leaf], true) {
                    out.push((leaf, None));
                }
            }
            trunk = be32(page, 0).unwrap_or(0);
        }
        out.retain(|&(n, _)| !self.visited.get(n).copied().unwrap_or(true));
        out
    }

    /// Marks a page as used and returns it.
    fn take_page(&mut self, number: usize) -> Result<&'a [u8], Reason> {
        let seen = self.visited.get_mut(number).ok_or("corrupt")?;
        if number == 0 || std::mem::replace(seen, true) {
            return Err("corrupt");
        }
        let start = (number - 1) * self.page_size;
        self.bytes
            .get(start..start + self.page_size)
            .ok_or("corrupt")
    }

    /// The whole payload of a cell, following overflow pages.
    fn payload(
        &mut self,
        page: &'a [u8],
        at: usize,
        length: u64,
        is_index: bool,
    ) -> Result<Zeroizing<Vec<u8>>, Reason> {
        let length = usize::try_from(length).map_err(|_| "corrupt")?;
        if length > self.bytes.len() {
            return Err("corrupt");
        }
        // Even an empty record costs something to process.
        self.budget = self
            .budget
            .checked_sub(length.max(8) as u64)
            .ok_or("limit_size")?;
        let usable = self.usable;
        let max_local = if is_index {
            (usable - 12) * 64 / 255 - 23
        } else {
            usable - 35
        };
        let local = if length <= max_local {
            length
        } else {
            let min_local = (usable - 12) * 32 / 255 - 23;
            let k = min_local + (length - min_local) % (usable - 4);
            if k <= max_local { k } else { min_local }
        };
        let mut data = Zeroizing::new(Vec::with_capacity(length));
        data.extend_from_slice(page.get(at..at + local).ok_or("corrupt")?);
        if length > local {
            let mut next = be32(page, at + local)?;
            while data.len() < length {
                let overflow = self.take_page(next)?;
                next = be32(overflow, 0)?;
                let part = (length - data.len()).min(usable - 4);
                data.extend_from_slice(overflow.get(4..4 + part).ok_or("corrupt")?);
            }
        }
        Ok(data)
    }

    /// Calls `row` with the rowid and record of every entry of a b-tree, in key order.
    fn walk(&mut self, root: usize, row: &mut RowVisitor) -> Result<(), Reason> {
        enum Step {
            Page(usize),
            Record(Zeroizing<Vec<u8>>),
        }
        let mut stack = vec![Step::Page(root)];
        while let Some(step) = stack.pop() {
            let number = match step {
                Step::Page(number) => number,
                Step::Record(record) => {
                    row(None, &record)?;
                    continue;
                }
            };
            let page = self.take_page(number)?;
            // The first page starts with the database header.
            let header = if number == 1 { 100 } else { 0 };
            let kind = *page.get(header).ok_or("corrupt")?;
            let cells = be16(page, header + 3)?;
            let interior = matches!(kind, 2 | 5);
            let pointers = header + if interior { 12 } else { 8 };
            let cell = |i: usize| be16(page, pointers + 2 * i);
            match kind {
                // Table leaf: payload size, rowid, payload.
                13 => {
                    self.leaves.push(number);
                    for i in 0..cells {
                        let mut at = cell(i)?;
                        let length = varint(page, &mut at)?;
                        let rowid = varint(page, &mut at)? as i64;
                        let record = self.payload(page, at, length, false)?;
                        row(Some(rowid), &record)?;
                    }
                }
                // Table interior: child pointers only. Pushed in reverse order.
                5 => {
                    stack.push(Step::Page(be32(page, header + 8)?));
                    for i in (0..cells).rev() {
                        stack.push(Step::Page(be32(page, cell(i)?)?));
                    }
                }
                // Index pages hold the rows of `WITHOUT ROWID` tables.
                10 => {
                    for i in 0..cells {
                        let mut at = cell(i)?;
                        let length = varint(page, &mut at)?;
                        let record = self.payload(page, at, length, true)?;
                        row(None, &record)?;
                    }
                }
                2 => {
                    stack.push(Step::Page(be32(page, header + 8)?));
                    for i in (0..cells).rev() {
                        let at = cell(i)?;
                        let child = be32(page, at)?;
                        let mut at = at + 4;
                        let length = varint(page, &mut at)?;
                        stack.push(Step::Record(self.payload(page, at, length, true)?));
                        stack.push(Step::Page(child));
                    }
                }
                _ => return Err("corrupt"),
            }
        }
        Ok(())
    }
}

fn decode(encoding: Encoding, raw: &[u8]) -> Zeroizing<String> {
    let text = match encoding {
        Encoding::Utf8 => String::from_utf8_lossy(raw).into_owned(),
        Encoding::Utf16(order) => decode_utf16_bytes(raw, order)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default(),
    };
    Zeroizing::new(text)
}

/// Values of a record, in storage order.
fn values(record: &[u8]) -> Result<Vec<Value<'_>>, Reason> {
    let mut at = 0;
    let header = usize::try_from(varint(record, &mut at)?).map_err(|_| "corrupt")?;
    if header > record.len() {
        return Err("corrupt");
    }
    let mut body = header;
    let mut out = Vec::new();
    while at < header {
        let kind = varint(record, &mut at)?;
        let size = match kind {
            0 | 8 | 9 => 0,
            1..=4 => kind as usize,
            5 => 6,
            6 | 7 => 8,
            10 | 11 => return Err("corrupt"),
            _ => usize::try_from((kind - 12) / 2).map_err(|_| "corrupt")?,
        };
        let end = body.checked_add(size).ok_or("corrupt")?;
        let raw = record.get(body..end).ok_or("corrupt")?;
        body = end;
        out.push(value(kind, raw));
    }
    Ok(out)
}

/// The value of serial type `kind` stored in `raw` (which has the right size).
pub(super) fn value(kind: u64, raw: &[u8]) -> Value<'_> {
    let integer = || {
        let sign = if raw.first().is_some_and(|b| b & 0x80 != 0) {
            -1i64
        } else {
            0
        };
        raw.iter().fold(sign, |v, &b| (v << 8) | i64::from(b))
    };
    match kind {
        0 => Value::Null,
        1..=6 => Value::Integer(integer()),
        7 => Value::Real(f64::from_bits(integer() as u64)),
        8 => Value::Integer(0),
        9 => Value::Integer(1),
        n if n % 2 == 0 => Value::Blob(raw),
        _ => Value::Text(raw),
    }
}

#[derive(Debug, PartialEq)]
enum Token {
    /// Bare word or keyword.
    Word(String),
    /// Quoted name or string.
    Quoted(String),
    Punct(char),
}

fn tokens(sql: &str) -> Vec<Token> {
    let mut chars = sql.chars().peekable();
    let mut out = Vec::new();
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    while let Some(c) = chars.next() {
        match c {
            '"' | '\'' | '`' | '[' => {
                let close = if c == '[' { ']' } else { c };
                let mut text = String::new();
                while let Some(next) = chars.next() {
                    // A doubled quote stands for itself.
                    if next == close && (close == ']' || chars.next_if_eq(&close).is_none()) {
                        break;
                    }
                    text.push(next);
                }
                out.push(Token::Quoted(text));
            }
            '-' if chars.next_if_eq(&'-').is_some() => {
                for next in chars.by_ref() {
                    if next == '\n' {
                        break;
                    }
                }
            }
            '/' if chars.next_if_eq(&'*').is_some() => {
                let mut star = false;
                for next in chars.by_ref() {
                    if star && next == '/' {
                        break;
                    }
                    star = next == '*';
                }
            }
            c if word(c) => {
                let mut text = String::from(c);
                while let Some(next) = chars.next_if(|&n| word(n)) {
                    text.push(next);
                }
                out.push(Token::Word(text));
            }
            c if c.is_whitespace() => {}
            c => out.push(Token::Punct(c)),
        }
    }
    out
}

#[derive(Default)]
struct Columns {
    /// Names in the order the record stores them.
    names: Vec<String>,
    /// The column that is an alias of the rowid and stored as NULL.
    rowid: Option<usize>,
}

/// Column names of a `CREATE TABLE` statement, as far as the rows need them.
fn columns(sql: &str) -> Columns {
    let tokens = tokens(sql);
    let mut parts: Vec<Vec<&Token>> = vec![Vec::new()];
    let mut depth = 0usize;
    let mut tail = 0;
    for (index, token) in tokens.iter().enumerate() {
        match token {
            Token::Punct('(') => {
                depth += 1;
                if depth == 1 {
                    continue;
                }
            }
            Token::Punct(')') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    tail = index + 1;
                    break;
                }
            }
            Token::Punct(',') if depth == 1 => {
                if parts.len() >= MAX_COLUMNS {
                    break;
                }
                parts.push(Vec::new());
                continue;
            }
            _ => {}
        }
        if depth > 0
            && let Some(part) = parts.last_mut()
        {
            part.push(token);
        }
    }

    let is = |token: &Token, keyword: &str| matches!(token, Token::Word(w) if w.eq_ignore_ascii_case(keyword));
    let name_of = |token: &Token| match token {
        Token::Word(w) | Token::Quoted(w) => Some(w.clone()),
        Token::Punct(_) => None,
    };
    let without_rowid = tokens[tail..].iter().any(|t| is(t, "without"));

    // (name, stored) for every declared column, and the primary key.
    let mut declared: Vec<(String, bool)> = Vec::new();
    let mut key: Vec<String> = Vec::new();
    let mut integer_key = None;
    let mut table_level_key = false;
    for part in &parts {
        let Some(first) = part.first() else {
            continue;
        };
        if ["constraint", "primary", "unique", "check", "foreign"]
            .iter()
            .any(|k| is(first, k))
        {
            if let Some(at) = part.iter().position(|t| is(t, "primary")) {
                table_level_key = true;
                let mut expect_name = false;
                for token in &part[at..] {
                    match token {
                        Token::Punct('(' | ',') => expect_name = true,
                        Token::Punct(')') => break,
                        _ if expect_name => {
                            key.extend(name_of(token));
                            expect_name = false;
                        }
                        _ => {}
                    }
                }
            }
            continue;
        }
        let Some(name) = name_of(first) else {
            continue;
        };
        // Words outside parentheses are the column's constraints.
        let mut nested = 0usize;
        let top: Vec<&Token> = part
            .iter()
            .copied()
            .filter(|t| match t {
                Token::Punct('(') => {
                    nested += 1;
                    false
                }
                Token::Punct(')') => {
                    nested = nested.saturating_sub(1);
                    false
                }
                _ => nested == 0,
            })
            .collect();
        let has = |keyword: &str| top.iter().skip(1).any(|t| is(t, keyword));
        // A virtual generated column takes no room in the record.
        let stored = !has("as") || has("stored");
        if has("primary") {
            key.push(name.clone());
            if top.get(1).is_some_and(|t| is(t, "integer")) && !has("desc") {
                integer_key = Some(name.clone());
            }
        }
        declared.push((name, stored));
    }
    // `PRIMARY KEY (id)` on an INTEGER column is a rowid alias too.
    if integer_key.is_none()
        && table_level_key
        && key.len() == 1
        && parts.iter().any(|p| {
            p.first().and_then(|t| name_of(t)).as_deref() == Some(key[0].as_str())
                && p.get(1).is_some_and(|t| is(t, "integer"))
        })
    {
        integer_key = Some(key[0].clone());
    }

    let mut names: Vec<String> = Vec::new();
    let mut in_key: HashSet<&str> = HashSet::new();
    if without_rowid {
        // The key comes first in the record.
        for name in key.iter().take(MAX_COLUMNS) {
            if in_key.insert(name) {
                names.push(name.clone());
            }
        }
    }
    for (name, stored) in &declared {
        if *stored && !in_key.contains(name.as_str()) {
            names.push(name.clone());
        }
    }
    let rowid = integer_key
        .filter(|_| !without_rowid)
        .and_then(|k| names.iter().position(|n| *n == k));
    Columns { names, rowid }
}

fn one_line(text: &str) -> String {
    text.replace(['\n', '\r', '\t'], " ")
}

struct Table {
    name: String,
    root: usize,
    columns: Columns,
    /// Kinds of values seen per column in live rows.
    pattern: Pattern,
    /// Leaf pages of the table.
    leaves: Vec<usize>,
}

/// Hashes of values in live rows (never the values), so that old copies of
/// them are not reported as deleted data.
struct Live {
    seen: HashSet<u64>,
    state: RandomState,
}

impl Live {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            state: RandomState::new(),
        }
    }

    fn key(&self, value: &Value) -> Option<u64> {
        Some(match value {
            Value::Null => return None,
            Value::Integer(n) => self.state.hash_one((0u8, n)),
            Value::Real(n) => self.state.hash_one((1u8, n.to_bits())),
            Value::Text(raw) => self.state.hash_one((2u8, raw)),
            Value::Blob(raw) => self.state.hash_one((3u8, raw)),
        })
    }

    fn add(&mut self, value: &Value) {
        if self.seen.len() < MAX_LIVE_VALUES
            && let Some(key) = self.key(value)
        {
            self.seen.insert(key);
        }
    }

    fn has(&self, value: &Value) -> bool {
        self.key(value).is_some_and(|k| self.seen.contains(&k))
    }
}

fn kind_bit(value: &Value) -> u8 {
    match value {
        Value::Null => NULL,
        Value::Integer(_) => kind_of(1).unwrap_or(NULL),
        Value::Real(_) => kind_of(7).unwrap_or(NULL),
        Value::Text(_) => kind_of(13).unwrap_or(NULL),
        Value::Blob(_) => kind_of(12).unwrap_or(NULL),
    }
}

/// Whether a value could be personal data: text, bytes or a long number.
fn worth_reporting(value: &Value) -> bool {
    match value {
        Value::Text(raw) | Value::Blob(raw) => !raw.is_empty(),
        Value::Integer(n) => n.unsigned_abs() >= LARGE_INTEGER as u64,
        Value::Null | Value::Real(_) => false,
    }
}

/// One tab-separated line for a recovered row. Values in `live` are left
/// empty; `None` when nothing worth reporting is left.
fn recovered_line(
    row: &Recovered,
    encoding: Encoding,
    rowid_column: Option<usize>,
    live: Option<&Live>,
) -> Option<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    let mut worth = false;
    for (index, value) in row.values.iter().enumerate() {
        if index > 0 {
            line.push('\t');
        }
        if live.is_some_and(|l| l.has(value)) {
            continue;
        }
        worth |= worth_reporting(value);
        match value {
            Value::Null => {
                if rowid_column == Some(index)
                    && let Some(rowid) = row.rowid
                {
                    let _ = write!(line, "{rowid}");
                }
            }
            Value::Integer(n) => {
                let _ = write!(line, "{n}");
            }
            Value::Real(n) => {
                let _ = write!(line, "{n}");
            }
            Value::Text(raw) => push_line(&mut line, &decode(encoding, raw)),
            // Bytes with a zero are not text; archives in old cells are not opened.
            Value::Blob(raw) if !raw.contains(&0) => {
                push_line(&mut line, &decode(Encoding::Utf8, raw));
            }
            Value::Blob(_) => {}
        }
    }
    worth.then_some(line)
}

impl Walker {
    pub(super) fn sqlite(&mut self, path: &Path, bytes: &[u8], depth: usize) -> Result<(), Reason> {
        let mut db = Database::open(bytes, self.bytes_left)?;

        // The schema table lists every other table.
        let schema_path = join(path, "sqlite_schema");
        let mut tables = Vec::new();
        let mut schema = Zeroizing::new(String::new());
        let mut records = Vec::new();
        db.walk(1, &mut |_, record| {
            records.push(Zeroizing::new(record.to_vec()));
            Ok(())
        })?;
        for record in &records {
            let fields = values(record)?;
            let field = |i: usize| match fields.get(i) {
                Some(Value::Text(raw)) => decode(db.encoding, raw),
                _ => Zeroizing::new(String::new()),
            };
            let sql = field(4);
            if !sql.is_empty() {
                self.charge(sql.len())?;
                schema.push_str(&sql);
                schema.push('\n');
            }
            if field(0).as_str() == "table"
                && let Some(&Value::Integer(root)) = fields.get(3)
                && root > 0
            {
                tables.push(Table {
                    name: one_line(&field(1)),
                    root: usize::try_from(root).map_err(|_| "corrupt")?,
                    columns: columns(&sql),
                    pattern: Pattern::new(),
                    leaves: Vec::new(),
                });
            }
        }
        if !schema.is_empty() {
            self.rows(schema_path, std::mem::take(&mut *schema), None, 1);
        }

        let mut live = Live::new();
        let mut complete = true;
        for table in &mut tables {
            if !self.take_entry(path) {
                complete = false;
                break;
            }
            let address = join(path, &table.name);
            let walked = self.table(&mut db, table, &address, depth, &mut live);
            table.leaves = std::mem::take(&mut db.leaves);
            if let Err(reason) = walked {
                complete = false;
                let failed = if reason == "limit_size" {
                    path
                } else {
                    &address
                };
                self.skip(failed, reason);
            }
        }
        // Copies of live values would be reported as deleted when a table
        // was not read to the end.
        if complete && !self.exhausted {
            self.deleted(&db, path, &tables, &live)?;
        }
        Ok(())
    }

    /// Rows that deleted or changed cells left in the database file.
    fn deleted(
        &mut self,
        db: &Database,
        path: &Path,
        tables: &[Table],
        live: &Live,
    ) -> Result<(), Reason> {
        let encoding = db.encoding;
        let work = Work::for_bytes(db.bytes.len());
        // One bucket per table, and one for rows that fit no single table.
        let mut buckets: Vec<Vec<Recovered>> = tables.iter().map(|_| Vec::new()).collect();
        let mut unknown: Vec<Recovered> = Vec::new();
        for (index, table) in tables.iter().enumerate() {
            let width = table.columns.names.len().max(table.pattern.len());
            for &number in &table.leaves {
                if let Some(page) = db.raw_page(number) {
                    buckets[index].extend(leftovers(
                        page,
                        header_offset(number),
                        &table.pattern,
                        width.max(1),
                        encoding,
                        &work,
                    ));
                }
            }
        }

        let mut overflow_left = false;
        for (number, trunk) in db.free_pages() {
            let Some(page) = db.raw_page(number) else {
                continue;
            };
            let found = match trunk {
                // A trunk page keeps old cells after its list of leaf pages.
                Some(listed) => sqlite_pages::cells_in(
                    page,
                    8 + 4 * listed,
                    page.len(),
                    MAX_RECORD_COLUMNS,
                    encoding,
                    &work,
                ),
                None if page.first() == Some(&13) => {
                    let mut cells = leaf_cells(page, 0, MAX_RECORD_COLUMNS, encoding, &work);
                    let pattern = pattern_of(&cells);
                    cells.extend(leftovers(
                        page,
                        0,
                        &pattern,
                        MAX_RECORD_COLUMNS,
                        encoding,
                        &work,
                    ));
                    cells
                }
                // Overflow pages of large deleted rows: text without its record.
                None => {
                    overflow_left |= page.first() == Some(&0) && page[4..].iter().any(|&b| b != 0);
                    Vec::new()
                }
            };
            for row in found {
                let mut owners = tables.iter().enumerate().filter(|(_, t)| {
                    if t.pattern.is_empty() {
                        row.types.len() <= t.columns.names.len()
                    } else {
                        fits(&row.types, &t.pattern)
                    }
                });
                match (owners.next(), owners.next()) {
                    (Some((index, _)), None) => buckets[index].push(row),
                    _ => unknown.push(row),
                }
            }
        }
        if overflow_left || work.exhausted() {
            self.skip(path, "deleted_rows");
        }

        for (table, rows) in tables.iter().zip(&buckets) {
            let header = table
                .columns
                .names
                .iter()
                .map(|n| one_line(n))
                .collect::<Vec<_>>()
                .join("\t");
            let address = join(path, &format!("{} (deleted)", table.name));
            self.recovered_rows(
                address,
                rows,
                Some(&header),
                table.columns.rowid,
                live,
                encoding,
            )?;
        }
        self.recovered_rows(
            join(path, "(deleted)"),
            &unknown,
            None,
            None,
            live,
            encoding,
        )
    }

    /// Scans recovered rows as a table under `address`; the same line twice is kept once.
    fn recovered_rows(
        &mut self,
        address: PathBuf,
        rows: &[Recovered],
        header: Option<&str>,
        rowid_column: Option<usize>,
        live: &Live,
        encoding: Encoding,
    ) -> Result<(), Reason> {
        let state = RandomState::new();
        let mut lines = HashSet::new();
        let mut text = Zeroizing::new(String::new());
        if let Some(header) = header {
            text.push_str(header);
            text.push('\n');
        }
        let start = text.len();
        for row in rows {
            let Some(line) = recovered_line(row, encoding, rowid_column, Some(live)) else {
                continue;
            };
            if lines.insert(state.hash_one(line.as_bytes())) {
                self.charge(line.len() + 1)?;
                text.push_str(&line);
                text.push('\n');
            }
        }
        if text.len() > start {
            self.rows(address, std::mem::take(&mut *text), header, 1);
        }
        Ok(())
    }

    /// A write-ahead log: a 32-byte header, then frames of a 24-byte header
    /// and one page each.
    pub(super) fn sqlite_wal(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Reason> {
        let page_size = be32(bytes, 8)?;
        if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err("corrupt");
        }
        let frames = bytes
            .get(32..)
            .unwrap_or_default()
            .chunks_exact(24 + page_size)
            .filter_map(|frame| Some((be32(frame, 0).ok()?, &frame[24..])));
        self.old_pages(path, frames.collect())
    }

    /// A rollback journal: a header sector, then records of a page number,
    /// the page and a checksum. A journal kept with `journal_mode=PERSIST`
    /// has its header zeroed; then the sizes are guessed from the records.
    pub(super) fn sqlite_journal(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Reason> {
        let sizes: Vec<(usize, usize)> = if bytes.starts_with(JOURNAL_MAGIC) {
            vec![(be32(bytes, 20)?.max(512), be32(bytes, 24)?)]
        } else {
            let powers = (9..=16).map(|p| 1usize << p);
            powers
                .clone()
                .flat_map(|sector| powers.clone().map(move |page| (sector, page)))
                .collect()
        };
        let first_page = |sector: usize, page: usize| -> Option<()> {
            let number = be32(bytes, sector).ok()?;
            let kind = *bytes.get(sector + 4 + header_offset(number))?;
            ((1..=1 << 31).contains(&number)
                && matches!(kind, 2 | 5 | 10 | 13)
                && bytes.len() >= sector + page + 8)
                .then_some(())
        };
        let Some((sector, page_size)) = sizes
            .into_iter()
            .filter(|&(_, p)| (512..=65_536).contains(&p) && p.is_power_of_two())
            .find(|&(s, p)| first_page(s, p).is_some())
        else {
            return Err("corrupt");
        };
        let records = bytes[sector..]
            .chunks_exact(page_size + 8)
            .filter_map(|record| Some((be32(record, 0).ok()?, &record[4..4 + page_size])));
        self.old_pages(path, records.collect())
    }

    /// Rows of old copies of pages, without a schema: no column names. Each
    /// row is reported once, however many copies of its page there are.
    fn old_pages(&mut self, path: &Path, pages: Vec<(usize, &[u8])>) -> Result<(), Reason> {
        // The first page tells the text encoding.
        let encoding = pages
            .iter()
            .find(|(number, page)| *number == 1 && page.starts_with(MAGIC))
            .and_then(|(_, page)| be32(page, 56).ok())
            .map_or(Encoding::Utf8, |e| match e {
                2 => Encoding::Utf16(Utf16Encoding::Le),
                3 => Encoding::Utf16(Utf16Encoding::Be),
                _ => Encoding::Utf8,
            });
        let total: usize = pages.iter().map(|(_, p)| p.len()).sum();
        let work = Work::for_bytes(total);
        let state = RandomState::new();
        let mut lines = HashSet::new();
        let mut text = Zeroizing::new(String::new());
        let (mut first, mut count) = (1u32, 0u32);
        for (number, page) in pages {
            let header = header_offset(number);
            let mut cells = leaf_cells(page, header, MAX_RECORD_COLUMNS, encoding, &work);
            let pattern = pattern_of(&cells);
            cells.extend(leftovers(
                page,
                header,
                &pattern,
                MAX_RECORD_COLUMNS,
                encoding,
                &work,
            ));
            for row in &cells {
                let Some(line) = recovered_line(row, encoding, None, None) else {
                    continue;
                };
                if lines.insert(state.hash_one(line.as_bytes())) {
                    self.charge(line.len() + 1)?;
                    text.push_str(&line);
                    text.push('\n');
                    count = count.saturating_add(1);
                    if text.len() >= CHUNK_BYTES {
                        self.rows(join(path, "rows"), std::mem::take(&mut *text), None, first);
                        first = count.saturating_add(1);
                    }
                }
            }
        }
        if !text.is_empty() {
            self.rows(join(path, "rows"), std::mem::take(&mut *text), None, first);
        }
        if work.exhausted() {
            self.skip(path, "deleted_rows");
        }
        Ok(())
    }

    /// One line per row under a line of column names.
    fn table(
        &mut self,
        db: &mut Database,
        table: &mut Table,
        address: &Path,
        depth: usize,
        live: &mut Live,
    ) -> Result<(), Reason> {
        let header = table
            .columns
            .names
            .iter()
            .map(|n| one_line(n))
            .collect::<Vec<_>>()
            .join("\t");
        let mut text = Zeroizing::new(format!("{header}\n"));
        // Line numbers: the header is line 1, the first row line 2.
        let mut first_line = 1u32;
        let mut line = 1u32;
        let mut binary = false;
        let mut attachments = Vec::new();
        let encoding = db.encoding;
        let pattern = &mut table.pattern;

        let mut attachments_bytes_left = self.bytes_left;
        let mut attachments_capped: Option<Reason> = None;
        let attachment_entries_left = self.attachment_entries_left;
        let attachment_already_exhausted = self.attachment_exhausted;

        let walked = db.walk(table.root, &mut |rowid, record| {
            let start = text.len();
            line = line.saturating_add(1);
            for (index, value) in values(record)?.into_iter().enumerate() {
                if index == pattern.len() {
                    pattern.push(NULL);
                }
                pattern[index] |= kind_bit(&value);
                live.add(&value);
                if index > 0 {
                    text.push('\t');
                }
                match value {
                    Value::Null => {
                        if table.columns.rowid == Some(index)
                            && let Some(rowid) = rowid
                        {
                            let _ = write!(text, "{rowid}");
                        }
                    }
                    // Written in place: no copies of values outside `text`.
                    Value::Integer(n) => {
                        let _ = write!(text, "{n}");
                    }
                    Value::Real(n) => {
                        let _ = write!(text, "{n}");
                    }
                    Value::Text(raw) => push_line(&mut text, &decode(encoding, raw)),
                    Value::Blob(raw) => {
                        if format_of(Path::new("blob"), raw).is_some() {
                            if !attachment_already_exhausted && attachments_capped.is_none() {
                                if attachments.len() >= attachment_entries_left {
                                    attachments_capped = Some("limit_entries");
                                } else if let Some(rem) =
                                    attachments_bytes_left.checked_sub(raw.len() as u64)
                                {
                                    attachments_bytes_left = rem;
                                    let name = format!("row-{line}-column-{}", index + 1);
                                    attachments.push((name, Zeroizing::new(raw.to_vec())));
                                } else {
                                    attachments_capped = Some("limit_size");
                                }
                            }
                        } else if raw.contains(&0) {
                            binary = true;
                        } else {
                            push_line(&mut text, &decode(Encoding::Utf8, raw));
                        }
                    }
                }
            }
            text.push('\n');
            self.charge(text.len() - start)?;
            if text.len() >= CHUNK_BYTES {
                let chunk = std::mem::take(&mut *text);
                self.rows(address.to_path_buf(), chunk, Some(&header), first_line);
                first_line = line.saturating_add(1);
            }
            Ok(())
        });

        // Rows read before a damaged page are still scanned.
        if !text.is_empty() && line > 1 {
            let chunk = std::mem::take(&mut *text);
            self.rows(address.to_path_buf(), chunk, Some(&header), first_line);
        }
        if binary {
            self.skip(address, "binary");
        }
        for (name, data) in attachments {
            if !self.open_attachment(address, join(address, &name), data, depth) {
                break;
            }
        }
        if let Some(reason) = attachments_capped
            && !self.attachment_exhausted
        {
            if matches!(reason, "limit_size" | "limit_entries") {
                self.attachment_exhausted = true;
            }
            self.note_skipped(address, reason);
        }
        walked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Thousands of cells may point at one record: copying them all would
    /// take far more memory and time than the file is large.
    #[test]
    fn repeated_cells_use_up_the_budget() {
        let mut db = vec![0u8; 4096];
        db[..16].copy_from_slice(MAGIC);
        db[16..18].copy_from_slice(&4096u16.to_be_bytes());
        // A table leaf on page 1 whose 500 cells all point at one record.
        db[100] = 13;
        db[103..105].copy_from_slice(&500u16.to_be_bytes());
        for i in 0..500 {
            db[108 + 2 * i..110 + 2 * i].copy_from_slice(&2000u16.to_be_bytes());
        }
        // Payload of 1000 bytes (two-byte varint), rowid 1.
        db[2000..2003].copy_from_slice(&[0x87, 0x68, 1]);

        let mut seen = 0;
        let mut database = Database::open(&db, 100_000).unwrap();
        let result = database.walk(1, &mut |_, _| {
            seen += 1;
            Ok(())
        });
        assert_eq!(result, Err("limit_size"));
        assert_eq!(seen, 100);
    }

    #[test]
    fn column_names_follow_the_storage_order() {
        let c = columns(
            "CREATE TABLE \"t\" ( -- people\n [id] INTEGER, name varchar(10) DEFAULT 'a,b', \
             `x` TEXT AS (upper(name)) STORED, y AS (1), PRIMARY KEY(id), UNIQUE(name))",
        );
        assert_eq!(c.names, ["id", "name", "x"]);
        assert_eq!(c.rowid, Some(0));

        let c = columns("CREATE TABLE t(a, b, c, PRIMARY KEY (c, a)) WITHOUT ROWID");
        assert_eq!(c.names, ["c", "a", "b"]);
        assert_eq!(c.rowid, None);

        let c = columns("CREATE TABLE t(id INTEGER PRIMARY KEY DESC, v)");
        assert_eq!(c.rowid, None);
    }

    #[test]
    fn attachment_byte_cap_keeps_text_rows_and_does_not_exhaust_walker() {
        // Minimal 1-page SQLite DB with a table leaf on page 1 holding 2 rows:
        // row 1: (gzip blob > 64 bytes, "row1")
        // row 2: (NULL, "row2-keep-me")
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &[b'z'; 200]).unwrap();
        let mut blob = gz.finish().unwrap();
        blob.resize(80, 0);

        let mut db = vec![0u8; 4096];
        db[..16].copy_from_slice(MAGIC);
        db[16..18].copy_from_slice(&4096u16.to_be_bytes());
        db[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8

        // Build record 1: header_len=4, serial1 = blob.len()*2 + 12 = 172 (2-byte varint: 0x81, 0x2c),
        // serial2 = 4*2 + 13 = 21 (1-byte varint: 21) -> body = blob + b"row1"
        let mut rec1 = vec![4u8, 0x81, 0x2c, 21];
        rec1.extend_from_slice(&blob);
        rec1.extend_from_slice(b"row1");

        // Build record 2: header_len=3, serial1=0 (NULL), serial2 = 12*2 + 13 = 37 -> body = b"row2-keep-me"
        let mut rec2 = vec![3u8, 0, 37];
        rec2.extend_from_slice(b"row2-keep-me");

        // Write cell 1 at offset 2000: payload_len (1-byte varint), rowid=1, rec1
        let off1 = 2000usize;
        db[off1] = rec1.len() as u8;
        db[off1 + 1] = 1;
        db[off1 + 2..off1 + 2 + rec1.len()].copy_from_slice(&rec1);

        // Write cell 2 at offset 2500: payload_len, rowid=2, rec2
        let off2 = 2500usize;
        db[off2] = rec2.len() as u8;
        db[off2 + 1] = 2;
        db[off2 + 2..off2 + 2 + rec2.len()].copy_from_slice(&rec2);

        // Page 1 B-tree table leaf header starts at byte 100.
        db[100] = 13;
        db[103..105].copy_from_slice(&2u16.to_be_bytes());
        db[108..110].copy_from_slice(&(off1 as u16).to_be_bytes());
        db[110..112].copy_from_slice(&(off2 as u16).to_be_bytes());

        let mut database = Database::open(&db, 100_000).unwrap();
        let mut table = Table {
            name: "t".to_string(),
            root: 1,
            columns: Columns {
                names: vec!["blob".to_string(), "note".to_string()],
                rowid: None,
            },
            leaves: Vec::new(),
            pattern: Vec::new(),
        };
        let mut walker = Walker {
            top: PathBuf::from("a.sqlite"),
            commit_oid: None,
            bytes_left: 64,
            entries_left: 10,
            exhausted: false,
            attachment_entries_left: 10,
            attachment_exhausted: false,
            in_attachment: false,
            ocr_deadline: None,
            units: Vec::new(),
        };
        let mut live = Live::new();
        walker
            .table(
                &mut database,
                &mut table,
                Path::new("a.sqlite!/t"),
                0,
                &mut live,
            )
            .unwrap();
        assert!(
            !walker.exhausted,
            "attachment cap must not set Walker::exhausted"
        );
        assert!(walker.units.iter().any(|u| matches!(
            u,
            veripii_core::ScanUnit::Text { content, .. }
                if String::from_utf8_lossy(content).contains("row2-keep-me")
        )));
        assert!(walker.units.iter().any(|u| matches!(
            u,
            veripii_core::ScanUnit::Skipped { reason, .. } if reason == "limit_size"
        )));
    }

    fn push_varint(out: &mut Vec<u8>, mut v: u64) {
        let mut buf = [0u8; 9];
        let mut n = 0;
        loop {
            buf[n] = (v & 0x7f) as u8;
            v >>= 7;
            n += 1;
            if v == 0 {
                break;
            }
        }
        for i in (0..n).rev() {
            let mut b = buf[i];
            if i > 0 {
                b |= 0x80;
            }
            out.push(b);
        }
    }

    fn write_leaf_page(page: &mut [u8], header_start: usize, cells: &[Vec<u8>]) {
        page[header_start] = 13; // table leaf
        page[header_start + 3..header_start + 5]
            .copy_from_slice(&(cells.len() as u16).to_be_bytes());
        let mut cursor = page.len();
        for (i, cell) in cells.iter().enumerate() {
            cursor -= cell.len();
            page[cursor..cursor + cell.len()].copy_from_slice(cell);
            let ptr_off = header_start + 8 + i * 2;
            page[ptr_off..ptr_off + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
        }
    }

    fn make_record(fields: &[(&[u8], u64)]) -> Vec<u8> {
        let mut hdr = Vec::new();
        for &(_, serial) in fields {
            push_varint(&mut hdr, serial);
        }
        let mut rec = Vec::new();
        // Header length includes its own 1-byte varint (always < 127 here).
        push_varint(&mut rec, (hdr.len() + 1) as u64);
        rec.extend_from_slice(&hdr);
        for &(data, _) in fields {
            rec.extend_from_slice(data);
        }
        rec
    }

    fn make_leaf_cell(rowid: u64, record: &[u8]) -> Vec<u8> {
        let mut cell = Vec::new();
        push_varint(&mut cell, record.len() as u64);
        push_varint(&mut cell, rowid);
        cell.extend_from_slice(record);
        cell
    }

    #[test]
    fn twelve_thousand_gzip_blobs_do_not_starve_later_tables() {
        const PAGE_SIZE: usize = 65_536;
        const TOTAL_BLOBS: usize = 12_000;
        const ROWS_PER_LEAF: usize = 2_000;
        const LEAF_PAGES: usize = TOTAL_BLOBS / ROWS_PER_LEAF; // 6 leaves: pages 3..=8
        const CONTACTS_PAGE: usize = 3 + LEAF_PAGES; // page 9
        const TOTAL_PAGES: usize = CONTACTS_PAGE;

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, b"ok").unwrap();
        let gz_blob = gz.finish().unwrap();
        let blob_serial = (gz_blob.len() as u64) * 2 + 12;

        let mut db = vec![0u8; TOTAL_PAGES * PAGE_SIZE];
        // SQLite header on page 1 (page_size = 65536 is encoded as 1).
        db[..16].copy_from_slice(MAGIC);
        db[16..18].copy_from_slice(&1u16.to_be_bytes());
        db[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8

        // Page 1: sqlite_schema with two tables: `blobs` (root=2) and `contacts` (root=9).
        let sql1 = b"CREATE TABLE blobs(data BLOB)";
        let schema1 = make_record(&[
            (b"table", 5 * 2 + 13),
            (b"blobs", 5 * 2 + 13),
            (b"blobs", 5 * 2 + 13),
            (&[2u8], 1), // 1-byte int = 2
            (sql1, (sql1.len() as u64) * 2 + 13),
        ]);
        let sql2 = b"CREATE TABLE contacts(email TEXT)";
        let schema2 = make_record(&[
            (b"table", 5 * 2 + 13),
            (b"contacts", 8 * 2 + 13),
            (b"contacts", 8 * 2 + 13),
            (&[CONTACTS_PAGE as u8], 1),
            (sql2, (sql2.len() as u64) * 2 + 13),
        ]);
        write_leaf_page(
            &mut db[0..PAGE_SIZE],
            100,
            &[make_leaf_cell(1, &schema1), make_leaf_cell(2, &schema2)],
        );

        // Page 2: interior B-tree page for `blobs` pointing to leaf pages 3..=8.
        {
            let page2 = &mut db[PAGE_SIZE..2 * PAGE_SIZE];
            page2[0] = 5; // table interior
            let interior_count = LEAF_PAGES - 1;
            page2[3..5].copy_from_slice(&(interior_count as u16).to_be_bytes());
            page2[8..12].copy_from_slice(&((2 + LEAF_PAGES) as u32).to_be_bytes()); // rightmost = 8
            let mut cursor = PAGE_SIZE;
            for i in 0..interior_count {
                let mut cell = Vec::new();
                cell.extend_from_slice(&((3 + i) as u32).to_be_bytes());
                push_varint(&mut cell, ((i + 1) * ROWS_PER_LEAF) as u64);
                cursor -= cell.len();
                page2[cursor..cursor + cell.len()].copy_from_slice(&cell);
                let ptr_off = 12 + i * 2;
                page2[ptr_off..ptr_off + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
            }
        }

        // Pages 3..=8: 2,000 gzip blob rows each (12,000 total).
        let blob_rec = make_record(&[(&gz_blob, blob_serial)]);
        for leaf_idx in 0..LEAF_PAGES {
            let page_num = 3 + leaf_idx;
            let mut cells = Vec::with_capacity(ROWS_PER_LEAF);
            for r in 0..ROWS_PER_LEAF {
                let rowid = (leaf_idx * ROWS_PER_LEAF + r + 1) as u64;
                cells.push(make_leaf_cell(rowid, &blob_rec));
            }
            let start = (page_num - 1) * PAGE_SIZE;
            write_leaf_page(&mut db[start..start + PAGE_SIZE], 0, &cells);
        }

        // Page 9: `contacts` table with one email row.
        let email = b"alice.smith@example.com";
        let contact_rec = make_record(&[(email, (email.len() as u64) * 2 + 13)]);
        let cstart = (CONTACTS_PAGE - 1) * PAGE_SIZE;
        write_leaf_page(
            &mut db[cstart..cstart + PAGE_SIZE],
            0,
            &[make_leaf_cell(1, &contact_rec)],
        );

        let units = crate::container::expand(Path::new("many.sqlite"), None, &db);
        assert!(
            units.iter().any(|u| matches!(
                u,
                veripii_core::ScanUnit::Text { content, .. }
                    if String::from_utf8_lossy(content).contains("alice.smith@example.com")
            )),
            "second table email must still be scanned after 12,000 gzip blobs"
        );
        assert!(
            units.iter().any(|u| matches!(
                u,
                veripii_core::ScanUnit::Skipped { reason, .. } if reason == "limit_entries"
            )),
            "attachment entry limit must produce a visible limit_entries skip"
        );
    }
}
