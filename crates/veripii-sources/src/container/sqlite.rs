//! A small read-only reader of the SQLite file format
//! (<https://www.sqlite.org/fileformat2.html>). No SQL is executed.
//!
//! Every page is visited at most once, so damaged or hostile page links end.
//! Free pages (deleted rows) and `-wal` files are not read.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;

use veripii_core::ScanUnit;
use zeroize::Zeroizing;

use super::{Reason, Walker, format_of, join};
use crate::binary::{Utf16Encoding, decode_utf16_bytes};

pub(super) const MAGIC: &[u8] = b"SQLite format 3\0";

/// Most columns `CREATE TABLE` can declare.
const MAX_COLUMNS: usize = 32_767;

/// Rows are handed to the scanner in pieces of about this size.
const CHUNK_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
enum Encoding {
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
}

/// Receives the rowid (if the table has one) and the record of a row.
type RowVisitor<'a> = dyn FnMut(Option<i64>, &[u8]) -> Result<(), Reason> + 'a;

enum Value<'a> {
    Null,
    Integer(i64),
    Real(f64),
    Text(&'a [u8]),
    Blob(&'a [u8]),
}

fn be16(bytes: &[u8], at: usize) -> Result<usize, Reason> {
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
fn varint(bytes: &[u8], at: &mut usize) -> Result<u64, Reason> {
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
        })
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
        let integer = || {
            let sign = if raw.first().is_some_and(|b| b & 0x80 != 0) {
                -1i64
            } else {
                0
            };
            raw.iter().fold(sign, |v, &b| (v << 8) | i64::from(b))
        };
        out.push(match kind {
            0 => Value::Null,
            1..=6 => Value::Integer(integer()),
            7 => Value::Real(f64::from_bits(integer() as u64)),
            8 => Value::Integer(0),
            9 => Value::Integer(1),
            n if n % 2 == 0 => Value::Blob(raw),
            _ => Value::Text(raw),
        });
    }
    Ok(out)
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

/// Appends a value with line breaks and tabs turned into spaces.
fn push_line(text: &mut String, value: &str) {
    text.extend(value.chars().map(|c| match c {
        '\n' | '\r' | '\t' => ' ',
        c => c,
    }));
}

struct Table {
    name: String,
    root: usize,
    columns: Columns,
}

impl Walker {
    pub(super) fn sqlite(&mut self, path: &Path, bytes: &[u8], depth: usize) -> Result<(), Reason> {
        let mut db = Database::open(bytes, self.bytes_left)?;
        if be32(bytes, 36)? > 0 {
            self.skip(path, "deleted_rows");
        }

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
                });
            }
        }
        if !schema.is_empty() {
            self.rows(schema_path, std::mem::take(&mut *schema), None, 1);
        }

        for table in tables {
            if !self.take_entry(path) {
                break;
            }
            let address = join(path, &table.name);
            if let Err(reason) = self.table(&mut db, &table, &address, depth) {
                let failed = if reason == "limit_size" {
                    path
                } else {
                    &address
                };
                self.skip(failed, reason);
            }
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize) -> Result<(), Reason> {
        self.bytes_left = self
            .bytes_left
            .checked_sub(bytes as u64)
            .ok_or("limit_size")?;
        Ok(())
    }

    fn rows(&mut self, address: std::path::PathBuf, text: String, header: Option<&str>, line: u32) {
        let mut location = self.location(&address, false);
        location.line = (line > 1).then_some(line);
        self.units.push(ScanUnit::Text {
            location,
            content: text.into_bytes(),
            added_lines: None,
            csv_header: header.map(|h| h.as_bytes().to_vec()),
        });
    }

    /// One line per row under a line of column names.
    fn table(
        &mut self,
        db: &mut Database,
        table: &Table,
        address: &Path,
        depth: usize,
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

        let walked = db.walk(table.root, &mut |rowid, record| {
            let start = text.len();
            line = line.saturating_add(1);
            for (index, value) in values(record)?.into_iter().enumerate() {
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
                            let name = format!("row-{line}-column-{}", index + 1);
                            attachments.push((name, Zeroizing::new(raw.to_vec())));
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
            if !self.take_entry(address) {
                break;
            }
            self.entry(join(address, &name), data, depth);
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
}
