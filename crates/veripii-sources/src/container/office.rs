//! DOCX, XLSX, PPTX and OpenDocument: ZIP files with XML inside.
//!
//! The text becomes lines a rule can read: a paragraph or a table row per line,
//! and for spreadsheets the line number is the row number.

use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;

use quick_xml::XmlVersion;
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::reader::Reader;
use veripii_core::ScanUnit;
use zeroize::{Zeroize, Zeroizing};

use super::{Reason, Walker, join};
use crate::binary::{decode_utf16_bytes, detect_utf16};

/// Word elements whose `val` attribute is text a person typed.
const VALUE_ELEMENTS: &[&str] = &[
    "default",
    "docVar",
    "listEntry",
    "alias",
    "tag",
    "helpText",
    "statusText",
];

/// Last row and column a spreadsheet can have.
const MAX_ROW: usize = 1_048_576;
const MAX_COLUMN: usize = 16_384;

type Archive<'a> = zip::ZipArchive<Cursor<&'a [u8]>>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// DOCX and PPTX.
    Document,
    Workbook,
    OpenDocument,
}

impl Kind {
    pub(super) fn of(archive: &Archive) -> Option<Self> {
        let has = |name: &str| archive.index_for_name(name).is_some();
        if has("xl/workbook.xml") {
            Some(Self::Workbook)
        } else if has("word/document.xml") || has("ppt/presentation.xml") {
            Some(Self::Document)
        } else if has("mimetype") && has("content.xml") {
            Some(Self::OpenDocument)
        } else {
            None
        }
    }
}

fn is_xml(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".xml") || lower.ends_with(".rels") || lower.ends_with(".vml")
}

/// Properties and custom data: every element is a separate value.
fn is_fields_part(name: &str) -> bool {
    name.starts_with("docProps/") || name.starts_with("customXml/") || name == "meta.xml"
}

/// Shared strings of a workbook and which of them a cell points to.
#[derive(Default)]
struct Shared {
    strings: Vec<String>,
    used: Vec<bool>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.strings.iter_mut().for_each(Zeroize::zeroize);
    }
}

impl Walker {
    pub(super) fn office(&mut self, kind: Kind, archive: &mut Archive, path: &Path, depth: usize) {
        let mut shared = Shared::default();
        let mut sheet_names = HashMap::new();
        // The workbook index and shared strings are needed before any sheet.
        let mut first: Vec<usize> = Vec::new();
        if kind == Kind::Workbook {
            let mut index_xml = Vec::new();
            for name in [
                "xl/workbook.xml",
                "xl/_rels/workbook.xml.rels",
                "xl/sharedStrings.xml",
            ] {
                let Some(index) = archive.index_for_name(name) else {
                    index_xml.push(None);
                    continue;
                };
                first.push(index);
                let text = if self.take_entry(path) {
                    match self.zip_entry(archive, index, path, false) {
                        Some((_, data)) => {
                            let decoded = utf8(data);
                            if decoded.is_none() && !self.exhausted {
                                self.skip(&join(path, name), "corrupt");
                            }
                            decoded
                        }
                        None => None,
                    }
                } else {
                    None
                };
                index_xml.push(text);
            }
            let [workbook, rels, strings] = <[_; 3]>::try_from(index_xml).unwrap_or_default();
            if let (Some(workbook), Some(rels)) = (&workbook, &rels) {
                sheet_names = sheet_names_by_part(workbook, rels);
            }
            if let Some(strings) = &strings {
                match shared_strings(strings) {
                    Ok(strings) => {
                        shared.used = vec![false; strings.len()];
                        shared.strings = strings;
                    }
                    Err(reason) => self.skip(&join(path, "xl/sharedStrings.xml"), reason),
                }
            }
            // Defined names, hidden ones too, are text of the workbook.
            if let Some(workbook) = &workbook {
                self.xml_part(path, "xl/workbook.xml", workbook, Mode::Prose);
            }
            // Sheet names and links live here too.
            if let Some(rels) = &rels {
                self.xml_part(path, "xl/_rels/workbook.xml.rels", rels, Mode::Prose);
            }
        }

        for index in 0..archive.len() {
            if first.contains(&index) {
                continue;
            }
            if !self.take_entry(path) {
                break;
            }
            let Some((name, data)) = self.zip_entry(archive, index, path, false) else {
                continue;
            };
            if name == "mimetype" {
                continue;
            }
            if !is_xml(&name) {
                // Pictures, embedded workbooks and other attachments.
                self.entry(join(path, &name), data, depth);
                continue;
            }
            let Some(xml) = utf8(data) else {
                self.skip(&join(path, &name), "corrupt");
                continue;
            };
            if kind == Kind::Workbook
                && name.starts_with("xl/worksheets/")
                && !name.contains("_rels")
            {
                let title = sheet_names.get(&name).map_or(name.as_str(), String::as_str);
                self.sheet(path, &join(path, title), &xml, &mut shared);
            } else {
                let mode = if is_fields_part(&name) {
                    Mode::Fields
                } else if kind == Kind::OpenDocument && name == "content.xml" {
                    let is_spreadsheet = xml.contains("<office:spreadsheet");
                    if is_spreadsheet {
                        Mode::Sheets
                    } else {
                        Mode::Prose
                    }
                } else {
                    Mode::Prose
                };
                self.xml_part(path, &name, &xml, mode);
            }
        }

        // Text of deleted cells stays in the file.
        let mut unused = String::new();
        for (text, _) in shared
            .strings
            .iter()
            .zip(&shared.used)
            .filter(|(_, u)| !**u)
        {
            unused.push_str(&flat(text));
            unused.push('\n');
        }
        self.text(join(path, "xl/sharedStrings.xml"), unused, false);
    }

    fn text(&mut self, address: std::path::PathBuf, text: String, with_header: bool) {
        if text.trim().is_empty() {
            return;
        }
        let csv_header = with_header
            .then(|| text.lines().find(|l| !l.trim().is_empty()))
            .flatten()
            .filter(|line| line.contains('\t'))
            .map(|line| line.as_bytes().to_vec());
        let location = self.location(&address, false);
        self.units.push(ScanUnit::Text {
            location,
            content: text.into_bytes(),
            added_lines: None,
            csv_header,
        });
    }

    fn xml_part(&mut self, container: &Path, name: &str, xml: &str, mode: Mode) {
        match extract(xml, mode, &mut self.bytes_left) {
            Ok(segments) => {
                for (segment, text) in segments {
                    match segment {
                        Segment::Table(sheet) => self.text(join(container, &sheet), text, true),
                        Segment::Part => self.text(join(container, name), text, false),
                        Segment::Unseen(suffix) => {
                            self.text(join(container, &format!("{name}{suffix}")), text, false)
                        }
                    }
                }
            }
            Err(reason) => self.skip(&join(container, name), reason),
        }
    }

    fn sheet(&mut self, container: &Path, address: &Path, xml: &str, shared: &mut Shared) {
        match sheet_text(xml, shared, &mut self.bytes_left) {
            Ok((rows, formulas)) => {
                self.text(address.to_path_buf(), rows, true);
                let name = format!("{}#formulas", address.display());
                self.text(name.into(), formulas, false);
            }
            Err(reason) => {
                let failed = if reason == "limit_size" {
                    container
                } else {
                    address
                };
                self.skip(failed, reason);
            }
        }
    }
}

fn utf8(mut data: Zeroizing<Vec<u8>>) -> Option<Zeroizing<String>> {
    if let Some(encoding) = detect_utf16(&data) {
        let decoded = decode_utf16_bytes(&data, encoding)?;
        return String::from_utf8(decoded).ok().map(Zeroizing::new);
    }
    String::from_utf8(std::mem::take(&mut *data))
        .ok()
        .map(Zeroizing::new)
}

/// One line, one cell: separators inside a value would shift rows and columns.
fn flat(value: &str) -> String {
    value.replace(['\n', '\r', '\t'], " ")
}

fn attribute(element: &BytesStart, local: &str) -> Option<String> {
    element
        .attributes()
        // The duplicate check is quadratic, and a hostile element can be huge.
        .with_checks(false)
        .flatten()
        .find(|a| AsRef::<str>::as_ref(&a.key.local_name()) == local)
        .and_then(|a| a.normalized_value(XmlVersion::Implicit1_0).ok())
        .map(|v| v.into_owned())
}

fn local(element: &BytesStart) -> String {
    AsRef::<str>::as_ref(&element.local_name()).to_string()
}

fn entity(reference: &BytesRef) -> Option<char> {
    if let Ok(Some(c)) = reference.resolve_char_ref() {
        return Some(c);
    }
    match &**reference {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => None,
    }
}

/// Text carried by an event, if it carries any.
fn event_text(event: &Event) -> Option<String> {
    match event {
        Event::Text(t) => {
            let text = t.xml10_content();
            // Indentation between elements is not content.
            let indent = text.contains('\n') && text.trim().is_empty();
            (!indent).then(|| text.into_owned())
        }
        Event::CData(t) => Some(t.xml10_content().into_owned()),
        Event::GeneralRef(r) => entity(r).map(String::from),
        _ => None,
    }
}

fn charge(budget: &mut u64, bytes: usize) -> Result<(), Reason> {
    *budget = budget.checked_sub(bytes as u64).ok_or("limit_size")?;
    Ok(())
}

/// Where a piece of text from one XML part goes.
enum Segment {
    /// The part itself.
    Part,
    /// A table of a spreadsheet, under its name.
    Table(String),
    /// Text the reader does not see: the part's name with this suffix.
    Unseen(&'static str),
}

/// Suffixes of text a reader does not see.
const DELETED: &str = " (deleted)";
const HIDDEN: &str = " (hidden)";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Text runs join; paragraphs and table rows end lines.
    Prose,
    /// Every element with text ends a line.
    Fields,
    /// `Prose`, with each table returned on its own under its name.
    Sheets,
}

#[derive(Default)]
struct Writer {
    out: String,
    /// Where the current line starts.
    line_start: usize,
    /// Trailing empty lines deferred until a non-empty line follows.
    pending_empty_lines: usize,
}

impl Writer {
    fn flush_pending(&mut self, budget: &mut u64) -> Result<(), Reason> {
        if self.pending_empty_lines > 0 {
            let count = std::mem::take(&mut self.pending_empty_lines);
            charge(budget, count)?;
            // Insert at `line_start` so tabs from leading empty cells of the
            // current row remain on the current row after the deferred newlines.
            let newlines = "\n".repeat(count);
            self.out.insert_str(self.line_start, &newlines);
            self.line_start += count;
        }
        Ok(())
    }

    fn push(&mut self, text: &str) {
        self.out.push_str(text);
    }

    fn is_line_blank(&self) -> bool {
        self.out[self.line_start..].trim().is_empty()
    }

    fn defer_empty_lines(&mut self, count: usize) {
        self.out.truncate(self.line_start);
        self.pending_empty_lines = self.pending_empty_lines.saturating_add(count);
    }

    fn end_line(&mut self) {
        while self.out.len() > self.line_start && self.out.ends_with(['\t', ' ']) {
            self.out.pop();
        }
        self.out.push('\n');
        self.line_start = self.out.len();
    }

    /// Ends the line only when it has text, so that pieces gathered from
    /// many paragraphs do not leave empty lines between them.
    fn end_text_line(&mut self) {
        if !self.out[self.line_start..].trim().is_empty() {
            self.end_line();
        }
    }

    fn end_cell(&mut self) {
        if self.out.len() > self.line_start && self.out.ends_with(' ') {
            self.out.pop();
        }
        self.out.push('\t');
    }

    /// Drops empty lines at the end: sheets declare millions of empty rows.
    fn finish(mut self) -> String {
        let kept = self.out.trim_end_matches(['\n', '\t', ' ']).len();
        let had_text = kept > 0;
        self.out.truncate(kept);
        if had_text {
            self.out.push('\n');
        }
        self.out
    }
}

/// Segments of text; the name is set for tables of a spreadsheet.
fn extract(xml: &str, mode: Mode, budget: &mut u64) -> Result<Vec<(Segment, String)>, Reason> {
    let mut reader = Reader::from_str(xml);
    let mut done = Vec::new();
    let mut outside = Writer::default();
    // Deleted revisions and hidden runs, kept apart from the visible text.
    let mut deleted = Writer::default();
    let mut hidden = Writer::default();
    let mut deleted_depth = 0usize;
    let mut in_run = false;
    let mut run_hidden = false;
    let mut table: Option<(String, Writer)> = None;
    let mut rows = 0usize;
    let mut row_repeat = 1usize;
    // OpenDocument keeps the exact number in an attribute, the text is formatted.
    let mut exact: Option<String> = None;
    let mut has_text = false;
    // Depth inside cell comments, which are kept even when the cell has an exact value.
    let mut notes = 0usize;

    loop {
        let event = reader.read_event().map_err(|_| "corrupt")?;
        let (start, end) = match &event {
            Event::Eof => break,
            Event::Start(e) => (Some(e), None),
            Event::Empty(e) => (Some(e), Some(local(e))),
            Event::End(e) => (
                None,
                Some(AsRef::<str>::as_ref(&e.local_name()).to_string()),
            ),
            _ => (None, None),
        };
        let writer = table.as_mut().map_or(&mut outside, |(_, w)| w);

        if let Some(element) = start {
            let name = local(element);
            // Links and comment authors are data stored in attributes.
            let external = attribute(element, "TargetMode").as_deref() == Some("External");
            for value in [
                external.then(|| attribute(element, "Target")).flatten(),
                attribute(element, "author"),
                attribute(element, "href").filter(|h| !h.starts_with('#')),
                // Word form fields, document variables and content controls.
                VALUE_ELEMENTS
                    .contains(&name.as_str())
                    .then(|| attribute(element, "val"))
                    .flatten(),
                attribute(element, "string-value"),
                // Alternative text of pictures and shapes.
                attribute(element, "descr"),
                matches!(name.as_str(), "docPr" | "cNvPr")
                    .then(|| attribute(element, "title"))
                    .flatten(),
            ]
            .into_iter()
            .flatten()
            {
                charge(budget, value.len())?;
                writer.push(&flat(&value));
                writer.push(" ");
                if name == "Relationship" || name == "author" {
                    writer.end_line();
                }
            }
            // Pivot caches keep a copy of the source table, one value per element.
            if let Some(value) = attribute(element, "v") {
                writer.flush_pending(budget)?;
                charge(budget, value.len())?;
                writer.push(&flat(&value));
                writer.end_line();
            }
            match name.as_str() {
                "tr" | "table-row" => {
                    rows += 1;
                    row_repeat = attribute(element, "number-rows-repeated")
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(1);
                }
                "table-cell" => {
                    exact = attribute(element, "value").map(|v| plain_number(&v));
                }
                "annotation" if end.is_none() => notes += 1,
                // Word revisions and OpenDocument tracked changes.
                "del" | "moveFrom" | "deletion" if end.is_none() => deleted_depth += 1,
                "r" if end.is_none() => {
                    in_run = true;
                    run_hidden = false;
                }
                "vanish" if in_run => {
                    run_hidden =
                        !matches!(attribute(element, "val").as_deref(), Some("0" | "false"));
                }
                "table" if mode == Mode::Sheets => {
                    if let Some(title) = attribute(element, "name") {
                        table = Some((flat(&title), Writer::default()));
                        continue;
                    }
                }
                _ => {}
            }
        }

        if let Some(text) = event_text(&event) {
            if exact.is_none() || notes > 0 {
                charge(budget, text.len())?;
                if deleted_depth > 0 {
                    deleted.push(&text);
                } else if run_hidden {
                    hidden.push(&text);
                } else {
                    if !text.trim().is_empty() {
                        writer.flush_pending(budget)?;
                    }
                    writer.push(&text);
                    has_text = true;
                }
            }
            continue;
        }

        let Some(name) = end else { continue };
        match name.as_str() {
            "del" | "moveFrom" | "deletion" => {
                deleted_depth = deleted_depth.saturating_sub(1);
                deleted.push(" ");
            }
            "r" => {
                in_run = false;
                run_hidden = false;
            }
            _ => {}
        }
        if matches!(name.as_str(), "p" | "h") {
            deleted.end_text_line();
            hidden.end_text_line();
        }
        match name.as_str() {
            "p" | "h" if rows == 0 => writer.end_line(),
            // An exact cell value replaces the cell's text altogether.
            "annotation" => {
                notes = notes.saturating_sub(1);
                writer.push(" ");
            }
            "p" | "h" | "br" | "line-break" | "s" if exact.is_some() && notes == 0 => {}
            "p" | "h" | "br" | "line-break" | "s" => writer.push(" "),
            "tab" => writer.push("\t"),
            "tc" | "table-cell" => {
                if let Some(value) = exact.take() {
                    writer.flush_pending(budget)?;
                    charge(budget, value.len())?;
                    writer.push(&value);
                }
                writer.end_cell();
            }
            "tr" | "table-row" => {
                rows = rows.saturating_sub(1);
                let repeat = std::mem::replace(&mut row_repeat, 1).clamp(1, MAX_ROW);
                if writer.is_line_blank() {
                    writer.defer_empty_lines(repeat);
                } else {
                    writer.flush_pending(budget)?;
                    charge(budget, repeat)?;
                    for _ in 0..repeat {
                        writer.end_line();
                    }
                }
            }
            "comment" | "si" => writer.end_line(),
            "table" if mode == Mode::Sheets => {
                if let Some((title, writer)) = table.take() {
                    done.push((Segment::Table(title), writer.finish()));
                }
            }
            _ if mode == Mode::Fields && has_text => writer.end_line(),
            _ => {}
        }
        has_text = false;
    }

    if let Some((title, writer)) = table {
        done.push((Segment::Table(title), writer.finish()));
    }
    done.push((Segment::Part, outside.finish()));
    done.push((Segment::Unseen(DELETED), deleted.finish()));
    done.push((Segment::Unseen(HIDDEN), hidden.finish()));
    Ok(done)
}

/// `xl/worksheets/sheet1.xml` -> the name shown on the tab.
fn sheet_names_by_part(workbook: &str, rels: &str) -> HashMap<String, String> {
    let elements = |xml: &str, wanted: &str, keys: [&str; 2]| {
        let mut reader = Reader::from_str(xml);
        let mut pairs = Vec::new();
        while let Ok(event) = reader.read_event() {
            match event {
                Event::Eof => break,
                Event::Start(e) | Event::Empty(e) if local(&e) == wanted => {
                    if let (Some(a), Some(b)) = (attribute(&e, keys[0]), attribute(&e, keys[1])) {
                        pairs.push((a, b));
                    }
                }
                _ => {}
            }
        }
        pairs
    };
    let targets: HashMap<String, String> = elements(rels, "Relationship", ["Id", "Target"])
        .into_iter()
        .collect();
    // Sheets hidden from the tabs (`hidden`, or `veryHidden` that only a macro shows).
    let hidden: HashMap<String, String> = elements(workbook, "sheet", ["id", "state"])
        .into_iter()
        .filter(|(_, state)| state != "visible")
        .collect();
    elements(workbook, "sheet", ["id", "name"])
        .into_iter()
        .filter_map(|(id, name)| {
            let suffix = if hidden.contains_key(&id) { HIDDEN } else { "" };
            let target = targets.get(&id)?;
            let part = match target.strip_prefix('/') {
                Some(absolute) => absolute.to_string(),
                None => format!("xl/{target}"),
            };
            Some((part, format!("{}{suffix}", flat(&name))))
        })
        .collect()
}

fn shared_strings(xml: &str) -> Result<Vec<String>, Reason> {
    let mut reader = Reader::from_str(xml);
    let mut strings = Vec::new();
    let mut current = String::new();
    let mut in_text = false;
    loop {
        let event = reader.read_event().map_err(|_| "corrupt")?;
        match &event {
            Event::Eof => break,
            Event::Start(e) if local(e) == "t" => in_text = true,
            Event::Empty(e) if local(e) == "si" => strings.push(String::new()),
            Event::End(e) => match AsRef::<str>::as_ref(&e.local_name()) {
                "t" => in_text = false,
                "si" => strings.push(std::mem::take(&mut current)),
                _ => {}
            },
            _ if in_text => {
                if let Some(text) = event_text(&event) {
                    current.push_str(&text);
                }
            }
            _ => {}
        }
    }
    Ok(strings)
}

/// Zero-based column of a cell reference such as `C12`.
fn column_of(reference: &str) -> Option<usize> {
    let mut column = 0usize;
    for c in reference.chars().take_while(char::is_ascii_alphabetic) {
        column = column * 26 + (c.to_ascii_uppercase() as usize - 'A' as usize + 1);
        if column > MAX_COLUMN {
            return None;
        }
    }
    column.checked_sub(1)
}

/// `1.25E3` -> `1250`, digit for digit.
fn plain_number(value: &str) -> String {
    let rewrite = || {
        let (mantissa, exponent) = value.split_once(['E', 'e'])?;
        let exponent: usize = exponent.trim_start_matches('+').parse().ok()?;
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        if whole.is_empty() || !digits(whole) || !digits(fraction) {
            return None;
        }
        if exponent > 30 || fraction.len() > exponent {
            return None;
        }
        Some(format!(
            "{whole}{fraction}{}",
            "0".repeat(exponent - fraction.len())
        ))
    };
    rewrite().unwrap_or_else(|| value.to_string())
}

#[derive(Default)]
struct Cell {
    kind: String,
    column: Option<usize>,
    value: String,
    formula: String,
}

/// Rows of a worksheet as tab-separated lines, and its formulas with text in them.
fn sheet_text(
    xml: &str,
    shared: &mut Shared,
    budget: &mut u64,
) -> Result<(String, String), Reason> {
    let mut reader = Reader::from_str(xml);
    let mut rows = Writer::default();
    let mut formulas = String::new();
    // Number of the row being written and the last column written in it.
    let mut line = 1usize;
    let mut column = 0usize;
    let mut cell = Cell::default();
    let mut in_value = false;
    let mut in_formula = false;

    loop {
        let event = reader.read_event().map_err(|_| "corrupt")?;
        let (start, end) = match &event {
            Event::Eof => break,
            Event::Start(e) => (Some(e), None),
            Event::Empty(e) => (Some(e), Some(local(e))),
            Event::End(e) => (
                None,
                Some(AsRef::<str>::as_ref(&e.local_name()).to_string()),
            ),
            _ => (None, None),
        };

        if let Some(element) = start {
            match local(element).as_str() {
                "row" => {
                    let number = attribute(element, "r")
                        .and_then(|r| r.parse::<usize>().ok())
                        .unwrap_or(line)
                        .min(MAX_ROW);
                    charge(budget, number.saturating_sub(line))?;
                    while line < number {
                        rows.end_line();
                        line += 1;
                    }
                    column = 0;
                }
                "c" => {
                    cell = Cell {
                        kind: attribute(element, "t").unwrap_or_default(),
                        column: attribute(element, "r").and_then(|r| column_of(&r)),
                        ..Cell::default()
                    };
                }
                // `v` holds a value, `t` the text of an inline string.
                "v" | "t" => in_value = end.is_none(),
                "f" => in_formula = end.is_none(),
                _ => {}
            }
        }

        if let Some(text) = event_text(&event) {
            if in_value {
                cell.value.push_str(&text);
            } else if in_formula {
                cell.formula.push_str(&text);
            }
            continue;
        }

        let Some(name) = end else { continue };
        match name.as_str() {
            "v" | "t" => in_value = false,
            "f" => in_formula = false,
            "c" => {
                let value = match cell.kind.as_str() {
                    "s" => match cell.value.trim().parse::<usize>().ok() {
                        Some(i) if i < shared.strings.len() => {
                            shared.used[i] = true;
                            flat(&shared.strings[i])
                        }
                        _ => String::new(),
                    },
                    "" | "n" => plain_number(&cell.value),
                    _ => flat(&cell.value),
                };
                if cell.formula.contains('"') {
                    charge(budget, cell.formula.len() + 1)?;
                    formulas.push_str(&flat(&cell.formula));
                    formulas.push('\n');
                }
                if !value.is_empty() {
                    // Column of the previous cell written on this line, if any.
                    let first = rows.out.len() == rows.line_start;
                    let next = if first { 0 } else { column + 1 };
                    let wanted = cell.column.unwrap_or(next).max(next);
                    let tabs = if first { wanted } else { wanted - column };
                    charge(budget, tabs + value.len())?;
                    rows.push(&"\t".repeat(tabs));
                    rows.push(&value);
                    column = wanted;
                }
                cell = Cell::default();
            }
            "row" => {
                rows.end_line();
                line += 1;
            }
            _ => {}
        }
    }
    Ok((rows.finish(), formulas))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scientific_notation_is_written_out_without_rounding() {
        // Split so the self-scan does not report the test card.
        let card = concat!("45320151", "12830366");
        let scientific = concat!("4.5320151", "12830366");
        assert_eq!(plain_number(&format!("{scientific}E15")), card);
        assert_eq!(plain_number(&format!("{scientific}E+15")), card);
        assert_eq!(plain_number("1.5E-3"), "1.5E-3");
        assert_eq!(plain_number("12.5"), "12.5");
    }

    #[test]
    fn column_letters_are_counted() {
        assert_eq!(column_of("A1"), Some(0));
        assert_eq!(column_of("C12"), Some(2));
        assert_eq!(column_of("AA3"), Some(26));
        assert_eq!(column_of("ZZZZZZ1"), None);
    }

    #[test]
    fn trailing_empty_repeated_rows_do_not_burn_budget() {
        let xml = r#"<office:spreadsheet><table:table table:name="Sheet1">
            <table:table-row><table:table-cell><text:p>hello</text:p></table:table-cell></table:table-row>
            <table:table-row table:number-rows-repeated="1048570"><table:table-cell/></table:table-row>
        </table:table></office:spreadsheet>"#;
        let mut budget = 1024u64;
        let segments = extract(xml, Mode::Sheets, &mut budget).unwrap();
        assert!(segments.iter().any(|(_, text)| text.contains("hello")));
        assert!(budget > 900, "trailing empty rows should not burn budget");
    }

    #[test]
    fn deferred_empty_rows_preserve_leading_empty_cell_column_alignment() {
        let xml = r#"<office:spreadsheet><table:table table:name="Sheet1">
            <table:table-row><table:table-cell><text:p>h1</text:p></table:table-cell><table:table-cell><text:p>h2</text:p></table:table-cell></table:table-row>
            <table:table-row table:number-rows-repeated="3"><table:table-cell/></table:table-row>
            <table:table-row><table:table-cell/><table:table-cell><text:p>col2</text:p></table:table-cell></table:table-row>
        </table:table></office:spreadsheet>"#;
        let mut budget = 1024u64;
        let segments = extract(xml, Mode::Sheets, &mut budget).unwrap();
        let sheet = &segments[0].1;
        assert_eq!(sheet, "h1\th2\n\n\n\n\tcol2\n");
    }
}
