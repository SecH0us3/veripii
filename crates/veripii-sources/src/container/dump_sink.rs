//! Text built from a binary dump, handed to the scanner in chunks.
//!
//! The Redis and BSON readers push every value here as they decode it, so the
//! size and compression limits apply while a record is still being read and a
//! crafted file cannot grow one record without bound.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::{CHUNK_BYTES, MAX_RATIO, RATIO_FLOOR_BYTES, Reason, Walker, join};

pub(super) struct DumpSink<'a> {
    walker: &'a mut Walker,
    path: PathBuf,
    name: &'static str,
    lines: Zeroizing<Vec<u8>>,
    chunks: usize,
    /// Line number of the first line in `lines`.
    next_line: u32,
    /// What the compression limit still allows this file to produce.
    ratio_left: u64,
    depth: usize,
    values: usize,
    /// Something left out while the rest was still read.
    omitted: Option<Reason>,
    /// The unpacked-size budget shared with the rest of the scan ran out.
    spent: bool,
}

impl<'a> DumpSink<'a> {
    pub(super) fn new(
        walker: &'a mut Walker,
        path: &Path,
        name: &'static str,
        packed: usize,
        depth: usize,
    ) -> Self {
        let ratio_left = (packed as u64)
            .saturating_mul(MAX_RATIO)
            .max(RATIO_FLOOR_BYTES);
        Self {
            walker,
            path: path.to_path_buf(),
            name,
            lines: Zeroizing::new(Vec::new()),
            chunks: 0,
            next_line: 1,
            ratio_left,
            depth,
            values: 0,
            omitted: None,
            spent: false,
        }
    }

    /// Bytes one more value may take.
    pub(super) fn bytes_left(&self) -> u64 {
        self.walker.bytes_left.min(self.ratio_left)
    }

    /// Remembers that part of the file was not read; the first reason is kept.
    pub(super) fn omit(&mut self, reason: Reason) {
        self.omitted.get_or_insert(reason);
    }

    /// Appends text to the current line; line breaks and NULs become spaces.
    pub(super) fn push(&mut self, raw: &[u8]) -> Result<(), Reason> {
        let len = raw.len() as u64;
        if len > self.ratio_left {
            return Err("limit_ratio");
        }
        self.ratio_left -= len;
        self.lines.extend(raw.iter().map(|&b| match b {
            b'\n' | b'\r' | 0 => b' ',
            other => other,
        }));
        // Only a line too long for one chunk is cut.
        if self.lines.len() >= 2 * CHUNK_BYTES {
            self.flush()?;
        }
        Ok(())
    }

    /// Ends the current line, if it has any text.
    pub(super) fn end_line(&mut self) -> Result<(), Reason> {
        if self.lines.last().is_some_and(|&b| b != b'\n') {
            self.lines.push(b'\n');
        }
        if self.lines.len() >= CHUNK_BYTES {
            self.flush()?;
        }
        Ok(())
    }

    /// Ends the line of one record, even a record that wrote nothing, so that
    /// line numbers follow record numbers.
    pub(super) fn end_record(&mut self) -> Result<(), Reason> {
        self.lines.push(b'\n');
        if self.lines.len() >= CHUNK_BYTES {
            self.flush()?;
        }
        Ok(())
    }

    /// Opens a stored value that is a file or compressed data of its own.
    pub(super) fn attach(&mut self, data: &[u8]) {
        self.values += 1;
        let address = join(&self.path, &format!("value-{}", self.values));
        let data = Zeroizing::new(data.to_vec());
        self.walker
            .open_attachment(&self.path, address, data, self.depth);
    }

    pub(super) fn flush(&mut self) -> Result<(), Reason> {
        if self.lines.is_empty() {
            return Ok(());
        }
        if let Err(reason) = self.walker.charge(self.lines.len()) {
            self.lines.clear();
            self.spent = true;
            return Err(reason);
        }
        self.chunks += 1;
        let name = if self.chunks == 1 {
            self.name.to_string()
        } else {
            format!("{}-{}", self.name, self.chunks)
        };
        let text = String::from_utf8_lossy(&self.lines).into_owned();
        let first = self.next_line;
        let ended = self.lines.iter().filter(|&&b| b == b'\n').count();
        self.next_line = first.saturating_add(u32::try_from(ended).unwrap_or(u32::MAX));
        self.lines.clear();
        self.walker.rows(join(&self.path, &name), text, None, first);
        Ok(())
    }

    /// Hands over what is left and reports what stopped the reader, if anything.
    pub(super) fn finish(mut self, problem: Option<Reason>) {
        let flushed = self.flush();
        let Some(reason) = problem.or(self.omitted).or(flushed.err()) else {
            return;
        };
        // A limit of this one file must not end the walk over the archive it is in.
        if self.spent {
            self.walker.skip(&self.path, reason);
        } else {
            self.walker.note_skipped(&self.path, reason);
        }
    }
}
