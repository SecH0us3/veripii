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
    /// What the compression limit still allows this file to produce.
    ratio_left: u64,
}

impl<'a> DumpSink<'a> {
    pub(super) fn new(
        walker: &'a mut Walker,
        path: &Path,
        name: &'static str,
        packed: usize,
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
            ratio_left,
        }
    }

    /// Bytes one more value may take.
    pub(super) fn bytes_left(&self) -> u64 {
        self.walker.bytes_left.min(self.ratio_left)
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
        if self.lines.len() >= CHUNK_BYTES {
            self.flush()?;
        }
        Ok(())
    }

    /// Ends the current line, if it has any text.
    pub(super) fn end_line(&mut self) {
        if self.lines.last().is_some_and(|&b| b != b'\n') {
            self.lines.push(b'\n');
        }
    }

    pub(super) fn flush(&mut self) -> Result<(), Reason> {
        if self.lines.is_empty() {
            return Ok(());
        }
        if let Err(reason) = self.walker.charge(self.lines.len()) {
            self.lines.clear();
            return Err(reason);
        }
        self.chunks += 1;
        let name = if self.chunks == 1 {
            self.name.to_string()
        } else {
            format!("{}-{}", self.name, self.chunks)
        };
        let text = String::from_utf8_lossy(&self.lines).into_owned();
        self.lines.clear();
        self.walker.rows(join(&self.path, &name), text, None, 1);
        Ok(())
    }

    /// Hands over what is left and reports what stopped the reader, if anything.
    pub(super) fn finish(mut self, problem: Option<Reason>) {
        let flushed = self.flush();
        if let Some(reason) = problem.or(flushed.err()) {
            self.walker.skip(&self.path, reason);
        }
    }
}
