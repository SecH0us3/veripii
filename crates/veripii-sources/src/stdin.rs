use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;

use veripii_core::{Location, ScanUnit, Source, SourceError};

use crate::binary::{detect_dangerous_binary, is_probably_binary};

pub struct StdinSource {
    virtual_name: PathBuf,
}

impl StdinSource {
    pub fn new(virtual_name: Option<PathBuf>) -> Self {
        Self {
            virtual_name: virtual_name.unwrap_or_else(|| PathBuf::from("<stdin>")),
        }
    }

    pub fn from_reader<R: Read>(
        mut reader: R,
        virtual_name: PathBuf,
    ) -> Result<Vec<ScanUnit>, SourceError> {
        let mut head = [0u8; 8192];
        let n = reader.read(&mut head)?;
        if n == 0 {
            return Ok(vec![]);
        }
        let head_slice = &head[..n];

        if let Some(kind) = detect_dangerous_binary(&virtual_name, head_slice) {
            return Ok(vec![ScanUnit::BinaryArtifact {
                location: Location {
                    path: virtual_name,
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: true,
                },
                detected_kind: kind,
                size_bytes: n as u64,
            }]);
        }

        if is_probably_binary(head_slice) {
            return Ok(vec![]);
        }

        let chained = std::io::Cursor::new(head_slice.to_vec()).chain(reader);
        let mut buf_reader = BufReader::new(chained);
        let mut content = Vec::new();
        let mut line_buf = Vec::new();
        while buf_reader.read_until(b'\n', &mut line_buf)? > 0 {
            content.extend_from_slice(&line_buf);
            line_buf.clear();
        }

        Ok(vec![ScanUnit::Text {
            location: Location {
                path: virtual_name,
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
            },
            content,
            added_lines: None,
        }])
    }
}

impl Source for StdinSource {
    fn name(&self) -> &'static str {
        "stdin"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let stdin = std::io::stdin();
        let units = Self::from_reader(stdin.lock(), self.virtual_name.clone())?;
        Ok(Box::new(units.into_iter().map(Ok)))
    }
}

#[cfg(test)]
mod tests {
    use veripii_core::BinaryKind;

    use super::*;

    #[test]
    fn stdin_source_reads_text_and_detects_sqlite_magic() {
        let text_units =
            StdinSource::from_reader(b"hello=world\n".as_slice(), PathBuf::from("data.csv"))
                .unwrap();
        assert_eq!(text_units.len(), 1);
        assert!(matches!(text_units[0], ScanUnit::Text { .. }));

        let mut sqlite = b"SQLite format 3\0".to_vec();
        sqlite.extend_from_slice(&[0u8; 32]);
        let bin_units =
            StdinSource::from_reader(sqlite.as_slice(), PathBuf::from("<stdin>")).unwrap();
        assert_eq!(bin_units.len(), 1);
        assert!(matches!(
            bin_units[0],
            ScanUnit::BinaryArtifact {
                detected_kind: BinaryKind::SqliteDb,
                ..
            }
        ));
    }
}
