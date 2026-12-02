use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;

use veripii_core::{Location, ScanUnit, Source, SourceError};

use crate::binary::{detect_dangerous_binary, is_probably_binary};

const STDIN_CHUNK_BYTES: usize = 1024 * 1024;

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
        reader: R,
        virtual_name: PathBuf,
    ) -> Result<Vec<ScanUnit>, SourceError> {
        StdinStreamIter::new(reader, virtual_name)?.collect()
    }
}

struct StdinStreamIter<R: Read> {
    reader: Option<BufReader<std::io::Chain<std::io::Cursor<Vec<u8>>, R>>>,
    virtual_name: PathBuf,
    one_shot: Option<ScanUnit>,
    next_line: u32,
    done: bool,
}

impl<R: Read> StdinStreamIter<R> {
    fn new(mut reader: R, virtual_name: PathBuf) -> Result<Self, SourceError> {
        let mut head = [0u8; 8192];
        let n = reader.read(&mut head)?;
        if n == 0 {
            return Ok(Self {
                reader: None,
                virtual_name,
                one_shot: None,
                next_line: 1,
                done: true,
            });
        }
        let head_slice = &head[..n];

        if let Some(kind) = detect_dangerous_binary(&virtual_name, head_slice) {
            return Ok(Self {
                reader: None,
                virtual_name: virtual_name.clone(),
                one_shot: Some(ScanUnit::BinaryArtifact {
                    location: Location {
                        path: virtual_name,
                        line: None,
                        column: None,
                        commit_oid: None,
                        is_binary: true,
                    },
                    detected_kind: kind,
                    size_bytes: n as u64,
                }),
                next_line: 1,
                done: false,
            });
        }

        if is_probably_binary(head_slice) {
            return Ok(Self {
                reader: None,
                virtual_name,
                one_shot: None,
                next_line: 1,
                done: true,
            });
        }

        let chained = std::io::Cursor::new(head_slice.to_vec()).chain(reader);
        Ok(Self {
            reader: Some(BufReader::new(chained)),
            virtual_name,
            one_shot: None,
            next_line: 1,
            done: false,
        })
    }
}

impl<R: Read> Iterator for StdinStreamIter<R> {
    type Item = Result<ScanUnit, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(unit) = self.one_shot.take() {
            self.done = true;
            return Some(Ok(unit));
        }
        if self.done {
            return None;
        }
        let reader = self.reader.as_mut()?;
        let mut content = Vec::new();
        let mut line_buf = Vec::new();
        let start_line = self.next_line;

        loop {
            line_buf.clear();
            match reader.read_until(b'\n', &mut line_buf) {
                Ok(0) => {
                    self.done = true;
                    break;
                }
                Ok(_) => {
                    content.extend_from_slice(&line_buf);
                    if line_buf.ends_with(b"\n") {
                        self.next_line += 1;
                    }
                    if content.len() >= STDIN_CHUNK_BYTES {
                        break;
                    }
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(SourceError::Io(e)));
                }
            }
        }

        if content.is_empty() {
            return None;
        }

        Some(Ok(ScanUnit::Text {
            location: Location {
                path: self.virtual_name.clone(),
                line: Some(start_line),
                column: None,
                commit_oid: None,
                is_binary: false,
            },
            content,
            added_lines: None,
        }))
    }
}

impl Source for StdinSource {
    fn name(&self) -> &'static str {
        "stdin"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let iter = StdinStreamIter::new(std::io::stdin(), self.virtual_name.clone())?;
        Ok(Box::new(iter))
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

    #[test]
    fn p3_1_stdin_streams_large_input_in_chunks() {
        let mut payload = "line_padding_0123456789abcdef\n".repeat(80_000);
        payload.push_str("tail_email=alice@acme-corp.io\n");
        let units = StdinSource::from_reader(
            std::io::Cursor::new(payload.into_bytes()),
            PathBuf::from("<stdin>"),
        )
        .unwrap();
        assert!(
            units.len() > 1,
            "large stdin (>2 MiB) must stream in multiple chunks, got {} unit(s)",
            units.len()
        );
        let last_contains_email = match units.last().unwrap() {
            ScanUnit::Text { content, .. } => {
                String::from_utf8_lossy(content).contains("alice@acme-corp.io")
            }
            _ => false,
        };
        assert!(last_contains_email, "last chunk must contain trailing PII");
    }
}
