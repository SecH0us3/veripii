use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;

use veripii_core::{Location, ScanUnit, Source, SourceError};

use crate::binary::{
    decode_utf16_bytes, detect_dangerous_binary, detect_utf16, extract_csv_header_if_applicable,
    is_probably_binary,
};
use crate::container::{MAX_CONTAINER_BYTES, expand, is_container};

const STDIN_CHUNK_BYTES: usize = 1024 * 1024;

pub struct StdinSource {
    virtual_name: PathBuf,
    extract_containers: bool,
}

impl StdinSource {
    pub fn new(virtual_name: Option<PathBuf>) -> Self {
        Self {
            virtual_name: virtual_name.unwrap_or_else(|| PathBuf::from("<stdin>")),
            extract_containers: true,
        }
    }

    /// Whether archives and office files are opened (default: yes).
    pub fn extract_containers(mut self, on: bool) -> Self {
        self.extract_containers = on;
        self
    }

    pub fn from_reader<R: Read>(
        reader: R,
        virtual_name: PathBuf,
    ) -> Result<Vec<ScanUnit>, SourceError> {
        Self::from_reader_with(reader, virtual_name, true)
    }

    /// Like [`Self::from_reader`]; `extract_containers` says whether archives,
    /// office files, databases and PDF files are opened.
    pub fn from_reader_with<R: Read>(
        reader: R,
        virtual_name: PathBuf,
        extract_containers: bool,
    ) -> Result<Vec<ScanUnit>, SourceError> {
        StdinStreamIter::new(reader, virtual_name, extract_containers)?.collect()
    }
}

enum StdinReader<R: Read> {
    Stream(BufReader<std::io::Chain<std::io::Cursor<Vec<u8>>, R>>),
    Decoded(BufReader<std::io::Cursor<Vec<u8>>>),
}

impl<R: Read> StdinReader<R> {
    fn read_until(&mut self, byte: u8, buf: &mut Vec<u8>) -> std::io::Result<usize> {
        match self {
            Self::Stream(r) => r.read_until(byte, buf),
            Self::Decoded(r) => r.read_until(byte, buf),
        }
    }
}

struct StdinStreamIter<R: Read> {
    reader: Option<StdinReader<R>>,
    virtual_name: PathBuf,
    one_shot: Option<ScanUnit>,
    /// Units of an opened archive or document.
    unpacked: std::vec::IntoIter<ScanUnit>,
    csv_header: Option<Vec<u8>>,
    next_line: u32,
    done: bool,
}

impl<R: Read> StdinStreamIter<R> {
    fn new(
        mut reader: R,
        virtual_name: PathBuf,
        extract_containers: bool,
    ) -> Result<Self, SourceError> {
        let mut head = [0u8; 8192];
        let mut n = reader.read(&mut head)?;
        // A pipe may deliver less than the 512 bytes that identify an archive.
        while n > 0 && n < 512 {
            let more = reader.read(&mut head[n..])?;
            if more == 0 {
                break;
            }
            n += more;
        }
        if n == 0 {
            return Ok(Self {
                reader: None,
                virtual_name,
                one_shot: None,
                csv_header: None,
                unpacked: Vec::new().into_iter(),
                next_line: 1,
                done: true,
            });
        }
        let head_slice = &head[..n];

        if extract_containers && is_container(&virtual_name, head_slice) {
            let mut bytes = zeroize::Zeroizing::new(head_slice.to_vec());
            (&mut reader)
                .take(MAX_CONTAINER_BYTES)
                .read_to_end(&mut bytes)?;
            let units = if (bytes.len() as u64) < MAX_CONTAINER_BYTES {
                expand(&virtual_name, None, &bytes)
            } else {
                let location = Location {
                    path: virtual_name.clone(),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: true,
                    container: None,
                };
                // Too large to open, but `binary.*` still reports the file itself.
                let artifact =
                    detect_dangerous_binary(&virtual_name, &bytes[..bytes.len().min(8192)]).map(
                        |kind| ScanUnit::BinaryArtifact {
                            location: location.clone(),
                            detected_kind: kind,
                            size_bytes: bytes.len() as u64,
                        },
                    );
                artifact
                    .into_iter()
                    .chain([ScanUnit::Skipped {
                        location,
                        reason: "limit_size".to_string(),
                    }])
                    .collect()
            };
            return Ok(Self {
                reader: None,
                virtual_name,
                one_shot: None,
                csv_header: None,
                unpacked: units.into_iter(),
                next_line: 1,
                done: false,
            });
        }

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
                        container: None,
                    },
                    detected_kind: kind,
                    size_bytes: n as u64,
                }),
                csv_header: None,
                unpacked: Vec::new().into_iter(),
                next_line: 1,
                done: false,
            });
        }

        if let Some(enc) = detect_utf16(head_slice) {
            let mut raw = head_slice.to_vec();
            reader.read_to_end(&mut raw)?;
            if let Some(utf8) = decode_utf16_bytes(&raw, enc) {
                return Ok(Self {
                    reader: Some(StdinReader::Decoded(BufReader::new(std::io::Cursor::new(
                        utf8,
                    )))),
                    virtual_name,
                    one_shot: None,
                    csv_header: None,
                    unpacked: Vec::new().into_iter(),
                    next_line: 1,
                    done: false,
                });
            }
            return Ok(Self {
                reader: None,
                virtual_name: virtual_name.clone(),
                one_shot: Some(ScanUnit::Skipped {
                    location: Location {
                        path: virtual_name,
                        line: None,
                        column: None,
                        commit_oid: None,
                        is_binary: true,
                        container: None,
                    },
                    reason: "binary".to_string(),
                }),
                csv_header: None,
                unpacked: Vec::new().into_iter(),
                next_line: 1,
                done: false,
            });
        }

        if is_probably_binary(head_slice) {
            return Ok(Self {
                reader: None,
                virtual_name: virtual_name.clone(),
                one_shot: Some(ScanUnit::Skipped {
                    location: Location {
                        path: virtual_name,
                        line: None,
                        column: None,
                        commit_oid: None,
                        is_binary: true,
                        container: None,
                    },
                    reason: "binary".to_string(),
                }),
                csv_header: None,
                unpacked: Vec::new().into_iter(),
                next_line: 1,
                done: false,
            });
        }

        let chained = std::io::Cursor::new(head_slice.to_vec()).chain(reader);
        Ok(Self {
            reader: Some(StdinReader::Stream(BufReader::new(chained))),
            virtual_name,
            one_shot: None,
            csv_header: None,
            unpacked: Vec::new().into_iter(),
            next_line: 1,
            done: false,
        })
    }
}

impl<R: Read> Iterator for StdinStreamIter<R> {
    type Item = Result<ScanUnit, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(unit) = self.unpacked.next() {
            return Some(Ok(unit));
        }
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
                    if self.next_line == 1 && self.csv_header.is_none() {
                        self.csv_header =
                            extract_csv_header_if_applicable(&self.virtual_name, &line_buf);
                    }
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
                container: None,
            },
            content,
            added_lines: None,
            csv_header: self.csv_header.clone(),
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
        let iter = StdinStreamIter::new(
            std::io::stdin(),
            self.virtual_name.clone(),
            self.extract_containers,
        )?;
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
        // The file is reported, and the truncated inside is marked as unread.
        assert_eq!(bin_units.len(), 2);
        assert!(matches!(
            bin_units[0],
            ScanUnit::BinaryArtifact {
                detected_kind: BinaryKind::SqliteDb,
                ..
            }
        ));
        assert!(matches!(
            &bin_units[1],
            ScanUnit::Skipped { reason, .. } if reason == "corrupt"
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

    #[test]
    fn stage0_item7_stdin_decodes_utf16_and_skips_binary() {
        let mut utf16_le = vec![0xFF, 0xFE];
        let payload = concat!("card=4532", "0151", "1283", "0366\n");
        for u in payload.encode_utf16() {
            utf16_le.extend_from_slice(&u.to_le_bytes());
        }
        let units =
            StdinSource::from_reader(utf16_le.as_slice(), PathBuf::from("<stdin>")).unwrap();
        assert!(
            units.iter().any(|u| matches!(
                u,
                ScanUnit::Text { content, .. } if String::from_utf8_lossy(content).contains(concat!("4532", "0151", "1283", "0366"))
            )),
            "UTF-16LE stdin must be decoded to Text"
        );

        let bin = vec![0x00, 0x01, 0x02, 0x03, 0x00, 0xFF, 0xFE, 0x00, 0x11, 0x22];
        let bin_units = StdinSource::from_reader(bin.as_slice(), PathBuf::from("<stdin>")).unwrap();
        assert!(
            bin_units
                .iter()
                .any(|u| matches!(u, ScanUnit::Skipped { reason, .. } if reason == "binary")),
            "binary stdin must emit ScanUnit::Skipped"
        );
    }
}
