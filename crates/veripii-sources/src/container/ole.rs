//! Objects embedded in office files: OLE compound files (`oleObject1.bin`).
//!
//! Word and Excel keep a file that was inserted as an object in the stream
//! `\x01Ole10Native`, and a whole document in `Package` or `CONTENTS`. Those
//! are scanned like any file inside an archive. Other streams (old `.xls`
//! and `.doc` contents, macros) are not read; the object is skipped as
//! `binary`, as it was before.

use std::io::{Cursor, Read};
use std::path::Path;

use super::{Reason, Walker, join};

pub(super) const MAGIC: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

const NATIVE: &str = "\u{1}Ole10Native";
/// Streams that hold a whole embedded document.
const DOCUMENT_STREAMS: &[&str] = &["Package", "CONTENTS"];

fn le16(bytes: &[u8], at: usize) -> Option<usize> {
    let end = at.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(at..end)?.try_into().ok()?).into())
}

fn le32(bytes: &[u8], at: usize) -> Option<usize> {
    let end = at.checked_add(4)?;
    usize::try_from(u32::from_le_bytes(bytes.get(at..end)?.try_into().ok()?)).ok()
}

/// A zero-terminated string at `at`, and where the next field starts.
fn c_string(bytes: &[u8], at: usize) -> Option<(String, usize)> {
    let length = bytes.get(at..)?.iter().position(|&b| b == 0)?;
    let text = String::from_utf8_lossy(&bytes[at..at + length]).into_owned();
    Some((text, at + length + 1))
}

/// File name and content of an `\x01Ole10Native` stream: a size, flags,
/// the label, the original path, two fields, a temporary path, then the
/// file with its own size.
fn native(stream: &[u8]) -> Option<(String, &[u8])> {
    let (label, at) = c_string(stream, 6)?;
    let (source, at) = c_string(stream, at)?;
    le16(stream, at.checked_add(2)?)?;
    let temporary = le32(stream, at.checked_add(4)?)?;
    let at = at.checked_add(8)?.checked_add(temporary)?;
    let size = le32(stream, at)?;
    let start = at.checked_add(4)?;
    let data = stream.get(start..start.checked_add(size)?)?;
    // The label is what Word shows; the path ends with the real file name.
    let from_path = source.rsplit(['\\', '/']).next().unwrap_or_default();
    let name = [from_path, label.as_str()]
        .into_iter()
        .find(|n| !n.trim().is_empty())
        .unwrap_or("content")
        .to_string();
    Some((name, data))
}

impl Walker {
    pub(super) fn ole(&mut self, path: &Path, bytes: &[u8], depth: usize) -> Result<(), Reason> {
        // A file the strict reader refuses is skipped as before this reader
        // existed: a damaged object must not make a document unreadable.
        let mut file = cfb::CompoundFile::open(Cursor::new(bytes)).map_err(|_| "binary")?;
        let streams: Vec<(std::path::PathBuf, String, u64)> = file
            .walk()
            .filter(|e| e.is_stream())
            .map(|e| (e.path().to_path_buf(), e.name().to_string(), e.len()))
            .collect();
        let mut unread = false;
        for (stream_path, name, length) in streams {
            let readable = name == NATIVE || DOCUMENT_STREAMS.contains(&name.as_str());
            if !readable {
                // Streams named with a control character first are metadata
                // (`\x01CompObj`, `\x05SummaryInformation`).
                unread |= !name.starts_with(|c: char| c.is_control());
                continue;
            }
            if !self.take_entry(path) {
                return Ok(());
            }
            let address = join(path, &name);
            let data = match file.open_stream(&stream_path) {
                Ok(stream) => self.read(stream.take(length), length),
                Err(_) => Err("corrupt"),
            };
            let data = match data {
                Ok(data) if data.len() as u64 == length => data,
                Ok(_) => {
                    self.skip(&address, "corrupt");
                    continue;
                }
                Err(reason) => {
                    self.skip(&address, reason);
                    continue;
                }
            };
            if name == NATIVE {
                match native(&data) {
                    Some((inner, content)) => {
                        let content = zeroize::Zeroizing::new(content.to_vec());
                        self.entry(join(path, &inner), content, depth);
                    }
                    // A layout this reader does not know: not read, as before.
                    None => self.skip(&address, "binary"),
                }
            } else {
                self.entry(address, data, depth);
            }
        }
        if unread {
            self.skip(path, "binary");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn native_stream(label: &str, path: &str, data: &[u8]) -> Vec<u8> {
        let mut body = 2u16.to_le_bytes().to_vec();
        body.extend(label.as_bytes());
        body.push(0);
        body.extend(path.as_bytes());
        body.push(0);
        body.extend([0, 0, 3, 0]);
        body.extend(4u32.to_le_bytes());
        body.extend(b"tmp\0");
        body.extend((data.len() as u32).to_le_bytes());
        body.extend(data);
        let mut stream = (body.len() as u32).to_le_bytes().to_vec();
        stream.extend(body);
        stream
    }

    #[test]
    fn the_file_name_comes_from_the_path() {
        let stream = native_stream("Label", "C:\\Users\\a\\people.csv", b"a,b\n");
        let (name, data) = native(&stream).unwrap();
        assert_eq!((name.as_str(), data), ("people.csv", b"a,b\n".as_slice()));
    }

    #[test]
    fn sizes_beyond_the_stream_end() {
        let mut stream = native_stream("x", "y", b"data");
        let at = stream.len() - 8;
        stream[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(native(&stream).is_none());
        assert!(native(&stream[..10]).is_none());
        assert!(native(&[]).is_none());
        assert!(le16(b"abcd", usize::MAX).is_none());
        assert!(le32(b"abcd", usize::MAX).is_none());
    }
}
