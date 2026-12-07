//! E-mail: `.eml` messages, `.mbox` mailboxes and Outlook `.msg` files.
//!
//! The subject, the text of the body (HTML turned into text) and the
//! attachments are scanned; attached messages are opened in turn. The
//! addresses in the header (From, To, Cc, Received) are not: every message
//! has them, so a name next to an address would be a finding in each one.

use std::io::{Cursor, Read};
use std::path::Path;

use mail_parser::mailbox::mbox::MessageIterator;
use mail_parser::{MessageParser, MessageRef, PartKind};
use zeroize::Zeroizing;

use super::{MAX_DEPTH, Reason, Walker, is_ignored_entry, join, push_line};

/// Outlook properties: `__substg1.0_<id><type>` streams.
const SUBJECT: &str = "0037";
const BODY: &str = "1000";
const BODY_HTML: &str = "1013";
const ATTACHMENT_DATA: &str = "3701";
const ATTACHMENT_LONG_NAME: &str = "3707";
const ATTACHMENT_NAME: &str = "3704";
const DISPLAY_NAME: &str = "3001";
/// An attached Outlook message is a storage, not a stream.
const ATTACHED_MESSAGE: &str = "__substg1.0_3701000D";
const ATTACHMENT_STORAGE: &str = "__attach_version1.0_#";

type Msg<'a> = cfb::CompoundFile<Cursor<&'a [u8]>>;

/// A mailbox starts with a `From ` line naming the sender, then a header.
pub(super) fn is_mbox(head: &[u8]) -> bool {
    let Some(rest) = head.strip_prefix(b"From ") else {
        return false;
    };
    let mut lines = rest.split(|&b| b == b'\n');
    let first = lines.next().unwrap_or_default();
    let second = lines.next().unwrap_or_default();
    let names_sender = first.contains(&b'@') || first.starts_with(b"MAILER-DAEMON");
    let field = second.iter().position(|&b| b == b':').is_some_and(|colon| {
        colon > 0
            && second[..colon]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    });
    names_sender && field
}

/// The parser's own limits on nesting and parts apply; attached messages
/// are followed to `MAX_DEPTH` here.
fn parser() -> MessageParser {
    MessageParser::new()
}

fn attachment_name(name: Option<&str>, index: usize) -> String {
    name.map(str::trim)
        .filter(|n| !n.is_empty())
        .map(|n| n.replace('/', "_"))
        .unwrap_or_else(|| format!("attachment-{index}"))
}

fn utf16(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair));
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect::<String>()
        .trim_end_matches('\0')
        .to_string()
}

/// 8-bit Outlook strings are in the code page of the sender; text that is
/// valid UTF-8 is read as such, anything else byte by byte.
fn ansi(bytes: &[u8]) -> String {
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    };
    text.trim_end_matches('\0').to_string()
}

impl Walker {
    pub(super) fn eml(&mut self, path: &Path, bytes: &[u8], depth: usize) -> Result<(), Reason> {
        let message = parser().parse(bytes).ok_or("corrupt")?;
        self.mail(path, "", message.root(), depth)
    }

    pub(super) fn mbox(&mut self, path: &Path, bytes: &[u8], depth: usize) -> Result<(), Reason> {
        for (index, item) in MessageIterator::new(Cursor::new(bytes)).enumerate() {
            let item = item.map_err(|_| "corrupt")?;
            if !self.take_entry(path) {
                break;
            }
            let name = format!("message-{}", index + 1);
            match parser().parse(item.contents()) {
                Some(message) => self.mail(path, &format!("{name}/"), message.root(), depth)?,
                None => self.skip(&join(path, &name), "corrupt"),
            }
        }
        Ok(())
    }

    /// The text of a message as one unit: the subject, then the body.
    fn mail_text(
        &mut self,
        path: &Path,
        address: &str,
        subject: Option<&str>,
        bodies: &[String],
    ) -> Result<(), Reason> {
        let mut text = String::new();
        if let Some(subject) = subject.filter(|s| !s.trim().is_empty()) {
            text.push_str("Subject: ");
            push_line(&mut text, subject);
            text.push('\n');
        }
        for body in bodies.iter().filter(|b| !b.trim().is_empty()) {
            text.push('\n');
            text.push_str(body.trim_end());
            text.push('\n');
        }
        if text.is_empty() {
            return Ok(());
        }
        self.charge(text.len())?;
        self.rows(join(path, address), text, None, 1);
        Ok(())
    }

    /// One message; `prefix` names it inside `path`: empty for an `.eml`,
    /// `message-3/` in a mailbox, `message-3/reply.eml/` when attached.
    fn mail(
        &mut self,
        path: &Path,
        prefix: &str,
        message: MessageRef<'_>,
        depth: usize,
    ) -> Result<(), Reason> {
        let bodies: Vec<String> = message.text_bodies().map(|b| b.into_owned()).collect();
        self.mail_text(path, &format!("{prefix}body"), message.subject(), &bodies)?;
        for (index, part) in message.attachments().enumerate() {
            if !self.take_entry(path) {
                break;
            }
            let name = attachment_name(part.attachment_name(), index + 1);
            let address = format!("{prefix}{name}");
            if let PartKind::Message(nested) = part.kind() {
                if depth >= MAX_DEPTH {
                    self.skip(&join(path, &address), "limit_depth");
                } else {
                    self.mail(path, &format!("{address}/"), nested, depth + 1)?;
                }
                continue;
            }
            if is_ignored_entry(&name) {
                continue;
            }
            let data = part.decoded();
            self.charge(data.len())?;
            self.entry(
                join(path, &address),
                Zeroizing::new(data.into_owned()),
                depth,
            );
        }
        Ok(())
    }

    pub(super) fn msg(&mut self, path: &Path, bytes: &[u8], depth: usize) -> Result<(), Reason> {
        let mut file = cfb::CompoundFile::open(Cursor::new(bytes)).map_err(|_| "corrupt")?;
        self.msg_message(&mut file, path, "", "", depth)
    }

    fn msg_stream(
        &mut self,
        file: &mut Msg<'_>,
        stream: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Reason> {
        let Ok(reader) = file.open_stream(stream) else {
            return Ok(None);
        };
        let allowed = self.bytes_left;
        let mut data = Zeroizing::new(Vec::new());
        reader
            .take(allowed + 1)
            .read_to_end(&mut data)
            .map_err(|_| "corrupt")?;
        if data.len() as u64 > allowed {
            self.bytes_left = 0;
            return Err("limit_size");
        }
        self.charge(data.len())?;
        Ok(Some(data))
    }

    /// A text property, Unicode (`001F`) or 8-bit (`001E`).
    fn msg_text(
        &mut self,
        file: &mut Msg<'_>,
        storage: &str,
        id: &str,
    ) -> Result<Option<String>, Reason> {
        if let Some(data) = self.msg_stream(file, &format!("{storage}/__substg1.0_{id}001F"))? {
            return Ok(Some(utf16(&data)));
        }
        Ok(self
            .msg_stream(file, &format!("{storage}/__substg1.0_{id}001E"))?
            .map(|data| ansi(&data)))
    }

    /// One Outlook message stored at `storage` (the root, or an attached
    /// message); recipients are not read, like addresses in an `.eml`.
    fn msg_message(
        &mut self,
        file: &mut Msg<'_>,
        path: &Path,
        storage: &str,
        prefix: &str,
        depth: usize,
    ) -> Result<(), Reason> {
        let subject = self.msg_text(file, storage, SUBJECT)?;
        let body = match self
            .msg_text(file, storage, BODY)?
            .filter(|b| !b.trim().is_empty())
        {
            Some(body) => Some(body),
            None => {
                let html = match self
                    .msg_stream(file, &format!("{storage}/__substg1.0_{BODY_HTML}0102"))?
                {
                    Some(data) => Some(String::from_utf8_lossy(&data).into_owned()),
                    None => self.msg_text(file, storage, BODY_HTML)?,
                };
                html.map(|h| mail_parser::html_to_text(&h))
            }
        };
        let bodies: Vec<String> = body.into_iter().collect();
        self.mail_text(path, &format!("{prefix}body"), subject.as_deref(), &bodies)?;

        let parent = if storage.is_empty() { "/" } else { storage };
        let mut attachments: Vec<String> = file
            .read_storage(parent)
            .map_err(|_| "corrupt")?
            .filter(|e| e.is_storage() && e.name().starts_with(ATTACHMENT_STORAGE))
            .map(|e| e.path().to_string_lossy().into_owned())
            .collect();
        attachments.sort();
        for (index, attachment) in attachments.iter().enumerate() {
            if !self.take_entry(path) {
                break;
            }
            let mut name = None;
            for id in [ATTACHMENT_LONG_NAME, ATTACHMENT_NAME, DISPLAY_NAME] {
                name = self.msg_text(file, attachment, id)?;
                if name.as_deref().is_some_and(|n| !n.trim().is_empty()) {
                    break;
                }
            }
            let name = attachment_name(name.as_deref(), index + 1);
            let address = format!("{prefix}{name}");
            let nested = format!("{attachment}/{ATTACHED_MESSAGE}");
            if file.is_storage(&nested) {
                if depth >= MAX_DEPTH {
                    self.skip(&join(path, &address), "limit_depth");
                } else {
                    self.msg_message(file, path, &nested, &format!("{address}/"), depth + 1)?;
                }
                continue;
            }
            if is_ignored_entry(&name) {
                continue;
            }
            let stream = format!("{attachment}/__substg1.0_{ATTACHMENT_DATA}0102");
            if let Some(data) = self.msg_stream(file, &stream)? {
                self.entry(join(path, &address), data, depth);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mailbox_starts_with_a_sender_line_and_a_header() {
        assert!(is_mbox(
            b"From a@example.org Mon Jan  1 00:00:00 2024\nReturn-Path: <a@example.org>\n"
        ));
        assert!(is_mbox(
            b"From MAILER-DAEMON Mon Jan  1 00:00:00 2024\nDate: x\n"
        ));
        assert!(!is_mbox(b"From the start we knew\nit would work: yes\n"));
        assert!(!is_mbox(b"From a@example.org\n\nbody\n"));
        assert!(!is_mbox(b"Subject: x\n"));
    }

    #[test]
    fn outlook_strings() {
        let wide: Vec<u8> = "Привет\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(utf16(&wide), "Привет");
        assert_eq!(ansi(b"caf\xe9\0"), "café");
        assert_eq!(attachment_name(Some(" a/b.csv "), 1), "a_b.csv");
        assert_eq!(attachment_name(None, 2), "attachment-2");
    }

    #[test]
    fn msg_falls_back_to_html_when_body_is_blank() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut comp = cfb::CompoundFile::create(&mut cursor).unwrap();
            let mut s = comp.create_stream("/__substg1.0_1000001E").unwrap();
            std::io::Write::write_all(&mut s, b"   \r\n").unwrap();
            let mut h = comp.create_stream("/__substg1.0_10130102").unwrap();
            std::io::Write::write_all(&mut h, b"<p>hello from html</p>").unwrap();
        }
        let bytes = cursor.into_inner();
        let units = super::super::expand(Path::new("m.msg"), None, &bytes);
        assert!(units.iter().any(|u| matches!(
            u,
            veripii_core::ScanUnit::Text { content, .. }
                if String::from_utf8_lossy(content).contains("hello from html")
        )));
    }
}
