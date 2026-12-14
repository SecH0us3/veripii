//! Pure-Rust, zero-dependency `.pcap` and `.pcapng` packet capture reader.
//!
//! Extracts printable UTF-8/ASCII text payloads (HTTP headers, JSON, form
//! bodies, query strings) from captured packets without writing anything to
//! disk. All bounds are checked against packet headers and container limits.

use std::path::Path;

use zeroize::Zeroizing;

use super::{CHUNK_BYTES, Reason, Walker, join};

const PCAP_LE_USEC: [u8; 4] = [0xD4, 0xC3, 0xB2, 0xA1];
const PCAP_BE_USEC: [u8; 4] = [0xA1, 0xB2, 0xC3, 0xD4];
const PCAP_LE_NSEC: [u8; 4] = [0x4D, 0x3C, 0xB2, 0xA1];
const PCAP_BE_NSEC: [u8; 4] = [0xA1, 0xB2, 0x3C, 0x4D];
const PCAPNG_SHB: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];
const PCAPNG_BOM_LE: [u8; 4] = [0x4D, 0x3C, 0x2B, 0x1A];
const PCAPNG_BOM_BE: [u8; 4] = [0x1A, 0x2B, 0x3C, 0x4D];

const MAX_PCAP_PACKETS: usize = 500_000;
const MIN_TEXT_RUN: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PcapKind {
    ClassicLe,
    ClassicBe,
    PcapNg,
}

fn detect_kind(head: &[u8]) -> Option<PcapKind> {
    if head.len() < 12 {
        return None;
    }
    let m: [u8; 4] = [head[0], head[1], head[2], head[3]];
    if m == PCAP_LE_USEC || m == PCAP_LE_NSEC {
        Some(PcapKind::ClassicLe)
    } else if m == PCAP_BE_USEC || m == PCAP_BE_NSEC {
        Some(PcapKind::ClassicBe)
    } else if m == PCAPNG_SHB && (head[8..12] == PCAPNG_BOM_LE || head[8..12] == PCAPNG_BOM_BE) {
        Some(PcapKind::PcapNg)
    } else {
        None
    }
}

/// Returns `true` when `head` begins with a valid PCAP or PCAPNG header.
pub(super) fn is_pcap(head: &[u8]) -> bool {
    detect_kind(head).is_some()
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8]) {
    let Some(kind) = detect_kind(bytes) else {
        walker.skip(path, "corrupt");
        return;
    };
    let mut capture = Capture {
        walker,
        path,
        out: Zeroizing::new(Vec::new()),
        chunks: 0,
        packets: 0,
        links: Vec::new(),
        compressed: false,
    };
    let problem = match kind {
        PcapKind::ClassicLe => capture.classic(bytes, true),
        PcapKind::ClassicBe => capture.classic(bytes, false),
        PcapKind::PcapNg => capture.blocks(bytes),
    };
    let flushed = capture.flush();
    // The shared budget running out matters more than what stopped the parser.
    let mut problem = match (problem, flushed) {
        (_, Err("limit_size")) => Some("limit_size"),
        (parsed, flushed) => parsed.and(flushed).err(),
    };
    if problem.is_none() && capture.compressed {
        problem = Some("unsupported");
    }
    // Packets that held no text at all were not inspected.
    if problem.is_none() && capture.packets > 0 && capture.chunks == 0 {
        problem = Some("binary");
    }
    match problem {
        // The budget shared with the rest of the scan.
        Some("limit_size") => capture.walker.skip(path, "limit_size"),
        Some(reason) => capture.walker.note_skipped(path, reason),
        None => {}
    }
}

struct Capture<'a> {
    walker: &'a mut Walker,
    path: &'a Path,
    out: Zeroizing<Vec<u8>>,
    chunks: usize,
    packets: usize,
    /// Link type of each interface, in order.
    links: Vec<u16>,
    /// An HTTP body in an encoding that is not undone here was seen.
    compressed: bool,
}

impl Capture<'_> {
    fn packet(&mut self, data: &[u8], interface: usize) -> Result<(), Reason> {
        if self.packets == MAX_PCAP_PACKETS {
            return Err("limit_entries");
        }
        self.packets += 1;
        // Header bytes that happen to be printable must not stick to the text.
        let link = self.links.get(interface).copied();
        let data = link.and_then(|link| payload_of(data, link)).unwrap_or(data);
        self.compressed |= has_encoded_body(data);
        extract_text_runs(data, &mut self.out);
        if self.out.len() >= CHUNK_BYTES {
            self.flush()?;
        }
        Ok(())
    }

    fn classic(&mut self, bytes: &[u8], le: bool) -> Result<(), Reason> {
        if bytes.len() < 24 {
            return Err("corrupt");
        }
        let link = read_u32(&bytes[20..24], le) & 0xFFFF;
        self.links = vec![u16::try_from(link).unwrap_or(0)];
        let mut pos = 24usize;
        while pos < bytes.len() {
            let header = bytes.get(pos..pos + 16).ok_or("corrupt")?;
            let start = pos + 16;
            let end = start
                .checked_add(read_u32(&header[8..12], le) as usize)
                .ok_or("corrupt")?;
            self.packet(bytes.get(start..end).ok_or("corrupt")?, 0)?;
            pos = end;
        }
        Ok(())
    }

    fn blocks(&mut self, bytes: &[u8]) -> Result<(), Reason> {
        let mut pos = 0usize;
        let mut le = true;
        let mut unreadable = false;
        while pos < bytes.len() {
            let header = bytes.get(pos..pos + 8).ok_or("corrupt")?;
            if header[0..4] == PCAPNG_SHB {
                le = match bytes.get(pos + 8..pos + 12) {
                    Some(bom) if bom == PCAPNG_BOM_LE => true,
                    Some(bom) if bom == PCAPNG_BOM_BE => false,
                    _ => return Err("corrupt"),
                };
                // Interfaces are numbered within a section.
                self.links.clear();
            }
            let block_len = read_u32(&header[4..8], le) as usize;
            if block_len < 12 || !block_len.is_multiple_of(4) {
                return Err("corrupt");
            }
            let end = pos.checked_add(block_len).ok_or("corrupt")?;
            let block = bytes.get(pos..end).ok_or("corrupt")?;
            let body = &block[..block.len() - 4];
            match read_u32(&header[0..4], le) {
                // Interface Description Block
                0x0000_0001 => {
                    let link = body.get(8..10).map_or(0, |b| {
                        let b = [b[0], b[1]];
                        if le {
                            u16::from_le_bytes(b)
                        } else {
                            u16::from_be_bytes(b)
                        }
                    });
                    // Enough for any real capture; later ones use the whole frame.
                    if self.links.len() < 1024 {
                        self.links.push(link);
                    }
                }
                // Enhanced Packet Block, and the obsolete Packet Block it replaced
                0x0000_0006 | 0x0000_0002 => {
                    let data = body.get(20..24).and_then(|len| {
                        28usize
                            .checked_add(read_u32(len, le) as usize)
                            .and_then(|end| body.get(28..end))
                    });
                    match data {
                        Some(data) => {
                            // The interface number: 32 bits in the enhanced
                            // block, 16 in the obsolete one.
                            let id = if read_u32(&header[0..4], le) == 6 {
                                body.get(8..12).map_or(0, |b| read_u32(b, le) as usize)
                            } else {
                                body.get(8..10).map_or(0, |b| {
                                    let b = [b[0], b[1]];
                                    usize::from(if le {
                                        u16::from_le_bytes(b)
                                    } else {
                                        u16::from_be_bytes(b)
                                    })
                                })
                            };
                            self.packet(data, id)?;
                        }
                        None => unreadable = true,
                    }
                }
                // Simple Packet Block
                0x0000_0003 => match body.get(12..) {
                    Some(data) => self.packet(data, 0)?,
                    None => unreadable = true,
                },
                _ => {}
            }
            pos = end;
        }
        if unreadable {
            return Err("corrupt");
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Reason> {
        if self.out.is_empty() {
            return Ok(());
        }
        if let Err(reason) = self.walker.charge(self.out.len()) {
            self.out.clear();
            return Err(reason);
        }
        self.chunks += 1;
        let name = if self.chunks == 1 {
            "packets".to_string()
        } else {
            format!("packets-{}", self.chunks)
        };
        let text = String::from_utf8_lossy(&self.out).into_owned();
        self.out.clear();
        self.walker.rows(join(self.path, &name), text, None, 1);
        Ok(())
    }
}

fn read_u32(b: &[u8], le: bool) -> u32 {
    let arr = [b[0], b[1], b[2], b[3]];
    if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}

/// Whether a payload has an HTTP header naming a compressed body.
fn has_encoded_body(payload: &[u8]) -> bool {
    const HEADER: &[u8] = b"content-encoding:";
    payload.split(|&b| b == b'\n').any(|line| {
        line.get(..HEADER.len())
            .is_some_and(|name| name.eq_ignore_ascii_case(HEADER))
            && !line[HEADER.len()..]
                .trim_ascii()
                .eq_ignore_ascii_case(b"identity")
    })
}

/// The TCP or UDP payload of a frame, for the usual link types.
fn payload_of(frame: &[u8], link: u16) -> Option<&[u8]> {
    let be16 = |at: usize| Some(u16::from_be_bytes([*frame.get(at)?, *frame.get(at + 1)?]));
    let ip = match link {
        // Null/loopback
        0 => 4,
        // Ethernet, with VLAN tags
        1 => {
            let mut at = 12;
            while matches!(be16(at)?, 0x8100 | 0x88A8) {
                at += 4;
            }
            matches!(be16(at)?, 0x0800 | 0x86DD).then_some(at + 2)?
        }
        // Raw IP
        12 | 101 => 0,
        // Linux cooked, version 1 and 2
        113 => 16,
        276 => 20,
        _ => return None,
    };
    let (protocol, transport) = match *frame.get(ip)? >> 4 {
        4 => {
            let header = usize::from(*frame.get(ip)? & 0x0F) * 4;
            // Later fragments have no transport header.
            if header < 20 || be16(ip + 6)? & 0x1FFF != 0 {
                return None;
            }
            (*frame.get(ip + 9)?, ip + header)
        }
        6 => (*frame.get(ip + 6)?, ip + 40),
        _ => return None,
    };
    let data = match protocol {
        6 => {
            let header = usize::from(*frame.get(transport + 12)? >> 4) * 4;
            (header >= 20).then_some(transport + header)?
        }
        17 => transport + 8,
        _ => return None,
    };
    frame.get(data..)
}

/// Extracts text lines (HTTP requests, JSON bodies, form payloads) from a raw
/// packet frame. A run ends at a control character or at a byte that is not
/// valid UTF-8, so text in any language stays in one piece.
fn extract_text_runs(pkt: &[u8], out: &mut Vec<u8>) {
    for chunk in pkt.utf8_chunks() {
        for line in chunk.valid().split(|c: char| c.is_control() && c != '\t') {
            let trimmed = line.trim_ascii();
            if trimmed.len() >= MIN_TEXT_RUN {
                out.extend_from_slice(trimmed.as_bytes());
                out.push(b'\n');
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_classic_pcap(payloads: &[&[u8]]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&PCAP_LE_USEC);
        buf.extend_from_slice(&2u16.to_le_bytes()); // major
        buf.extend_from_slice(&4u16.to_le_bytes()); // minor
        buf.extend_from_slice(&[0u8; 8]); // thiszone, sigfigs
        buf.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        buf.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
        for pkt in payloads {
            buf.extend_from_slice(&0u32.to_le_bytes()); // ts_sec
            buf.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
            buf.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            buf.extend_from_slice(pkt);
        }
        buf
    }

    fn make_pcapng(payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        // Section Header Block (28 bytes)
        buf.extend_from_slice(&PCAPNG_SHB);
        buf.extend_from_slice(&28u32.to_le_bytes());
        buf.extend_from_slice(&PCAPNG_BOM_LE);
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(-1i64).to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes());

        // Enhanced Packet Block
        let padded = (payload.len() + 3) & !3;
        let block_len = (32 + padded) as u32;
        buf.extend_from_slice(&6u32.to_le_bytes()); // EPB
        buf.extend_from_slice(&block_len.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // interface id
        buf.extend_from_slice(&0u32.to_le_bytes()); // ts high
        buf.extend_from_slice(&0u32.to_le_bytes()); // ts low
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // cap len
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // orig len
        buf.extend_from_slice(payload);
        buf.resize(buf.len() + (padded - payload.len()), 0);
        buf.extend_from_slice(&block_len.to_le_bytes());
        buf
    }

    #[test]
    fn extracts_http_payload_from_classic_pcap() {
        let mut frame = vec![0x00, 0x11, 0x22, 0x33, 0x00, 0x00];
        frame.extend_from_slice(
            b"GET /users?email=alice@nordic-corp.io HTTP/1.1\r\nHost: api.local\r\n",
        );
        let pcap = make_classic_pcap(&[&frame]);
        assert!(is_pcap(&pcap));
        let units = crate::container::expand(Path::new("trace.pcap"), None, &pcap);
        let text: String = units
            .iter()
            .filter_map(|u| match u {
                veripii_core::ScanUnit::Text { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .collect();
        assert!(text.contains("GET /users?email=alice@nordic-corp.io HTTP/1.1"));
    }

    #[test]
    fn extracts_payload_from_pcapng() {
        let ng = make_pcapng(b"\x00\x00POST /api HTTP/1.1\r\nX-User: bob@nordic-corp.io\r\n");
        assert!(is_pcap(&ng));
        let units = crate::container::expand(Path::new("trace.pcapng"), None, &ng);
        let text: String = units
            .iter()
            .filter_map(|u| match u {
                veripii_core::ScanUnit::Text { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .collect();
        assert!(text.contains("X-User: bob@nordic-corp.io"));
    }

    fn read_back(pcap: &[u8]) -> (String, Vec<String>) {
        let mut text = String::new();
        let mut skipped = Vec::new();
        for unit in crate::container::expand(Path::new("trace.pcap"), None, pcap) {
            match &unit {
                veripii_core::ScanUnit::Text { content, .. } => {
                    text.push_str(&String::from_utf8_lossy(content));
                }
                veripii_core::ScanUnit::Skipped { reason, .. } => skipped.push(reason.clone()),
                _ => {}
            }
        }
        (text, skipped)
    }

    #[test]
    fn keeps_non_ascii_text_in_one_piece() {
        let payload = "\u{0}\u{0}ИНН получателя: j\u{fc}rgen".as_bytes();
        let (text, skipped) = read_back(&make_classic_pcap(&[payload]));
        assert_eq!(text, "ИНН получателя: j\u{fc}rgen\n");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn a_cut_or_textless_capture_is_reported_as_skipped() {
        let mut cut = make_classic_pcap(&[b"hello from one packet", b"the second packet"]);
        cut.truncate(cut.len() - 3);
        let (text, skipped) = read_back(&cut);
        assert_eq!(text, "hello from one packet\n");
        assert_eq!(skipped, ["corrupt"]);

        assert_eq!(read_back(&make_classic_pcap(&[&[0u8; 40]])).1, ["binary"]);
        assert!(read_back(&make_classic_pcap(&[])).1.is_empty());
    }

    #[test]
    fn printable_header_bytes_do_not_stick_to_the_payload() {
        let mut frame = vec![0; 12];
        frame.extend_from_slice(&[0x08, 0x00]);
        frame.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0]);
        frame.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        // TCP, data offset 32 bytes, options ending in a printable byte.
        frame.extend_from_slice(&[0, 80, 0, 80, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x18]);
        frame.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        frame.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, b'A', b'A', b'A', b'A']);
        frame.extend_from_slice(b"first line of payload");

        let (text, skipped) = read_back(&make_classic_pcap(&[&frame]));
        assert_eq!(text, "first line of payload\n");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn a_compressed_http_body_is_reported() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08\x00";
        let (text, skipped) = read_back(&make_classic_pcap(&[response]));
        assert!(text.contains("HTTP/1.1 200 OK"), "{text}");
        assert_eq!(skipped, ["unsupported"]);
    }
}
