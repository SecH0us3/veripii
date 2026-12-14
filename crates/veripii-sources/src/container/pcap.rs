//! Pure-Rust, zero-dependency `.pcap` and `.pcapng` packet capture reader.
//!
//! Extracts printable UTF-8/ASCII text payloads (HTTP headers, JSON, form
//! bodies, query strings) from captured packets without writing anything to
//! disk. All bounds are checked against packet headers and container limits.

use std::path::Path;

use zeroize::Zeroizing;

use super::{CHUNK_BYTES, Walker, join};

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

    let mut out = Zeroizing::new(Vec::<u8>::new());
    let mut chunk_idx = 0usize;
    let mut packets_read = 0usize;
    let mut had_corrupt = false;

    match kind {
        PcapKind::ClassicLe | PcapKind::ClassicBe => {
            if bytes.len() < 24 {
                walker.skip(path, "corrupt");
                return;
            }
            let le = kind == PcapKind::ClassicLe;
            let mut pos = 24usize;
            while pos < bytes.len() && packets_read < MAX_PCAP_PACKETS {
                let Some(hdr) = bytes.get(pos..pos + 16) else {
                    had_corrupt = true;
                    break;
                };
                let incl_len = read_u32(&hdr[8..12], le) as usize;
                let Some(data_start) = pos.checked_add(16) else {
                    had_corrupt = true;
                    break;
                };
                let Some(data_end) = data_start.checked_add(incl_len) else {
                    had_corrupt = true;
                    break;
                };
                let Some(pkt) = bytes.get(data_start..data_end) else {
                    had_corrupt = true;
                    break;
                };
                extract_text_runs(pkt, &mut out);
                pos = data_end;
                packets_read += 1;
                if out.len() >= CHUNK_BYTES && !flush_chunk(walker, path, &mut out, &mut chunk_idx)
                {
                    return;
                }
            }
        }
        PcapKind::PcapNg => {
            let mut pos = 0usize;
            let mut le = true;
            while pos < bytes.len() && packets_read < MAX_PCAP_PACKETS {
                let Some(hdr) = bytes.get(pos..pos + 8) else {
                    had_corrupt = true;
                    break;
                };
                let raw_type = &hdr[0..4];
                if raw_type == PCAPNG_SHB {
                    let Some(bom) = bytes.get(pos + 8..pos + 12) else {
                        had_corrupt = true;
                        break;
                    };
                    if bom == PCAPNG_BOM_LE {
                        le = true;
                    } else if bom == PCAPNG_BOM_BE {
                        le = false;
                    } else {
                        had_corrupt = true;
                        break;
                    }
                }
                let block_type = read_u32(raw_type, le);
                let block_len = read_u32(&hdr[4..8], le) as usize;
                if block_len < 12 || !block_len.is_multiple_of(4) {
                    had_corrupt = true;
                    break;
                }
                let Some(block_end) = pos.checked_add(block_len) else {
                    had_corrupt = true;
                    break;
                };
                let Some(block) = bytes.get(pos..block_end) else {
                    had_corrupt = true;
                    break;
                };

                match block_type {
                    // Enhanced Packet Block (EPB)
                    0x0000_0006 => {
                        if block.len() >= 32 {
                            let cap_len = read_u32(&block[20..24], le) as usize;
                            if let Some(end) = 28usize.checked_add(cap_len)
                                && end <= block.len() - 4
                            {
                                extract_text_runs(&block[28..end], &mut out);
                                packets_read += 1;
                            }
                        }
                    }
                    // Simple Packet Block (SPB)
                    0x0000_0003 if block.len() >= 16 => {
                        let pkt_end = block.len() - 4;
                        extract_text_runs(&block[12..pkt_end], &mut out);
                        packets_read += 1;
                    }
                    _ => {}
                }

                pos = block_end;
                if out.len() >= CHUNK_BYTES && !flush_chunk(walker, path, &mut out, &mut chunk_idx)
                {
                    return;
                }
            }
        }
    }

    if !out.is_empty() {
        let _ = flush_chunk(walker, path, &mut out, &mut chunk_idx);
    }
    if had_corrupt && packets_read == 0 {
        walker.skip(path, "corrupt");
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

fn flush_chunk(
    walker: &mut Walker,
    path: &Path,
    out: &mut Zeroizing<Vec<u8>>,
    chunk_idx: &mut usize,
) -> bool {
    if out.is_empty() {
        return true;
    }
    if let Err(reason) = walker.charge(out.len()) {
        walker.skip(path, reason);
        out.clear();
        return false;
    }
    let name = if *chunk_idx == 0 {
        "packets".to_string()
    } else {
        format!("packets-{}", *chunk_idx + 1)
    };
    *chunk_idx += 1;
    let addr = join(path, &name);
    let text = String::from_utf8_lossy(out).into_owned();
    out.clear();
    walker.rows(addr, text, None, 1);
    true
}

/// Extracts printable text lines (HTTP requests, JSON bodies, form payloads)
/// from a raw packet frame, preserving line breaks inside multi-line HTTP/JSON.
fn extract_text_runs(pkt: &[u8], out: &mut Vec<u8>) {
    let mut run_start: Option<usize> = None;
    for (idx, &b) in pkt.iter().enumerate() {
        let ok = (0x20..=0x7E).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r';
        if ok {
            if run_start.is_none() {
                run_start = Some(idx);
            }
        } else if let Some(start) = run_start.take() {
            emit_run(&pkt[start..idx], out);
        }
    }
    if let Some(start) = run_start {
        emit_run(&pkt[start..], out);
    }
}

fn emit_run(run: &[u8], out: &mut Vec<u8>) {
    for raw_line in run.split(|&b| b == b'\n' || b == b'\r') {
        let trimmed = raw_line.trim_ascii();
        if trimmed.len() >= MIN_TEXT_RUN {
            out.extend_from_slice(trimmed);
            out.push(b'\n');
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
}
