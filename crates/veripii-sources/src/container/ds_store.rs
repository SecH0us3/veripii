//! Pure-Rust, zero-dependency macOS `.DS_Store` (`\x00\x00\x00\x01Bud1`) reader.
//!
//! `.DS_Store` files retain UTF-16BE filenames of files in a directory—including
//! files that were already deleted—so scanning them surfaces PII leaked in
//! historical filenames without writing anything to disk.

use std::collections::HashSet;
use std::path::Path;

use sha2::{Digest, Sha256};
use veripii_core::normalize_component_for_scan;
use zeroize::Zeroizing;

use super::{Reason, Walker, join};

/// Alignment header (`0x00000001`) followed by `Bud1` magic.
pub(super) const MAGIC: &[u8] = b"\x00\x00\x00\x01Bud1";

/// Maximum B-tree nodes visited to prevent cyclic/crafted file DoS.
const MAX_BTREE_NODES: usize = 16_384;
/// Maximum filenames emitted from a single `.DS_Store`.
const MAX_FILENAMES: usize = 100_000;

/// Returns `true` when `head` begins with a macOS `.DS_Store` magic header.
pub(super) fn is_ds_store(head: &[u8]) -> bool {
    head.starts_with(MAGIC)
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8]) {
    if !is_ds_store(bytes) || bytes.len() < 36 {
        walker.skip(path, "corrupt");
        return;
    }

    let mut names = Names::default();
    // Try the buddy allocator and its B-tree first; a damaged file may still
    // give names to a plain search.
    let problem = parse_buddy_btree(bytes, &mut names);
    if problem == Some("corrupt") && names.list.is_empty() {
        scan_utf16_records(bytes, &mut names);
    }

    if !names.list.is_empty() || !names.comments.is_empty() {
        let mut out = Zeroizing::new(Vec::<u8>::new());
        for name in &names.list {
            out.extend_from_slice(&normalize_component_for_scan(name));
            out.push(b'\n');
        }
        for comment in &names.comments {
            out.extend_from_slice(comment.as_bytes());
            out.push(b'\n');
        }
        match walker.charge(out.len()) {
            Ok(()) => {
                let text = String::from_utf8_lossy(&out).into_owned();
                walker.rows(join(path, "entries"), text, None, 1);
            }
            Err(reason) => return walker.skip(path, reason),
        }
    }
    if let Some(reason) = problem {
        walker.note_skipped(path, reason);
    }
}

/// Distinct filenames in the order found. Only their hashes are kept besides
/// the zeroized names.
#[derive(Default)]
struct Names {
    list: Vec<Zeroizing<String>>,
    /// Finder comments: prose, so scanned as written and not as file names.
    comments: Vec<Zeroizing<String>>,
    seen: HashSet<[u8; 32]>,
}

impl Names {
    fn add(&mut self, name: &str) {
        if !name.is_empty() && self.seen.insert(Sha256::digest(name.as_bytes()).into()) {
            self.list.push(Zeroizing::new(name.to_string()));
        }
    }
}

fn read_be_u32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Parses the buddy allocator root block and traverses the `DSDB` B-tree.
/// Returns why part of the tree was left unread.
fn parse_buddy_btree(bytes: &[u8], names: &mut Names) -> Option<Reason> {
    // All allocator offsets are relative to byte 4 (immediately after the 4-byte alignment header).
    let base = match bytes.get(4..) {
        Some(b) => b,
        None => return Some("corrupt"),
    };
    let Some(root_off) = read_be_u32(base, 4).map(|v| v as usize) else {
        return Some("corrupt");
    };
    let Some(root_size) = read_be_u32(base, 8).map(|v| v as usize) else {
        return Some("corrupt");
    };
    let Some(root_end) = root_off.checked_add(root_size) else {
        return Some("corrupt");
    };
    let Some(root) = base.get(root_off..root_end) else {
        return Some("corrupt");
    };

    // Root block: u32 block_count, u32 unknown, then `block_count` u32 block addresses
    // padded to a multiple of 256 entries, then directory entries.
    let Some(block_count) = read_be_u32(root, 0).map(|v| v as usize) else {
        return Some("corrupt");
    };
    if block_count == 0 || block_count > 65_536 {
        return Some("corrupt");
    }
    let padded_count = block_count.div_ceil(256) * 256;
    let Some(dir_off) = 8usize.checked_add(padded_count.saturating_mul(4)) else {
        return Some("corrupt");
    };
    let Some(dir_count) = read_be_u32(root, dir_off).map(|v| v as usize) else {
        return Some("corrupt");
    };

    let mut pos = dir_off + 4;
    let mut dsdb_block: Option<usize> = None;
    for _ in 0..dir_count.min(256) {
        let Some(&name_len) = root.get(pos) else {
            return Some("corrupt");
        };
        pos += 1;
        let Some(name_end) = pos.checked_add(usize::from(name_len)) else {
            return Some("corrupt");
        };
        let Some(entry_name) = root.get(pos..name_end) else {
            return Some("corrupt");
        };
        pos = name_end;
        let Some(block_id) = read_be_u32(root, pos).map(|v| v as usize) else {
            return Some("corrupt");
        };
        pos += 4;
        if entry_name == b"DSDB" {
            dsdb_block = Some(block_id);
            break;
        }
    }

    let Some(dsdb_id) = dsdb_block else {
        return Some("corrupt");
    };
    let Some(dsdb_slice) = get_buddy_block(base, root, block_count, dsdb_id) else {
        return Some("corrupt");
    };
    let Some(btree_root_id) = read_be_u32(dsdb_slice, 0).map(|v| v as usize) else {
        return Some("corrupt");
    };

    // A block is read once: ids that alias an address would otherwise make a
    // small file be parsed thousands of times.
    let mut stack = Vec::new();
    let mut queued = HashSet::new();
    let mut records = 0usize;
    let mut problem = None;
    let push = |id: usize, stack: &mut Vec<usize>, queued: &mut HashSet<u32>| {
        if id >= block_count {
            return Some("corrupt");
        }
        let Some(address) = read_be_u32(root, 8 + id * 4) else {
            return Some("corrupt");
        };
        if queued.len() == MAX_BTREE_NODES {
            return Some("limit_entries");
        }
        if queued.insert(address) {
            stack.push(id);
        }
        None
    };
    problem = push(btree_root_id, &mut stack, &mut queued).or(problem);

    while let Some(node_id) = stack.pop() {
        let Some(node) = get_buddy_block(base, root, block_count, node_id) else {
            problem = Some("corrupt");
            continue;
        };
        // A leaf has 0 here; an internal node has the id of its rightmost child.
        let (Some(rightmost), Some(count)) = (read_be_u32(node, 0), read_be_u32(node, 4)) else {
            problem = Some("corrupt");
            continue;
        };
        if rightmost != 0 {
            problem = push(rightmost as usize, &mut stack, &mut queued).or(problem);
        }
        let mut pos = 8usize;
        for _ in 0..count {
            if records == MAX_FILENAMES {
                return Some("limit_entries");
            }
            records += 1;
            if rightmost != 0 {
                let Some(child) = read_be_u32(node, pos) else {
                    problem = Some("corrupt");
                    break;
                };
                pos += 4;
                problem = push(child as usize, &mut stack, &mut queued).or(problem);
            }
            if !parse_record(node, &mut pos, names) {
                problem = Some("corrupt");
                break;
            }
        }
    }

    problem
}

fn get_buddy_block<'a>(
    base: &'a [u8],
    root: &[u8],
    block_count: usize,
    block_id: usize,
) -> Option<&'a [u8]> {
    if block_id >= block_count {
        return None;
    }
    let addr = read_be_u32(root, 8 + block_id * 4)?;
    let size_exp = addr & 0x1F;
    if !(5..=28).contains(&size_exp) {
        return None;
    }
    let off = (addr & !0x1F) as usize;
    let len = 1usize << size_exp;
    let end = off.checked_add(len)?;
    base.get(off..end)
}

/// UTF-16BE text on one line.
fn decode_utf16be(bytes: &[u8]) -> Option<Zeroizing<String>> {
    let units = Zeroizing::new(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect::<Vec<u16>>(),
    );
    let decoded = Zeroizing::new(String::from_utf16(&units).ok()?);
    Some(Zeroizing::new(decoded.replace(['\r', '\n', '\0'], " ")))
}

fn add_utf16(bytes: &[u8], names: &mut Names) {
    if let Some(decoded) = decode_utf16be(bytes) {
        names.add(&decoded);
    }
}

fn parse_record(node: &[u8], pos: &mut usize, names: &mut Names) -> bool {
    let Some(char_len) = read_be_u32(node, *pos).map(|v| v as usize) else {
        return false;
    };
    *pos += 4;
    if char_len == 0 || char_len > 4096 {
        return false;
    }
    let byte_len = char_len * 2;
    let Some(str_end) = pos.checked_add(byte_len) else {
        return false;
    };
    let Some(utf16_bytes) = node.get(*pos..str_end) else {
        return false;
    };
    *pos = str_end;

    add_utf16(utf16_bytes, names);

    // 4-byte structure ID, 4-byte data type, value
    let Some(id) = node.get(*pos..*pos + 4) else {
        return false;
    };
    let id = [id[0], id[1], id[2], id[3]];
    let Some(dtype) = node.get(*pos + 4..*pos + 8) else {
        return false;
    };
    *pos += 8;
    match dtype {
        b"long" | b"shor" => {
            *pos = match pos.checked_add(4) {
                Some(p) if p <= node.len() => p,
                _ => return false,
            };
        }
        b"bool" => {
            *pos = match pos.checked_add(1) {
                Some(p) if p <= node.len() => p,
                _ => return false,
            };
        }
        b"dutc" | b"comp" => {
            *pos = match pos.checked_add(8) {
                Some(p) if p <= node.len() => p,
                _ => return false,
            };
        }
        b"blob" => {
            let Some(blen) = read_be_u32(node, *pos).map(|v| v as usize) else {
                return false;
            };
            *pos = match pos.checked_add(4).and_then(|p| p.checked_add(blen)) {
                Some(p) if p <= node.len() => p,
                _ => return false,
            };
        }
        b"ustr" => {
            let Some(ulen) = read_be_u32(node, *pos).map(|v| v as usize) else {
                return false;
            };
            let Some(value) = ulen
                .checked_mul(2)
                .and_then(|len| node.get(*pos + 4..(*pos + 4).checked_add(len)?))
            else {
                return false;
            };
            match &id {
                b"cmmt" => {
                    if let Some(comment) = decode_utf16be(value) {
                        names.comments.push(comment);
                    }
                }
                b"ptbN" => add_utf16(value, names),
                // The folder a trashed file came from.
                b"ptbL" => {
                    if let Some(path) = decode_utf16be(value) {
                        path.split('/').for_each(|part| names.add(part));
                    }
                }
                _ => {}
            }
            *pos += 4 + value.len();
        }
        b"type" => {
            *pos = match pos.checked_add(4) {
                Some(p) if p <= node.len() => p,
                _ => return false,
            };
        }
        _ => return false,
    }
    true
}

/// Fallback scanner for truncated `.DS_Store` files: locates length-prefixed
/// UTF-16BE filenames immediately preceding known `.DS_Store` FourCC record types.
fn scan_utf16_records(bytes: &[u8], names: &mut Names) {
    const RECORD_TYPES: &[&[u8; 4]] = &[
        b"Iloc", b"bwsp", b"lsvp", b"lsvP", b"cmmt", b"icvl", b"vSrn", b"fwi0", b"BKGD", b"dilc",
        b"logS", b"lg1S", b"modD", b"moDD", b"phyS", b"ph1S",
    ];
    let mut i = 36usize;
    while i + 12 < bytes.len() && names.list.len() < MAX_FILENAMES {
        let len = u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) as usize;
        if (3..=255).contains(&len)
            && let Some(end) = (i + 4).checked_add(len * 2)
            && end + 4 <= bytes.len()
        {
            let fourcc = &bytes[end..end + 4];
            if RECORD_TYPES.iter().any(|t| *t == fourcc) {
                let units: Zeroizing<Vec<u16>> = Zeroizing::new(
                    bytes[i + 4..end]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect(),
                );
                if let Ok(decoded) = String::from_utf16(&units)
                    && decoded.chars().all(|c| !c.is_control())
                {
                    names.add(&Zeroizing::new(decoded));
                    i = end + 4;
                    continue;
                }
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid `.DS_Store` binary with a buddy allocator and leaf B-tree node.
    fn make_ds_store(filenames: &[&str]) -> Vec<u8> {
        // Layout relative to base (file offset 4):
        // 0x0000..0x0020: allocator header (32 bytes)
        // 0x0020..0x0040: block 0 (DSDB header, 32 bytes, exp=5)
        // 0x0040..0x0440: block 1 (B-tree leaf node, 1024 bytes, exp=10)
        // 0x0800..0x0C80: root block (1152 bytes)
        let mut base = vec![0u8; 0x0D00];
        base[0..4].copy_from_slice(b"Bud1");
        base[4..8].copy_from_slice(&0x0800u32.to_be_bytes()); // root_off
        base[8..12].copy_from_slice(&0x0480u32.to_be_bytes()); // root_size
        base[12..16].copy_from_slice(&0x0800u32.to_be_bytes()); // root_off copy

        // Block 0 (DSDB): root node id = 1
        base[0x0020..0x0024].copy_from_slice(&1u32.to_be_bytes());

        // Block 1 (B-tree leaf node): p_flag=0, rec_count=filenames.len()
        let mut npos = 0x0040usize;
        base[npos..npos + 4].copy_from_slice(&0u32.to_be_bytes());
        npos += 4;
        base[npos..npos + 4].copy_from_slice(&(filenames.len() as u32).to_be_bytes());
        npos += 4;
        for name in filenames {
            let units: Vec<u16> = name.encode_utf16().collect();
            base[npos..npos + 4].copy_from_slice(&(units.len() as u32).to_be_bytes());
            npos += 4;
            for u in units {
                base[npos..npos + 2].copy_from_slice(&u.to_be_bytes());
                npos += 2;
            }
            base[npos..npos + 4].copy_from_slice(b"Iloc");
            npos += 4;
            base[npos..npos + 4].copy_from_slice(b"long");
            npos += 4;
            base[npos..npos + 4].copy_from_slice(&0u32.to_be_bytes());
            npos += 4;
        }

        // Root block at 0x0800
        let r = 0x0800usize;
        base[r..r + 4].copy_from_slice(&2u32.to_be_bytes()); // block_count = 2
        // block 0: off=0x20, exp=5
        base[r + 8..r + 12].copy_from_slice(&(0x0020u32 | 5).to_be_bytes());
        // block 1: off=0x40, exp=10
        base[r + 12..r + 16].copy_from_slice(&(0x0040u32 | 10).to_be_bytes());
        // directory at r + 8 + 256*4 = r + 1032
        let d = r + 8 + 256 * 4;
        base[d..d + 4].copy_from_slice(&1u32.to_be_bytes()); // dir_count = 1
        base[d + 4] = 4; // len("DSDB")
        base[d + 5..d + 9].copy_from_slice(b"DSDB");
        base[d + 9..d + 13].copy_from_slice(&0u32.to_be_bytes()); // block_id = 0

        let mut file = vec![0x00, 0x00, 0x00, 0x01];
        file.extend_from_slice(&base);
        file
    }

    #[test]
    fn extracts_filenames_from_ds_store_btree() {
        let ds = make_ds_store(&[
            "passport_ivan_petrov.pdf",
            "alice@nordic-corp.io_statement.xlsx",
        ]);
        assert!(is_ds_store(&ds));
        let units = crate::container::expand(Path::new(".DS_Store"), None, &ds);
        let text: String = units
            .iter()
            .filter_map(|u| match u {
                veripii_core::ScanUnit::Text { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .collect();
        assert!(text.contains("passport ivan petrov.pdf"));
        assert!(text.contains("alice@nordic-corp.io statement"));
    }

    fn read_back(ds: &[u8]) -> (String, Vec<String>) {
        let mut text = String::new();
        let mut skipped = Vec::new();
        for unit in crate::container::expand(Path::new(".DS_Store"), None, ds) {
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

    /// Turns the leaf of `make_ds_store` into an internal node whose rightmost
    /// child is a second leaf.
    #[test]
    fn reads_the_rightmost_child_of_an_internal_node() {
        let mut ds = make_ds_store(&["in_the_root.txt"]);
        let base = 4;
        // Four blocks: DSDB, the root node, the leaf added below, an empty leaf.
        let root_block = base + 0x0800;
        ds[root_block..root_block + 4].copy_from_slice(&4u32.to_be_bytes());
        ds[root_block + 20..root_block + 24].copy_from_slice(&(0x0500u32 | 5).to_be_bytes());
        ds[root_block + 16..root_block + 20].copy_from_slice(&(0x0600u32 | 9).to_be_bytes());
        // The root node: rightmost child 2, and its record moved after a child id.
        let node = base + 0x0040;
        let record = ds[node + 8..node + 8 + 46].to_vec();
        ds[node..node + 4].copy_from_slice(&2u32.to_be_bytes());
        ds[node + 8..node + 12].copy_from_slice(&3u32.to_be_bytes());
        ds[node + 12..node + 12 + record.len()].copy_from_slice(&record);
        let leaf = base + 0x0600;
        let other = make_ds_store(&["in_the_right_child.txt"]);
        ds[leaf..leaf + 128].copy_from_slice(&other[node..node + 128]);

        let (text, skipped) = read_back(&ds);
        assert!(text.contains("in the root.txt"), "{text}");
        assert!(text.contains("in the right child.txt"), "{text}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn a_damaged_tree_is_reported_as_skipped() {
        let mut ds = make_ds_store(&["kept.txt"]);
        // Claim one record more than the node holds.
        ds[4 + 0x0044..4 + 0x0048].copy_from_slice(&2u32.to_be_bytes());
        let (text, skipped) = read_back(&ds);
        assert_eq!(text, "kept.txt\n");
        assert_eq!(skipped, ["corrupt"]);
    }

    #[test]
    fn a_finder_comment_stays_as_written() {
        let utf16 =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_be_bytes).collect() };
        let comment = "born 04/12/1981 a_b";
        let mut node = 1u32.to_be_bytes().to_vec();
        node.extend_from_slice(&utf16("f"));
        node.extend_from_slice(b"cmmtustr");
        node.extend_from_slice(&(comment.len() as u32).to_be_bytes());
        node.extend_from_slice(&utf16(comment));

        let mut names = Names::default();
        assert!(parse_record(&node, &mut 0, &mut names));
        assert_eq!(names.comments[0].as_str(), comment);
    }
}
