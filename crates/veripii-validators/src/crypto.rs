use std::collections::HashSet;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use veripii_core::{ValidationContext, ValidationStatus, Validator};
use zeroize::Zeroizing;

const BIP39_ENGLISH_RAW: &str = include_str!("bip39_english.txt");

const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const ONEPASSWORD_ALPHABET: &[u8; 31] = b"23456789ABCDEFGHJKLMNPQRSTVWXYZ";

static BIP39_WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();

fn bip39_words() -> &'static [&'static str] {
    BIP39_WORDS
        .get_or_init(|| {
            BIP39_ENGLISH_RAW
                .lines()
                .filter(|l| !l.is_empty())
                .collect()
        })
        .as_slice()
}

fn bip39_word_index(word: &str) -> Option<u16> {
    let bytes = word.as_bytes();
    if !(3..=8).contains(&bytes.len()) {
        return None;
    }
    let mut buf = [0u8; 8];
    for (dst, &src) in buf.iter_mut().zip(bytes.iter()) {
        if !src.is_ascii_alphabetic() {
            return None;
        }
        *dst = src.to_ascii_lowercase();
    }
    let lower = std::str::from_utf8(&buf[..bytes.len()]).ok()?;
    bip39_words().binary_search(&lower).ok().map(|i| i as u16)
}

fn is_valid_secp256k1_key(key: &[u8]) -> bool {
    key.len() == 32 && key.iter().any(|&b| b != 0) && key < &SECP256K1_N[..]
}

fn base58_decode(input: &str) -> Option<Zeroizing<Vec<u8>>> {
    if input.is_empty() {
        return None;
    }
    let mut leading_zeros = 0usize;
    for b in input.bytes() {
        if b == b'1' {
            leading_zeros += 1;
        } else {
            break;
        }
    }

    let mut bytes: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(input.len()));
    for b in input.bytes() {
        let val = match b {
            b'1'..=b'9' => (b - b'1') as u32,
            b'A'..=b'H' => (b - b'A' + 9) as u32,
            b'J'..=b'N' => (b - b'J' + 17) as u32,
            b'P'..=b'Z' => (b - b'P' + 22) as u32,
            b'a'..=b'k' => (b - b'a' + 33) as u32,
            b'm'..=b'z' => (b - b'm' + 44) as u32,
            _ => return None,
        };
        let mut carry = val;
        for byte in bytes.iter_mut().rev() {
            carry += (*byte as u32) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }

    // Strip any extra leading zeros produced during big-endian base conversion
    // and prepend the exact count of leading '1' zero bytes.
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let mut out = Zeroizing::new(Vec::with_capacity(
        leading_zeros + bytes.len() - first_nonzero,
    ));
    out.resize(leading_zeros, 0);
    out.extend_from_slice(&bytes[first_nonzero..]);
    Some(out)
}

fn base58check_decode(input: &str) -> Option<Zeroizing<Vec<u8>>> {
    let decoded = base58_decode(input)?;
    if decoded.len() < 5 {
        return None;
    }
    let (payload, checksum) = decoded.split_at(decoded.len() - 4);
    let first = Sha256::digest(payload);
    let second = Sha256::digest(first);
    if &second[..4] == checksum {
        Some(Zeroizing::new(payload.to_vec()))
    } else {
        None
    }
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn bech32_decode_raw(input: &str) -> Option<(String, Vec<u8>, u32)> {
    let has_lower = input.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = input.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return None;
    }
    let lower = input.to_ascii_lowercase();
    let sep = lower.rfind('1')?;
    if sep == 0 || sep + 7 > lower.len() {
        return None;
    }
    let hrp = &lower[..sep];
    let data_part = &lower[sep + 1..];
    let mut values = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let idx = BECH32_CHARSET.iter().position(|&c| c == b)? as u8;
        values.push(idx);
    }
    let mut expanded = bech32_hrp_expand(hrp);
    expanded.extend_from_slice(&values);
    let polymod = bech32_polymod(&expanded);
    let payload_len = values.len() - 6;
    values.truncate(payload_len);
    Some((hrp.to_string(), values, polymod))
}

fn convert_bits(
    data: &[u8],
    from_bits: u32,
    to_bits: u32,
    pad: bool,
) -> Option<Zeroizing<Vec<u8>>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to_bits) - 1;
    let max_acc: u32 = (1 << (from_bits + to_bits - 1)) - 1;
    let mut ret = Zeroizing::new(Vec::new());
    for &value in data {
        let v = value as u32;
        if (v >> from_bits) != 0 {
            return None;
        }
        acc = ((acc << from_bits) | v) & max_acc;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return None;
    }
    Some(ret)
}

fn keccak256(input: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const RHO: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PI: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];

    fn keccak_f1600(st: &mut [u64; 25]) {
        for &rc in &RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in (0..25).step_by(5) {
                    st[x + y] ^= d;
                }
            }
            let mut last = st[1];
            for i in 0..24 {
                let j = PI[i];
                let tmp = st[j];
                st[j] = last.rotate_left(RHO[i]);
                last = tmp;
            }
            for y in (0..25).step_by(5) {
                let t = [st[y], st[y + 1], st[y + 2], st[y + 3], st[y + 4]];
                for x in 0..5 {
                    st[y + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
                }
            }
            st[0] ^= rc;
        }
    }

    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut offset = 0usize;
    while offset + RATE <= input.len() {
        for i in 0..(RATE / 8) {
            let w = u64::from_le_bytes(
                input[offset + i * 8..offset + (i + 1) * 8]
                    .try_into()
                    .unwrap(),
            );
            state[i] ^= w;
        }
        keccak_f1600(&mut state);
        offset += RATE;
    }

    let mut block = [0u8; RATE];
    let rem = input.len() - offset;
    block[..rem].copy_from_slice(&input[offset..]);
    block[rem] = 0x01; // Keccak-256 domain separation (not SHA3 0x06)
    block[RATE - 1] |= 0x80;

    for i in 0..(RATE / 8) {
        let w = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        state[i] ^= w;
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn is_known_bip39_test_phrase(words: &[&str]) -> bool {
    let n = words.len();
    // "abandon ... abandon about"
    if words[..n - 1]
        .iter()
        .all(|w| w.eq_ignore_ascii_case("abandon"))
        && words[n - 1].eq_ignore_ascii_case("about")
    {
        return true;
    }
    // "zoo ... zoo wrong"
    if words[..n - 1].iter().all(|w| w.eq_ignore_ascii_case("zoo"))
        && words[n - 1].eq_ignore_ascii_case("wrong")
    {
        return true;
    }
    // Official BIP-39 test vectors
    const LEGAL_WINNER: [&str; 12] = [
        "legal", "winner", "thank", "year", "wave", "sausage", "worth", "useful", "legal",
        "winner", "thank", "yellow",
    ];
    const LETTER_ADVICE: [&str; 12] = [
        "letter", "advice", "cage", "absurd", "amount", "doctor", "acoustic", "avoid", "letter",
        "advice", "cage", "above",
    ];
    const VOID_COME: [&str; 24] = [
        "void", "come", "effort", "suffer", "camp", "survey", "warrior", "heavy", "shoot",
        "primary", "clutch", "crush", "open", "amazing", "screen", "patrol", "group", "space",
        "point", "ten", "exist", "slush", "involve", "unfold",
    ];
    let eq_ci = |expected: &[&str]| {
        words.len() == expected.len()
            && words
                .iter()
                .zip(expected.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    };
    eq_ci(&LEGAL_WINNER) || eq_ci(&LETTER_ADVICE) || eq_ci(&VOID_COME)
}

pub struct Bip39MnemonicValidator;

impl Validator for Bip39MnemonicValidator {
    fn id(&self) -> &'static str {
        "bip39_mnemonic"
    }

    fn is_dictionary_word(&self, word: &str) -> Option<bool> {
        Some(bip39_word_index(word).is_some())
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let words: Vec<&str> = candidate
            .split(|c: char| !c.is_ascii_alphabetic())
            .filter(|w| !w.is_empty())
            .collect();
        if !matches!(words.len(), 12 | 15 | 18 | 21 | 24) {
            return ValidationStatus::Invalid;
        }

        let mut indices = Zeroizing::new(Vec::with_capacity(words.len()));
        for &w in &words {
            let Some(idx) = bip39_word_index(w) else {
                return ValidationStatus::Invalid;
            };
            indices.push(idx);
        }

        let cs_bits = words.len() / 3;
        let ent_bytes_len = cs_bits * 4;
        let total_bits = words.len() * 11;
        let ent_bits = total_bits - cs_bits;

        let mut entropy = Zeroizing::new(vec![0u8; ent_bytes_len]);
        let mut actual_cs: u8 = 0;
        let mut bit_pos = 0usize;
        for &idx in indices.iter() {
            for b in (0..11).rev() {
                let bit = ((idx >> b) & 1) as u8;
                if bit_pos < ent_bits {
                    if bit != 0 {
                        entropy[bit_pos / 8] |= 1 << (7 - (bit_pos % 8));
                    }
                } else {
                    actual_cs = (actual_cs << 1) | bit;
                }
                bit_pos += 1;
            }
        }

        let hash = Sha256::digest(&entropy);
        let expected_cs = hash[0] >> (8 - cs_bits);
        if actual_cs != expected_cs {
            return ValidationStatus::Invalid;
        }

        if is_known_bip39_test_phrase(&words) {
            return ValidationStatus::SyntheticTest;
        }

        // Strict monotonicity and unique-word diversity anti-FP checks.
        let is_non_decreasing = indices.windows(2).all(|w| w[0] <= w[1]);
        let is_non_increasing = indices.windows(2).all(|w| w[0] >= w[1]);
        if is_non_decreasing || is_non_increasing {
            return ValidationStatus::SyntheticTest;
        }

        let unique: HashSet<u16> = indices.iter().copied().collect();
        if unique.len() < words.len() / 2 + 1 {
            return ValidationStatus::SyntheticTest;
        }

        ValidationStatus::Valid
    }
}

pub struct BtcWifValidator;

impl Validator for BtcWifValidator {
    fn id(&self) -> &'static str {
        "btc_wif"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let len = candidate.len();
        let first = candidate.as_bytes().first().copied();
        let valid_shape = (len == 51 && first == Some(b'5'))
            || (len == 52 && matches!(first, Some(b'K') | Some(b'L')));
        if !valid_shape {
            return ValidationStatus::Invalid;
        }

        let Some(payload) = base58check_decode(candidate) else {
            return ValidationStatus::Invalid;
        };
        if payload.first().copied() != Some(0x80) {
            return ValidationStatus::Invalid;
        }
        let key = match payload.len() {
            33 if len == 51 => &payload[1..33],
            34 if len == 52 && payload[33] == 0x01 => &payload[1..33],
            _ => return ValidationStatus::Invalid,
        };
        if is_valid_secp256k1_key(key) {
            ValidationStatus::Valid
        } else {
            ValidationStatus::Invalid
        }
    }
}

pub struct Bip32XprvValidator;

impl Validator for Bip32XprvValidator {
    fn id(&self) -> &'static str {
        "bip32_xprv"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let Some(payload) = base58check_decode(candidate) else {
            return ValidationStatus::Invalid;
        };
        if payload.len() != 78 {
            return ValidationStatus::Invalid;
        }
        let version = &payload[0..4];
        let valid_prefix = matches!(
            version,
            [0x04, 0x88, 0xAD, 0xE4] // xprv
                | [0x04, 0x9D, 0x78, 0x78] // yprv
                | [0x04, 0xB2, 0x43, 0x0C] // zprv
        );
        if !valid_prefix || payload[45] != 0x00 {
            return ValidationStatus::Invalid;
        }
        if is_valid_secp256k1_key(&payload[46..78]) {
            ValidationStatus::Valid
        } else {
            ValidationStatus::Invalid
        }
    }
}

pub struct BtcAddressValidator;

impl Validator for BtcAddressValidator {
    fn id(&self) -> &'static str {
        "btc_address"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        if candidate.starts_with('1') || candidate.starts_with('3') {
            let Some(payload) = base58check_decode(candidate) else {
                return ValidationStatus::Invalid;
            };
            if payload.len() == 21 && matches!(payload[0], 0x00 | 0x05) {
                return ValidationStatus::Valid;
            }
            return ValidationStatus::Invalid;
        }

        let Some((hrp, data, polymod)) = bech32_decode_raw(candidate) else {
            return ValidationStatus::Invalid;
        };
        if !matches!(hrp.as_str(), "bc" | "tb") || data.is_empty() {
            return ValidationStatus::Invalid;
        }
        let witness_ver = data[0];
        if witness_ver > 16 {
            return ValidationStatus::Invalid;
        }
        let expected_const = if witness_ver == 0 {
            BECH32_CONST
        } else {
            BECH32M_CONST
        };
        if polymod != expected_const {
            return ValidationStatus::Invalid;
        }
        let Some(prog) = convert_bits(&data[1..], 5, 8, false) else {
            return ValidationStatus::Invalid;
        };
        if !(2..=40).contains(&prog.len()) {
            return ValidationStatus::Invalid;
        }
        if witness_ver == 0 && prog.len() != 20 && prog.len() != 32 {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct EthAddressValidator;

impl Validator for EthAddressValidator {
    fn id(&self) -> &'static str {
        "eth_address"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let Some(hex_part) = candidate.strip_prefix("0x") else {
            return ValidationStatus::Invalid;
        };
        if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return ValidationStatus::Invalid;
        }
        let has_upper = hex_part.bytes().any(|b| matches!(b, b'A'..=b'F'));
        let has_lower = hex_part.bytes().any(|b| matches!(b, b'a'..=b'f'));
        if !(has_upper && has_lower) {
            return ValidationStatus::Invalid;
        }

        let lower = hex_part.to_ascii_lowercase();
        let hash = keccak256(lower.as_bytes());
        for (i, b) in hex_part.bytes().enumerate() {
            if b.is_ascii_digit() {
                continue;
            }
            let nibble = (hash[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
            let should_upper = nibble >= 8;
            if should_upper != b.is_ascii_uppercase() {
                return ValidationStatus::Invalid;
            }
        }
        ValidationStatus::Valid
    }
}

pub struct OnePasswordSecretKeyValidator;

impl Validator for OnePasswordSecretKeyValidator {
    fn id(&self) -> &'static str {
        "onepassword_secret_key"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let Some(rest) = candidate.strip_prefix("A3-") else {
            return ValidationStatus::Invalid;
        };
        let parts: Vec<&str> = rest.split('-').collect();
        let lengths: Vec<usize> = parts.iter().map(|p| p.len()).collect();
        let valid_shape = lengths == [6, 6, 5, 5, 5, 5] || lengths == [6, 11, 5, 5, 5];
        if !valid_shape {
            return ValidationStatus::Invalid;
        }
        let mut unique = HashSet::new();
        for part in &parts {
            for b in part.bytes() {
                if !ONEPASSWORD_ALPHABET.contains(&b) {
                    return ValidationStatus::Invalid;
                }
                unique.insert(b);
            }
        }
        if unique.len() < 6 {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

fn has_adjacent_hyphen_group(
    ctx: &ValidationContext<'_>,
    candidate_len: usize,
    group_len: usize,
    is_valid_byte: fn(u8) -> bool,
) -> bool {
    let Some(start) = ctx.match_start else {
        return false;
    };
    let line = ctx.line_bytes;
    let preceded_by_group = start > group_len
        && line.get(start - 1) == Some(&b'-')
        && line[start - 1 - group_len..start - 1]
            .iter()
            .all(|&b| is_valid_byte(b));
    let end = start + candidate_len;
    let followed_by_group = line.get(end) == Some(&b'-')
        && line
            .get(end + 1..end + 1 + group_len)
            .is_some_and(|s| s.iter().all(|&b| is_valid_byte(b)));
    preceded_by_group || followed_by_group
}

pub struct BitLockerKeyValidator;

impl Validator for BitLockerKeyValidator {
    fn id(&self) -> &'static str {
        "bitlocker_key"
    }

    fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus {
        if has_adjacent_hyphen_group(ctx, candidate.len(), 6, |b| b.is_ascii_digit()) {
            return ValidationStatus::Invalid;
        }
        let groups: Vec<&str> = candidate.split('-').collect();
        if groups.len() != 8 {
            return ValidationStatus::Invalid;
        }
        let mut parsed = [0u32; 8];
        for (i, g) in groups.iter().enumerate() {
            if g.len() != 6 || !g.bytes().all(|b| b.is_ascii_digit()) {
                return ValidationStatus::Invalid;
            }
            let Ok(val) = g.parse::<u32>() else {
                return ValidationStatus::Invalid;
            };
            if val > 720_885 || !val.is_multiple_of(11) {
                return ValidationStatus::Invalid;
            }
            parsed[i] = val;
        }
        if parsed.iter().all(|&v| v == parsed[0]) {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct AgeSecretKeyValidator;

impl Validator for AgeSecretKeyValidator {
    fn id(&self) -> &'static str {
        "age_secret_key"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        if !candidate.starts_with("AGE-SECRET-KEY-1") || candidate.len() != 74 {
            return ValidationStatus::Invalid;
        }
        if candidate.bytes().any(|b| b.is_ascii_lowercase()) {
            return ValidationStatus::Invalid;
        }
        let Some((hrp, data, polymod)) = bech32_decode_raw(candidate) else {
            return ValidationStatus::Invalid;
        };
        if hrp != "age-secret-key-" || polymod != BECH32_CONST {
            return ValidationStatus::Invalid;
        }
        let Some(bytes) = convert_bits(&data, 5, 8, false) else {
            return ValidationStatus::Invalid;
        };
        if bytes.len() == 32 && bytes.iter().any(|&b| b != 0) {
            ValidationStatus::Valid
        } else {
            ValidationStatus::Invalid
        }
    }
}

pub struct AppleFileVaultKeyValidator;

impl Validator for AppleFileVaultKeyValidator {
    fn id(&self) -> &'static str {
        "apple_filevault_key"
    }

    fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus {
        if !ctx.has_context_keyword {
            return ValidationStatus::Invalid;
        }
        if has_adjacent_hyphen_group(ctx, candidate.len(), 4, |b| {
            b.is_ascii_uppercase() || b.is_ascii_digit()
        }) {
            return ValidationStatus::Invalid;
        }
        let groups: Vec<&str> = candidate.split('-').collect();
        if !matches!(groups.len(), 6 | 7) {
            return ValidationStatus::Invalid;
        }
        let mut chars = Vec::with_capacity(groups.len() * 4);
        for g in &groups {
            if g.len() != 4
                || !g
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return ValidationStatus::Invalid;
            }
            chars.extend_from_slice(g.as_bytes());
        }

        let has_alpha = chars.iter().any(|b| b.is_ascii_uppercase());
        let has_digit = chars.iter().any(|b| b.is_ascii_digit());
        if !has_alpha || !has_digit {
            return ValidationStatus::Invalid;
        }

        let mut counts = [0usize; 128];
        let mut unique = 0usize;
        for &b in &chars {
            if counts[b as usize] == 0 {
                unique += 1;
            }
            counts[b as usize] += 1;
        }
        if unique < 8 {
            return ValidationStatus::Invalid;
        }

        // Shannon entropy >= 2.5 bits/char
        let len_f = chars.len() as f64;
        let entropy: f64 = counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = (c as f64) / len_f;
                -p * p.log2()
            })
            .sum();
        if entropy < 2.5 {
            return ValidationStatus::Invalid;
        }

        ValidationStatus::Valid
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn ctx(has_kw: bool) -> ValidationContext<'static> {
        ValidationContext {
            line_bytes: b"",
            path: Path::new("test.txt"),
            has_context_keyword: has_kw,
            match_start: None,
        }
    }

    fn base58_encode(input: &[u8]) -> String {
        const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let leading_zeros = input.iter().take_while(|&&b| b == 0).count();
        let mut digits: Vec<u8> = vec![0];
        for &byte in input {
            let mut carry = byte as u32;
            for d in digits.iter_mut() {
                carry += (*d as u32) * 256;
                *d = (carry % 58) as u8;
                carry /= 58;
            }
            while carry > 0 {
                digits.push((carry % 58) as u8);
                carry /= 58;
            }
        }
        let mut out = String::with_capacity(leading_zeros + digits.len());
        for _ in 0..leading_zeros {
            out.push('1');
        }
        while digits.last() == Some(&0) && digits.len() > 1 {
            digits.pop();
        }
        if input.iter().all(|&b| b == 0) {
            return out;
        }
        for &d in digits.iter().rev() {
            out.push(ALPHABET[d as usize] as char);
        }
        out
    }

    fn base58check_encode(payload: &[u8]) -> String {
        let h1 = Sha256::digest(payload);
        let h2 = Sha256::digest(h1);
        let mut full = Vec::with_capacity(payload.len() + 4);
        full.extend_from_slice(payload);
        full.extend_from_slice(&h2[..4]);
        base58_encode(&full)
    }

    fn bech32_encode(hrp: &str, data: &[u8], spec_const: u32) -> String {
        let mut enc = bech32_hrp_expand(hrp);
        enc.extend_from_slice(data);
        enc.extend_from_slice(&[0u8; 6]);
        let polymod = bech32_polymod(&enc) ^ spec_const;
        let mut out = format!("{hrp}1");
        for &d in data {
            out.push(BECH32_CHARSET[d as usize] as char);
        }
        for i in 0..6 {
            let c = ((polymod >> (5 * (5 - i))) & 31) as usize;
            out.push(BECH32_CHARSET[c] as char);
        }
        out
    }

    #[test]
    fn bip39_wordlist_sha256_matches_official() {
        let digest = Sha256::digest(BIP39_ENGLISH_RAW.as_bytes());
        let hex_digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex_digest,
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
        assert_eq!(bip39_words().len(), 2048);
    }

    #[test]
    fn bip39_mnemonic_valid_synthetic_and_invalid() {
        let v = Bip39MnemonicValidator;
        // Dynamically construct a valid 12-word mnemonic from non-trivial 16-byte entropy
        let entropy: [u8; 16] = [
            0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f,
            0x7f, 0x7f,
        ];
        let hash = Sha256::digest(entropy);
        let dict = bip39_words();
        let mut bits = Vec::with_capacity(132);
        for &b in &entropy {
            for i in (0..8).rev() {
                bits.push((b >> i) & 1);
            }
        }
        for i in (4..8).rev() {
            bits.push((hash[0] >> i) & 1);
        }
        let words: Vec<&str> = bits
            .chunks(11)
            .map(|c| {
                let idx = c.iter().fold(0usize, |acc, &b| (acc << 1) | (b as usize));
                dict[idx]
            })
            .collect();
        // Replace with a mixed-index entropy so it's not all-same-word
        let _ = words;
        let entropy2: [u8; 16] = [
            0x13, 0x57, 0x9b, 0xdf, 0x24, 0x68, 0xac, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        let hash2 = Sha256::digest(entropy2);
        let mut bits2 = Vec::with_capacity(132);
        for &b in &entropy2 {
            for i in (0..8).rev() {
                bits2.push((b >> i) & 1);
            }
        }
        for i in (4..8).rev() {
            bits2.push((hash2[0] >> i) & 1);
        }
        let phrase2 = bits2
            .chunks(11)
            .map(|c| {
                let idx = c.iter().fold(0usize, |acc, &b| (acc << 1) | (b as usize));
                dict[idx]
            })
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(v.validate(&phrase2, &ctx(false)), ValidationStatus::Valid);

        // Bad checksum (flip last word)
        let mut bad_words: Vec<&str> = phrase2.split(' ').collect();
        bad_words[11] = if bad_words[11] == "abandon" {
            "ability"
        } else {
            "abandon"
        };
        assert_eq!(
            v.validate(&bad_words.join(" "), &ctx(false)),
            ValidationStatus::Invalid
        );

        // Known synthetic test phrases
        let abandon_12 = format!("{} about", ["abandon"; 11].join(" "));
        assert_eq!(
            v.validate(&abandon_12, &ctx(false)),
            ValidationStatus::SyntheticTest
        );
        let zoo_12 = format!("{} wrong", ["zoo"; 11].join(" "));
        assert_eq!(
            v.validate(&zoo_12, &ctx(false)),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn btc_wif_and_bip32_xprv_validation() {
        let wif = BtcWifValidator;
        let mut uncomp_payload = vec![0x80u8];
        uncomp_payload.extend_from_slice(&[0x19u8; 32]);
        let uncomp = base58check_encode(&uncomp_payload);
        assert_eq!(uncomp.len(), 51);
        assert_eq!(wif.validate(&uncomp, &ctx(false)), ValidationStatus::Valid);

        let mut comp_payload = uncomp_payload.clone();
        comp_payload.push(0x01);
        let comp = base58check_encode(&comp_payload);
        assert_eq!(comp.len(), 52);
        assert_eq!(wif.validate(&comp, &ctx(false)), ValidationStatus::Valid);

        // Zero key is invalid
        let mut zero_payload = vec![0x80u8];
        zero_payload.extend_from_slice(&[0x00u8; 32]);
        zero_payload.push(0x01);
        let zero_wif = base58check_encode(&zero_payload);
        assert_eq!(
            wif.validate(&zero_wif, &ctx(false)),
            ValidationStatus::Invalid
        );

        let xprv = Bip32XprvValidator;
        let mut raw = vec![0x04, 0x88, 0xAD, 0xE4];
        raw.extend_from_slice(&[0u8; 41]); // depth, fingerprint, child, chaincode
        raw.push(0x00); // private key marker at byte 45
        raw.extend_from_slice(&[0x22u8; 32]);
        let xprv_str = base58check_encode(&raw);
        assert_eq!(
            xprv.validate(&xprv_str, &ctx(false)),
            ValidationStatus::Valid
        );
        raw[45] = 0x02; // public key marker instead of 0x00
        let bad_xprv = base58check_encode(&raw);
        assert_eq!(
            xprv.validate(&bad_xprv, &ctx(false)),
            ValidationStatus::Invalid
        );
    }

    #[test]
    fn btc_address_and_eth_address_validation() {
        let btc = BtcAddressValidator;
        let mut p2pkh = vec![0x00u8];
        p2pkh.extend_from_slice(&[0x42u8; 20]);
        let addr_1 = base58check_encode(&p2pkh);
        assert!(addr_1.starts_with('1'));
        assert_eq!(btc.validate(&addr_1, &ctx(false)), ValidationStatus::Valid);

        let mut data = vec![0u8];
        data.extend_from_slice(&convert_bits(&[0x11u8; 20], 8, 5, true).unwrap());
        let bc1q = bech32_encode("bc", &data, BECH32_CONST);
        assert_eq!(btc.validate(&bc1q, &ctx(false)), ValidationStatus::Valid);

        let mut tap = vec![1u8];
        tap.extend_from_slice(&convert_bits(&[0x22u8; 32], 8, 5, true).unwrap());
        let bc1p = bech32_encode("bc", &tap, BECH32M_CONST);
        assert_eq!(btc.validate(&bc1p, &ctx(false)), ValidationStatus::Valid);

        // Keccak-256 empty string check + EIP-55 test vector
        assert_eq!(
            keccak256(b""),
            [
                0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
                0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
                0x5d, 0x85, 0xa4, 0x70
            ]
        );
        let eth = EthAddressValidator;
        let eip55 = ["0x", "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"].concat();
        assert_eq!(eth.validate(&eip55, &ctx(false)), ValidationStatus::Valid);
        let bad_case = ["0x", "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"].concat();
        assert_eq!(
            eth.validate(&bad_case, &ctx(false)),
            ValidationStatus::Invalid
        );
    }

    #[test]
    fn recovery_validators() {
        let op = OnePasswordSecretKeyValidator;
        let op1 = [
            "A3-", "9X2K4M", "-7P3Q8R", "-2W5Z9", "-4B6C8", "-3D7F2", "-5G9H4",
        ]
        .concat();
        let op2 = [
            "A3-",
            "9X2K4M",
            "-7P3Q8R2W5Z9",
            "-4B6C8",
            "-3D7F2",
            "-5G9H4",
        ]
        .concat();
        assert_eq!(op.validate(&op1, &ctx(false)), ValidationStatus::Valid);
        assert_eq!(op.validate(&op2, &ctx(false)), ValidationStatus::Valid);
        // 'L' is in the 1Password 31-char alphabet; 'U' is excluded (0, 1, I, O, U).
        let op_with_l = [
            "A3-", "9X2K4M", "-7P3Q8R", "-LJVD4", "-4B6C8", "-3D7F2", "-5G9H4",
        ]
        .concat();
        assert_eq!(
            op.validate(&op_with_l, &ctx(false)),
            ValidationStatus::Valid
        );
        let op_with_u = [
            "A3-", "UX2K4M", "-7P3Q8R", "-2W5Z9", "-4B6C8", "-3D7F2", "-5G9H4",
        ]
        .concat();
        assert_eq!(
            op.validate(&op_with_u, &ctx(false)),
            ValidationStatus::Invalid
        );
        assert_eq!(
            op.validate(&op1.replace('9', "1"), &ctx(false)),
            ValidationStatus::Invalid
        );

        let bl = BitLockerKeyValidator;
        let bl_valid = [
            "000011", "000022", "000033", "000044", "000055", "000066", "000077", "720885",
        ]
        .join("-");
        assert_eq!(bl.validate(&bl_valid, &ctx(false)), ValidationStatus::Valid);
        let bl_bad = bl_valid.replace("720885", "720886");
        assert_eq!(bl.validate(&bl_bad, &ctx(false)), ValidationStatus::Invalid);
        // 9-group BitLocker-like string must not match as an 8-group prefix
        let bl_9_groups = format!("{bl_valid}-000088");
        let bl_9_ctx = ValidationContext {
            line_bytes: bl_9_groups.as_bytes(),
            path: Path::new("test.txt"),
            has_context_keyword: false,
            match_start: Some(0),
        };
        assert_eq!(bl.validate(&bl_valid, &bl_9_ctx), ValidationStatus::Invalid);

        let age = AgeSecretKeyValidator;
        let age_data = convert_bits(&[0x33u8; 32], 8, 5, true).unwrap();
        let age_key =
            bech32_encode("age-secret-key-", &age_data, BECH32_CONST).to_ascii_uppercase();
        assert_eq!(age_key.len(), 74);
        assert_eq!(age.validate(&age_key, &ctx(false)), ValidationStatus::Valid);
        assert_eq!(
            age.validate(&age_key.to_ascii_lowercase(), &ctx(false)),
            ValidationStatus::Invalid
        );

        let fv = AppleFileVaultKeyValidator;
        let fv_key = ["X8K2", "P9M4", "Q3R7", "V5W9", "Z2N6", "B4T8"].join("-");
        assert_eq!(fv.validate(&fv_key, &ctx(true)), ValidationStatus::Valid);
        assert_eq!(fv.validate(&fv_key, &ctx(false)), ValidationStatus::Invalid);
        // 8-group string must not match as a 6- or 7-group FileVault prefix
        let fv_8_groups = format!("{fv_key}-C1D2-E3F4");
        let fv_8_ctx = ValidationContext {
            line_bytes: fv_8_groups.as_bytes(),
            path: Path::new("test.txt"),
            has_context_keyword: true,
            match_start: Some(0),
        };
        assert_eq!(fv.validate(&fv_key, &fv_8_ctx), ValidationStatus::Invalid);
    }
}
