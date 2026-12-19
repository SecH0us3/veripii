use std::path::Path;

use veripii_core::{ValidationContext, ValidationStatus, Validator};

use crate::{all_same_char, digits_only, luhn_check, normalize_alnum};

pub struct LuhnPanValidator;

const SYNTHETIC_PANS: &[&str] = &[
    "4242424242424242",
    "4000056655665556",
    "4111111111111111",
    "4012888888881881",
    "5555555555554444",
    "5105105105105100",
    "2223003122003110",
    "378282246310005",
    "371449635398431",
    "6011111111111117",
    "6011000990139424",
    "3530111333300000",
    "30569309025904",
];

impl Validator for LuhnPanValidator {
    fn id(&self) -> &'static str {
        "luhn_pan"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        if has_excessive_single_digit_groups(candidate) {
            return ValidationStatus::Invalid;
        }
        let digits = digits_only(candidate);
        if !(13..=19).contains(&digits.len()) {
            return ValidationStatus::Invalid;
        }
        if !matches_card_iin(&digits) || !luhn_check(&digits) {
            return ValidationStatus::Invalid;
        }
        if all_same_char(&digits)
            || is_cyclic_digit_sequence(&digits)
            || SYNTHETIC_PANS.contains(&digits.as_str())
        {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

/// Rejects sequences of individually separated digits such as RFC bit-ruler
/// diagrams (`0 1 2 3 4 5 6 7 8 9 ...`). Real card numbers are either ungrouped
/// or split into multi-digit chunks (4-4-4-4, 4-6-5, 4-6-4, etc.).
fn has_excessive_single_digit_groups(candidate: &str) -> bool {
    let single_digit_groups = candidate
        .split(|c: char| !c.is_ascii_digit())
        .filter(|g| g.len() == 1)
        .count();
    single_digit_groups >= 4
}

/// True when every adjacent digit steps by +1 or -1 modulo 10
/// (e.g. `4567890123456789012` or `9876543210987654`).
fn is_cyclic_digit_sequence(digits: &str) -> bool {
    let b = digits.as_bytes();
    if b.len() < 2 {
        return false;
    }
    let asc = b
        .windows(2)
        .all(|w| (w[0] - b'0' + 1) % 10 == (w[1] - b'0'));
    let desc = b
        .windows(2)
        .all(|w| (w[0] - b'0' + 9) % 10 == (w[1] - b'0'));
    asc || desc
}

fn matches_card_iin(d: &str) -> bool {
    let len = d.len();
    // Visa: 4... (13, 16, 19)
    if d.starts_with('4') && matches!(len, 13 | 16 | 19) {
        return true;
    }
    // Mastercard: 51-55 or 2221-2720 (16)
    if len == 16 {
        if let Ok(p2) = d[..2].parse::<u32>()
            && (51..=55).contains(&p2)
        {
            return true;
        }
        if let Ok(p4) = d[..4].parse::<u32>()
            && (2221..=2720).contains(&p4)
        {
            return true;
        }
    }
    // Amex: 34, 37 (15)
    if len == 15 && (d.starts_with("34") || d.starts_with("37")) {
        return true;
    }
    // Diners: 300-305, 36, 38-39 (14, 16)
    if matches!(len, 14 | 16)
        && (d.starts_with("36")
            || d.starts_with("38")
            || d.starts_with("39")
            || (300..=305).contains(&d[..3].parse::<u32>().unwrap_or(0)))
    {
        return true;
    }
    // Discover: 6011, 65, 644-649 (16)
    if len == 16
        && (d.starts_with("6011")
            || d.starts_with("65")
            || (644..=649).contains(&d[..3].parse::<u32>().unwrap_or(0)))
    {
        return true;
    }
    // JCB: 3528-3589 (16)
    if len == 16 && (3528..=3589).contains(&d[..4].parse::<u32>().unwrap_or(0)) {
        return true;
    }
    // UnionPay: 62 (16-19)
    if (16..=19).contains(&len) && d.starts_with("62") {
        return true;
    }
    // Mir: 2200-2204 (16-19)
    if (16..=19).contains(&len) && (2200..=2204).contains(&d[..4].parse::<u32>().unwrap_or(0)) {
        return true;
    }
    false
}

pub struct CvvContextValidator;

impl Validator for CvvContextValidator {
    fn id(&self) -> &'static str {
        "cvv_context"
    }

    fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus {
        if !ctx.has_context_keyword {
            return ValidationStatus::Invalid;
        }
        let value_part = candidate
            .rsplit(['=', ':', ' '])
            .next()
            .unwrap_or(candidate);
        let d = digits_only(value_part);
        if !matches!(d.len(), 3 | 4) {
            return ValidationStatus::Invalid;
        }
        if matches!(d.as_str(), "000" | "123" | "999" | "0000" | "1234" | "9999")
            || all_same_char(&d)
        {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct IbanMod97Validator;

const SYNTHETIC_IBANS: &[&str] = &[
    "DE89370400440532013000",
    "GB29NWBK60161331926819",
    "GB82WEST12345698765432",
    "FR1420041010050500013M02606",
    "ES9121000418450200051332",
];

impl Validator for IbanMod97Validator {
    fn id(&self) -> &'static str {
        "iban_mod97"
    }

    fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus {
        if is_uuid_tail(candidate, ctx.line_bytes) {
            return ValidationStatus::Invalid;
        }
        let mut s = normalize_alnum(candidate);
        if s.len() < 15 {
            return ValidationStatus::Invalid;
        }
        let bytes = s.as_bytes();
        if !bytes[0].is_ascii_uppercase()
            || !bytes[1].is_ascii_uppercase()
            || !bytes[2].is_ascii_digit()
            || !bytes[3].is_ascii_digit()
        {
            return ValidationStatus::Invalid;
        }
        let country = &s[..2];
        let Some(expected_len) = iban_country_length(country) else {
            return ValidationStatus::Invalid;
        };
        if s.len() > expected_len && candidate.chars().any(|c| c.is_whitespace()) {
            let mut trimmed = candidate.trim();
            while let Some((head, _tail)) = trimmed.rsplit_once(char::is_whitespace) {
                let head_norm = normalize_alnum(head);
                if head_norm.len() == expected_len {
                    s = head_norm;
                    break;
                }
                if head_norm.len() < expected_len {
                    break;
                }
                trimmed = head.trim_end();
            }
        }
        if s.len() != expected_len || s.len() > 34 {
            return ValidationStatus::Invalid;
        }
        if !s[4..].bytes().all(|b| b.is_ascii_alphanumeric()) {
            return ValidationStatus::Invalid;
        }
        if iban_bban_digits_only(&s[..2]) && !s[4..].bytes().all(|b| b.is_ascii_digit()) {
            return ValidationStatus::Invalid;
        }
        // ISO 7064 mod 97-10
        let rearranged = format!("{}{}", &s[4..], &s[..4]);
        let mut rem: u32 = 0;
        for ch in rearranged.bytes() {
            if ch.is_ascii_digit() {
                rem = (rem * 10 + (ch - b'0') as u32) % 97;
            } else {
                let val = (ch - b'A' + 10) as u32;
                rem = (rem * 100 + val) % 97;
            }
        }
        if rem != 1 {
            return ValidationStatus::Invalid;
        }
        if SYNTHETIC_IBANS.contains(&s.as_str()) {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

fn iban_country_length(country: &str) -> Option<usize> {
    match country {
        "AL" => Some(28),
        "AD" => Some(24),
        "AT" => Some(20),
        "AZ" => Some(28),
        "BH" => Some(22),
        "BY" => Some(28),
        "BE" => Some(16),
        "BA" => Some(20),
        "BR" => Some(29),
        "BG" => Some(22),
        "CR" => Some(22),
        "HR" => Some(21),
        "CY" => Some(28),
        "CZ" => Some(24),
        "DK" => Some(18),
        "DO" => Some(28),
        "EE" => Some(20),
        "FI" => Some(18),
        "FR" => Some(27),
        "GE" => Some(22),
        "DE" => Some(22),
        "GI" => Some(23),
        "GR" => Some(27),
        "GT" => Some(28),
        "HU" => Some(28),
        "IS" => Some(26),
        "IE" => Some(22),
        "IL" => Some(23),
        "IT" => Some(27),
        "JO" => Some(30),
        "KZ" => Some(20),
        "KW" => Some(30),
        "LV" => Some(21),
        "LB" => Some(28),
        "LI" => Some(21),
        "LT" => Some(20),
        "LU" => Some(20),
        "MT" => Some(31),
        "MR" => Some(27),
        "MU" => Some(30),
        "MC" => Some(27),
        "MD" => Some(24),
        "ME" => Some(22),
        "NL" => Some(18),
        "MK" => Some(19),
        "NO" => Some(15),
        "PK" => Some(24),
        "PS" => Some(29),
        "PL" => Some(28),
        "PT" => Some(25),
        "QA" => Some(29),
        "RO" => Some(24),
        "SM" => Some(27),
        "SA" => Some(24),
        "RS" => Some(22),
        "SK" => Some(24),
        "SI" => Some(19),
        "ES" => Some(24),
        "SE" => Some(24),
        "CH" => Some(21),
        "TN" => Some(24),
        "TR" => Some(26),
        "AE" => Some(23),
        "GB" => Some(22),
        "UA" => Some(29),
        "BI" => Some(27),
        "DJ" => Some(27),
        "EG" => Some(29),
        "FK" => Some(18),
        "FO" => Some(18),
        "GL" => Some(18),
        "HN" => Some(28),
        "IQ" => Some(23),
        "LY" => Some(25),
        "MN" => Some(20),
        "NI" => Some(28),
        "OM" => Some(23),
        "RU" => Some(33),
        "SC" => Some(31),
        "SD" => Some(18),
        "SO" => Some(23),
        "ST" => Some(25),
        "SV" => Some(28),
        "TL" => Some(23),
        "VA" => Some(22),
        "VG" => Some(24),
        "XK" => Some(20),
        "YE" => Some(30),
        _ => None,
    }
}

/// Countries whose ISO 13616 BBAN (positions 4..) consists strictly of ASCII digits.
fn iban_bban_digits_only(country: &str) -> bool {
    matches!(
        country,
        "AE" | "AT"
            | "BA"
            | "BE"
            | "BI"
            | "CR"
            | "CZ"
            | "DE"
            | "DJ"
            | "DK"
            | "EE"
            | "EG"
            | "ES"
            | "FI"
            | "FO"
            | "GL"
            | "HR"
            | "HU"
            | "IL"
            | "IS"
            | "LT"
            | "LY"
            | "ME"
            | "MN"
            | "MR"
            | "NO"
            | "PL"
            | "PT"
            | "RS"
            | "SD"
            | "SE"
            | "SI"
            | "SK"
            | "SO"
            | "ST"
            | "TL"
            | "TN"
            | "VA"
            | "XK"
    )
}

/// Rejects the `XXXX-XXXXXXXXXXXX` (4-12) tail of a standard UUID (`8-4-4-4-12`)
/// when the preceding `8-4-4-` hex prefix is present on the same line.
fn is_uuid_tail(candidate: &str, line_bytes: &[u8]) -> bool {
    let b = candidate.as_bytes();
    if b.len() != 17
        || b[4] != b'-'
        || !b[..4].iter().all(u8::is_ascii_hexdigit)
        || !b[5..].iter().all(u8::is_ascii_hexdigit)
    {
        return false;
    }
    // UUID prefix before the last 4-12 segments is 19 bytes: `XXXXXXXX-XXXX-XXXX-`.
    let mut start = 0;
    while let Some(pos) = line_bytes[start..].windows(b.len()).position(|w| w == b) {
        let abs = start + pos;
        if abs >= 19 {
            let p = &line_bytes[abs - 19..abs];
            if p[8] == b'-'
                && p[13] == b'-'
                && p[18] == b'-'
                && p[..8].iter().all(u8::is_ascii_hexdigit)
                && p[9..13].iter().all(u8::is_ascii_hexdigit)
                && p[14..18].iter().all(u8::is_ascii_hexdigit)
            {
                return true;
            }
        }
        start = abs + 1;
    }
    false
}

pub struct UsAbaValidator;

impl Validator for UsAbaValidator {
    fn id(&self) -> &'static str {
        "us_aba"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 9 {
            return ValidationStatus::Invalid;
        }
        let prefix: u32 = d[..2].parse().unwrap_or(99);
        let valid_prefix = (0..=12).contains(&prefix)
            || (21..=32).contains(&prefix)
            || (61..=72).contains(&prefix)
            || prefix == 80;
        if !valid_prefix {
            return ValidationStatus::Invalid;
        }
        let nums: Vec<u32> = d.bytes().map(|b| (b - b'0') as u32).collect();
        let sum = 3 * (nums[0] + nums[3] + nums[6])
            + 7 * (nums[1] + nums[4] + nums[7])
            + (nums[2] + nums[5] + nums[8]);
        if !sum.is_multiple_of(10) {
            return ValidationStatus::Invalid;
        }
        if d == "011000015" || all_same_char(&d) {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct PciTrack1Validator;

impl Validator for PciTrack1Validator {
    fn id(&self) -> &'static str {
        "pci_track1"
    }

    fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus {
        let Some(rest) = candidate.strip_prefix("%B") else {
            return ValidationStatus::Invalid;
        };
        let rest = rest.strip_suffix('?').unwrap_or(rest);
        let mut parts = rest.splitn(3, '^');
        let (Some(pan), Some(name), Some(tail)) = (parts.next(), parts.next(), parts.next()) else {
            return ValidationStatus::Invalid;
        };
        if !tail.is_ascii()
            || !(13..=19).contains(&pan.len())
            || !pan.bytes().all(|b| b.is_ascii_digit())
            || name.len() < 2
            || name.len() > 26
            || tail.len() < 7
        {
            return ValidationStatus::Invalid;
        }
        let exp_month: u32 = tail[2..4].parse().unwrap_or(0);
        if !(1..=12).contains(&exp_month) {
            return ValidationStatus::Invalid;
        }
        LuhnPanValidator.validate(pan, ctx)
    }
}

pub struct PciTrack2Validator;

impl Validator for PciTrack2Validator {
    fn id(&self) -> &'static str {
        "pci_track2"
    }

    fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus {
        let Some(rest) = candidate.strip_prefix(';') else {
            return ValidationStatus::Invalid;
        };
        let rest = rest.strip_suffix('?').unwrap_or(rest);
        let Some((pan, tail)) = rest.split_once('=').or_else(|| rest.split_once('D')) else {
            return ValidationStatus::Invalid;
        };
        if !tail.is_ascii()
            || !(13..=19).contains(&pan.len())
            || !pan.bytes().all(|b| b.is_ascii_digit())
            || tail.len() < 7
            || !tail[..7].bytes().all(|b| b.is_ascii_digit())
        {
            return ValidationStatus::Invalid;
        }
        let exp_month: u32 = tail[2..4].parse().unwrap_or(0);
        if !(1..=12).contains(&exp_month) {
            return ValidationStatus::Invalid;
        }
        LuhnPanValidator.validate(pan, ctx)
    }
}

/// Sorted ISO 3166-1 alpha-2 country codes for ISO 9362 SWIFT/BIC validation.
const ISO_COUNTRY_CODES: &[&str] = &[
    "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
    "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS",
    "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
    "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE",
    "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF",
    "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
    "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM",
    "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC",
    "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
    "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA",
    "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG",
    "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
    "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS",
    "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO",
    "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
    "VN", "VU", "WF", "WS", "XK", "YE", "YT", "ZA", "ZM", "ZW",
];

/// Common 8-letter uppercase English/code identifiers whose bytes 4..6
/// happen to be ISO 3166-1 alpha-2 country codes.
const COMMON_NON_BIC_WORDS: &[&str] = &[
    "CALLBACK", "CHECKSUM", "COMMENTS", "DATABASE", "DOCUMENT", "DOWNLOAD", "ELEMENTS", "ENDPOINT",
    "EXTERNAL", "FILENAME", "FUNCTION", "HOSTNAME", "IDENTITY", "INSTANCE", "INTERNAL", "LANGUAGE",
    "LOCATION", "METADATA", "OPERATOR", "OPTIONAL", "OVERFLOW", "PASSWORD", "PLATFORM", "PROPERTY",
    "PROTOCOL", "PROVIDER", "REDIRECT", "REGISTER", "REQUIRED", "RESOURCE", "RESPONSE", "SECURITY",
    "SEQUENCE", "SETTINGS", "SHUTDOWN", "SNAPSHOT", "STANDARD", "STRATEGY", "TEMPLATE", "TERMINAL",
    "TIMEZONE", "USERNAME", "VALIDATE", "VARIABLE", "VERIFIER", "WORKFLOW",
];

const COMMON_NON_BIC_SUFFIXES: &[&str] = &[
    "ABLE", "ANCE", "ANTS", "CTOR", "ENCE", "ENTS", "IBLE", "INGS", "IONS", "LERS", "MENT", "NCES",
    "NESS", "SION", "TION", "TORS", "TURE", "VIEW",
];

fn has_banking_swift_context(line_bytes: &[u8], path: &Path) -> bool {
    let lower = String::from_utf8_lossy(line_bytes).to_ascii_lowercase();
    for phrase in [
        "swift_code",
        "swift-code",
        "swift code",
        "swift_bic",
        "swift/bic",
        "bic/swift",
        "wire_transfer",
        "wire transfer",
    ] {
        if lower.contains(phrase) {
            return true;
        }
    }
    let has_explicit_word = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| matches!(w, "bic" | "iban" | "correspondent"));
    if has_explicit_word {
        return true;
    }
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
    {
        return false;
    }
    // Require an exact "swift" identifier (so "swiftui", "swift_version", etc. do not trigger).
    lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|tok| tok == "swift")
}

pub struct SwiftBicValidator;

impl Validator for SwiftBicValidator {
    fn id(&self) -> &'static str {
        "swift_bic"
    }

    fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = candidate.trim().to_ascii_uppercase();
        if COMMON_NON_BIC_WORDS.binary_search(&s.as_str()).is_ok() {
            return ValidationStatus::Invalid;
        }
        let b = s.as_bytes();
        if !matches!(b.len(), 8 | 11) || !b.iter().all(|c| c.is_ascii_alphanumeric()) {
            return ValidationStatus::Invalid;
        }
        if !b[0..4].iter().all(|c| c.is_ascii_uppercase()) {
            return ValidationStatus::Invalid;
        }
        let country = &s[4..6];
        if ISO_COUNTRY_CODES.binary_search(&country).is_err() {
            return ValidationStatus::Invalid;
        }
        if !matches!(b[6], b'A'..=b'Z' | b'2'..=b'9') {
            return ValidationStatus::Invalid;
        }
        if !matches!(b[7], b'A'..=b'N' | b'P'..=b'Z' | b'0'..=b'9') {
            return ValidationStatus::Invalid;
        }
        if b.len() == 11 {
            if !b[8..11]
                .iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            {
                return ValidationStatus::Invalid;
            }
            if !b[6..11].iter().any(|c| c.is_ascii_digit())
                && &b[8..11] != b"XXX"
                && COMMON_NON_BIC_SUFFIXES.iter().any(|suf| s.ends_with(suf))
            {
                return ValidationStatus::Invalid;
            }
        }
        if !ctx.line_bytes.is_empty() && !has_banking_swift_context(ctx.line_bytes, ctx.path) {
            return ValidationStatus::Invalid;
        }
        // ISO 9362 reserves '0' in position 8 (index 7) for test/training BICs.
        if b[7] == b'0' {
            return ValidationStatus::SyntheticTest;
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

    #[test]
    fn luhn_pan_valid_invalid_synthetic() {
        let v = LuhnPanValidator;
        assert_eq!(
            v.validate("4532-0151-1283-0366", &ctx(false)),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate("4532-0151-1283-0367", &ctx(false)),
            ValidationStatus::Invalid
        );
        assert_eq!(
            v.validate("4242 4242 4242 4242", &ctx(false)),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn cvv_context_valid_invalid_synthetic() {
        let v = CvvContextValidator;
        assert_eq!(v.validate("742", &ctx(true)), ValidationStatus::Valid);
        assert_eq!(v.validate("cvv2=742", &ctx(true)), ValidationStatus::Valid);
        assert_eq!(v.validate("742", &ctx(false)), ValidationStatus::Invalid);
        assert_eq!(
            v.validate("123", &ctx(true)),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn iban_mod97_valid_invalid_synthetic() {
        let v = IbanMod97Validator;
        assert_eq!(
            v.validate("PL61 1090 1014 0000 0712 1981 2874", &ctx(false)),
            ValidationStatus::Valid
        );
        // P1-8: IBAN with trailing word + missing SWIFT countries (XK, VA, VG)
        assert_eq!(
            v.validate("PL61 1090 1014 0000 0712 1981 2874 BANK", &ctx(false)),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate("XK051212012345678906", &ctx(false)),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate("VA59001123000012345678", &ctx(false)),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate("VG96VPVG0000012345678901", &ctx(false)),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate("PL61 1090 1014 0000 0712 1981 2875", &ctx(false)),
            ValidationStatus::Invalid
        );
        assert_eq!(
            v.validate("DE89370400440532013000", &ctx(false)),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn iban_rejects_uuid_tail_and_non_numeric_bban_for_digit_only_countries() {
        let v = IbanMod97Validator;
        let line = br#"Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "App""#;
        let line_ctx = ValidationContext {
            line_bytes: line,
            path: std::path::Path::new("Analyzers.sln"),
            has_context_keyword: false,
            match_start: None,
        };
        // Tail of Visual Studio C# SDK project GUID accidentally passes BE mod-97.
        assert_eq!(
            v.validate("BE54-9A1E7A4F7556", &line_ctx),
            ValidationStatus::Invalid
        );
        // Even standalone without UUID context, Belgian BBAN must be digits-only.
        assert_eq!(
            v.validate("BE549A1E7A4F7556", &ctx(false)),
            ValidationStatus::Invalid
        );
        // Valid real-format Belgian IBAN (digits-only BBAN) still passes.
        assert_eq!(
            v.validate("BE68539007547034", &ctx(false)),
            ValidationStatus::Valid
        );
    }

    #[test]
    fn pan_rejects_single_digit_spaced_rulers_and_cyclic_sequences() {
        let v = LuhnPanValidator;
        // RFC bit-ruler diagram (`0 1 2 3 4 5 6 7 8 9 ...`) in Http3FrameReader.cs.
        assert_eq!(
            v.validate("4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2", &ctx(false)),
            ValidationStatus::Invalid
        );
        // Same cyclic ascending sequence without spaces is synthetic.
        assert_eq!(
            v.validate("4567890123456789012", &ctx(false)),
            ValidationStatus::SyntheticTest
        );
        // Normal grouped and ungrouped PANs still validate.
        assert_eq!(
            v.validate("4532 0151 1283 0366", &ctx(false)),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate("4532-0151-1283-0366", &ctx(false)),
            ValidationStatus::Valid
        );
    }

    #[test]
    fn us_aba_valid_invalid_synthetic() {
        let v = UsAbaValidator;
        assert_eq!(
            v.validate("121000358", &ctx(false)),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate("121000359", &ctx(false)),
            ValidationStatus::Invalid
        );
        assert_eq!(
            v.validate("011000015", &ctx(false)),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn pci_track1_and_track2_valid_invalid_synthetic() {
        let t1 = PciTrack1Validator;
        assert_eq!(
            t1.validate("%B4532015112830366^DOE/JOHN^281210100000000?", &ctx(false)),
            ValidationStatus::Valid
        );
        assert_eq!(
            t1.validate("%B4532015112830367^DOE/JOHN^281210100000000?", &ctx(false)),
            ValidationStatus::Invalid
        );
        assert_eq!(
            t1.validate("%B4532015112830366^DOE/JOHN^281310100000000?", &ctx(false)),
            ValidationStatus::Invalid
        );
        assert_eq!(
            t1.validate("%B4242424242424242^TEST/USER^281210100000000?", &ctx(false)),
            ValidationStatus::SyntheticTest
        );

        let t2 = PciTrack2Validator;
        assert_eq!(
            t2.validate(";4532015112830366=281210100000000?", &ctx(false)),
            ValidationStatus::Valid
        );
        assert_eq!(
            t2.validate(";4532015112830366D281210100000000?", &ctx(false)),
            ValidationStatus::Valid
        );
        assert_eq!(
            t2.validate(";4532015112830367=281210100000000?", &ctx(false)),
            ValidationStatus::Invalid
        );
        assert_eq!(
            t2.validate(";4242424242424242=281210100000000?", &ctx(false)),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn stage0b_item17_track_non_ascii_does_not_panic() {
        assert_eq!(
            PciTrack1Validator.validate("%B4532015112830366^DOE/JOHN^28Ж10100000?", &ctx(false)),
            ValidationStatus::Invalid
        );
        assert_eq!(
            PciTrack2Validator.validate(";4532015112830366=28Ж10100000?", &ctx(false)),
            ValidationStatus::Invalid
        );
    }

    #[test]
    fn iban_keeps_letters_for_oman_and_yemen() {
        // ISO 13616: OM is 3n,16c and YE is 4a,4n,18c.
        for iban in ["YE63CBYE0001ABCD00000000000001", "OM53018ABCD000000000001"] {
            assert_eq!(
                IbanMod97Validator.validate(iban, &ctx(false)),
                ValidationStatus::Valid
            );
        }
    }

    #[test]
    fn swift_bic_valid_synthetic_and_invalid() {
        assert!(ISO_COUNTRY_CODES.windows(2).all(|w| w[0] < w[1]));
        assert!(COMMON_NON_BIC_WORDS.windows(2).all(|w| w[0] < w[1]));

        let v = SwiftBicValidator;
        assert_eq!(v.validate("DEUTDEFF", &ctx(true)), ValidationStatus::Valid);
        assert_eq!(
            v.validate("CHASUS33XXX", &ctx(true)),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate("BNPAFRP0", &ctx(true)),
            ValidationStatus::SyntheticTest
        );
        assert_eq!(
            v.validate("DEUTZZFF", &ctx(true)),
            ValidationStatus::Invalid
        );
        assert_eq!(
            v.validate("1234DEFF", &ctx(true)),
            ValidationStatus::Invalid
        );
        for word in [
            "DATABASE",
            "USERNAME",
            "SETTINGS",
            "UITABLEVIEW",
            "TRANSACTION",
            "ENVIRONMENT",
            "PERMISSIONS",
            "CONTROLLERS",
        ] {
            assert_eq!(v.validate(word, &ctx(true)), ValidationStatus::Invalid);
        }

        let swift_ui_ctx = ValidationContext {
            line_bytes: b"import SwiftUI // DEUTDEFF",
            path: Path::new("App.swift"),
            has_context_keyword: true,
            match_start: None,
        };
        assert_eq!(
            v.validate("DEUTDEFF", &swift_ui_ctx),
            ValidationStatus::Invalid
        );

        let swift_bic_ctx = ValidationContext {
            line_bytes: b"bic: DEUTDEFF",
            path: Path::new("App.swift"),
            has_context_keyword: true,
            match_start: None,
        };
        assert_eq!(
            v.validate("DEUTDEFF", &swift_bic_ctx),
            ValidationStatus::Valid
        );

        let bank_ctx = ValidationContext {
            line_bytes: b"swift: DEUTDEFF",
            path: Path::new("bank.txt"),
            has_context_keyword: true,
            match_start: None,
        };
        assert_eq!(v.validate("DEUTDEFF", &bank_ctx), ValidationStatus::Valid);
    }
}
