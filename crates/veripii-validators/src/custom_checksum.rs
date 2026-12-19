#![forbid(unsafe_code)]

use veripii_core::{ValidationContext, ValidationStatus, Validator};

use crate::global_id::verhoeff_check;
use crate::{all_same_char, digits_only, luhn_check, normalize_alnum};

/// Generic Luhn (mod-10) checksum validator for custom `veripii.toml` rules (`checksum = "luhn"`).
///
/// Strips non-digits, requires length >= 2, rejects repeated-digit sequences, and verifies Luhn.
pub struct LuhnChecksumValidator;

impl Validator for LuhnChecksumValidator {
    fn id(&self) -> &'static str {
        "checksum_luhn"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() < 2 || all_same_char(&d) || !luhn_check(&d) {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

/// Generic Mod-11 checksum validator for custom `veripii.toml` rules (`checksum = "mod11"`).
///
/// Strips spaces, hyphens, tabs, and zero-width characters, uppercases ASCII, and requires
/// length >= 2 with non-identical characters. The body (all characters except the last) must
/// consist of ASCII digits; the trailing check character may be `'0'..='9'` or `'X'` (value 10).
/// Weights are assigned right-to-left over the body cycling `2..=7` (`(idx_from_right % 6) + 2`),
/// the check character has weight `1`, and `(weighted_sum + check_val) % 11 == 0` must hold.
pub struct Mod11ChecksumValidator;

impl Validator for Mod11ChecksumValidator {
    fn id(&self) -> &'static str {
        "checksum_mod11"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if !s.is_ascii() || s.len() < 2 || all_same_char(&s) {
            return ValidationStatus::Invalid;
        }
        let b = s.as_bytes();
        let (body, check_byte) = (&b[..b.len() - 1], b[b.len() - 1]);
        if !body.iter().all(|c| c.is_ascii_digit()) {
            return ValidationStatus::Invalid;
        }
        let check_val: u32 = match check_byte {
            b'0'..=b'9' => u32::from(check_byte - b'0'),
            b'X' => 10,
            _ => return ValidationStatus::Invalid,
        };
        let mut weighted_sum: u32 = 0;
        for (idx_from_right, &ch) in body.iter().rev().enumerate() {
            let weight = ((idx_from_right % 6) + 2) as u32;
            weighted_sum = (weighted_sum + u32::from(ch - b'0') * weight) % 11;
        }
        if !(weighted_sum + check_val).is_multiple_of(11) {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

/// Generic ISO 7064 Mod 97-10 checksum validator for custom `veripii.toml` rules (`checksum = "mod97"`).
///
/// Strips spaces, hyphens, tabs, and zero-width characters, uppercases ASCII, and requires
/// length >= 3, ASCII alphanumeric characters only, and non-identical characters.
/// Evaluates left-to-right modulo 97 without integer overflow (digits contribute `rem * 10 + d`,
/// letters `'A'..='Z'` contribute `rem * 100 + (ch - 'A' + 10)`) and requires `rem == 1`.
pub struct Mod97ChecksumValidator;

impl Validator for Mod97ChecksumValidator {
    fn id(&self) -> &'static str {
        "checksum_mod97"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if !s.is_ascii()
            || s.len() < 3
            || !s.bytes().all(|b| b.is_ascii_alphanumeric())
            || all_same_char(&s)
        {
            return ValidationStatus::Invalid;
        }
        let mut rem: u32 = 0;
        for ch in s.bytes() {
            if ch.is_ascii_digit() {
                rem = (rem * 10 + u32::from(ch - b'0')) % 97;
            } else {
                let val = u32::from(ch - b'A' + 10);
                rem = (rem * 100 + val) % 97;
            }
        }
        if rem != 1 {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

/// Generic Verhoeff checksum validator for custom `veripii.toml` rules (`checksum = "verhoeff"`).
///
/// Strips non-digits, requires length >= 2, rejects repeated-digit sequences, and verifies Verhoeff.
pub struct VerhoeffChecksumValidator;

impl Validator for VerhoeffChecksumValidator {
    fn id(&self) -> &'static str {
        "checksum_verhoeff"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() < 2 || all_same_char(&d) || !verhoeff_check(&d) {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn ctx() -> ValidationContext<'static> {
        ValidationContext {
            line_bytes: b"",
            path: Path::new("test.txt"),
            has_context_keyword: true,
            match_start: None,
        }
    }

    #[test]
    fn luhn_checksum_validator() {
        let v = LuhnChecksumValidator;
        assert_eq!(v.validate("79927398713", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("7992-7398-713", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("79927398714", &ctx()), ValidationStatus::Invalid);
        assert_eq!(v.validate("0000", &ctx()), ValidationStatus::Invalid);
        assert_eq!(v.validate("0", &ctx()), ValidationStatus::Invalid);
    }

    #[test]
    fn mod11_checksum_validator() {
        let v = Mod11ChecksumValidator;
        // Body "123456" -> right-to-left weights 2,3,4,5,6,7:
        // 6*2 + 5*3 + 4*4 + 3*5 + 2*6 + 1*7 = 12 + 15 + 16 + 15 + 12 + 7 = 77.
        // 77 % 11 == 0 -> check digit '0'.
        assert_eq!(v.validate("1234560", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("123-456-0", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("1234561", &ctx()), ValidationStatus::Invalid);
        // Check digit 'X' (10):
        // Body "1234561" -> weights 2..=7: 1*2 + 6*3 + 5*4 + 4*5 + 3*6 + 2*7 + 1*2 = 2+18+20+20+18+14+2 = 94?
        // Simpler: body "1" -> 1*2 = 2; need check = 9 -> "19" valid.
        // Body "10" -> 0*2 + 1*3 = 3; need check = 8 -> "108" valid.
        // Body "01" -> 1*2 + 0*3 = 2; need check = 9.
        // For check = 'X' (10), need weighted_sum % 11 == 1.
        // Body "6" -> 6*2 = 12 ≡ 1 (mod 11) -> "6X" valid!
        assert_eq!(v.validate("6X", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("6x", &ctx()), ValidationStatus::Valid);
        // Body with non-digit rejected
        assert_eq!(v.validate("A234560", &ctx()), ValidationStatus::Invalid);
        // Too short or repeated
        assert_eq!(v.validate("0", &ctx()), ValidationStatus::Invalid);
        assert_eq!(v.validate("0000", &ctx()), ValidationStatus::Invalid);
        // Very long input (20,000 digits) must not overflow:
        // 19,999 = 3333 * 6 + 1; cycle sum = 27 % 11 = 5; 3333 * 5 % 11 = 0; + 1*2 = 2 -> check 9
        let long_valid = format!("{}9", "1".repeat(19_999));
        let long_invalid = format!("{}8", "1".repeat(19_999));
        assert_eq!(v.validate(&long_valid, &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate(&long_invalid, &ctx()), ValidationStatus::Invalid);
    }

    #[test]
    fn mod97_checksum_validator() {
        let v = Mod97ChecksumValidator;
        // 123456789 % 97 = 39; 3900 % 97 = 20; check = 78 -> 12345678978 % 97 = 1
        assert_eq!(v.validate("12345678978", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("12345678979", &ctx()), ValidationStatus::Invalid);
        // Alphanumeric: "AB" -> 10, 11 -> 1011 % 97 = 41; 4100 % 97 = 26; check = 72 -> "AB72"
        assert_eq!(v.validate("AB72", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("ab-72", &ctx()), ValidationStatus::Valid);
        // Too short or repeated
        assert_eq!(v.validate("98", &ctx()), ValidationStatus::Invalid);
        assert_eq!(v.validate("1111", &ctx()), ValidationStatus::Invalid);
    }

    #[test]
    fn verhoeff_checksum_validator() {
        let v = VerhoeffChecksumValidator;
        // 2363 is a classic valid Verhoeff number (236 -> check digit 3)
        assert_eq!(v.validate("2363", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("2364", &ctx()), ValidationStatus::Invalid);
        assert_eq!(v.validate("0000", &ctx()), ValidationStatus::Invalid);
        assert_eq!(v.validate("0", &ctx()), ValidationStatus::Invalid);
    }
}
