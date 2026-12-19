#![forbid(unsafe_code)]

use veripii_core::{ValidationContext, ValidationStatus, Validator};

use crate::{all_same_char, digits_only, normalize_alnum};

/// Australian Tax File Number (TFN) validator (8- or 9-digit mod-11 check).
pub struct AuTfnValidator;

impl Validator for AuTfnValidator {
    fn id(&self) -> &'static str {
        "au_tfn"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if !matches!(d.len(), 8 | 9) {
            return ValidationStatus::Invalid;
        }
        // ATO-published dummy/test TFNs (some repeated-digit ones fail mod-11 by design).
        if matches!(
            d.as_str(),
            "123456782" | "000000000" | "111111111" | "333333333" | "444444444" | "888888888"
        ) {
            return ValidationStatus::SyntheticTest;
        }
        if all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let weights: &[u32] = if d.len() == 9 {
            &[1, 4, 3, 7, 5, 8, 6, 9, 10]
        } else {
            &[10, 7, 8, 4, 6, 3, 5, 1]
        };
        let sum: u32 = d
            .bytes()
            .zip(weights.iter())
            .map(|(b, &w)| u32::from(b - b'0') * w)
            .sum();
        if !sum.is_multiple_of(11) {
            return ValidationStatus::Invalid;
        }
        if d == "987654321" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

/// Australian Medicare card number validator (10 or 11 digits, mod-10 check).
pub struct AuMedicareValidator;

impl Validator for AuMedicareValidator {
    fn id(&self) -> &'static str {
        "au_medicare"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if !matches!(d.len(), 10 | 11) {
            return ValidationStatus::Invalid;
        }
        if matches!(d.as_str(), "2123456701" | "2000000001")
            || (d.len() == 11
                && d.starts_with("2123456701")
                && matches!(d.as_bytes()[10], b'1'..=b'9'))
        {
            return ValidationStatus::SyntheticTest;
        }
        if all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let b = d.as_bytes();
        if !matches!(b[0], b'2'..=b'6') || !matches!(b[9], b'1'..=b'9') {
            return ValidationStatus::Invalid;
        }
        if d.len() == 11 && !matches!(b[10], b'1'..=b'9') {
            return ValidationStatus::Invalid;
        }
        const WEIGHTS: [u32; 8] = [1, 3, 7, 9, 1, 3, 7, 9];
        let sum: u32 = b[..8]
            .iter()
            .zip(WEIGHTS.iter())
            .map(|(&ch, &w)| u32::from(ch - b'0') * w)
            .sum();
        if u32::from(b[8] - b'0') != sum % 10 {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

/// Indian Permanent Account Number (PAN) validator (strictly uppercase).
pub struct InPanValidator;

impl Validator for InPanValidator {
    fn id(&self) -> &'static str {
        "in_pan"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        if matches!(
            candidate,
            "ABCDE1234F" | "AAAAA1234A" | "AAAAA0000A" | "ABCPV1234D"
        ) {
            return ValidationStatus::SyntheticTest;
        }
        if !candidate.is_ascii() || candidate.len() != 10 {
            return ValidationStatus::Invalid;
        }
        let b = candidate.as_bytes();
        if !b[0..3].iter().all(|c| c.is_ascii_uppercase())
            || !matches!(
                b[3],
                b'A' | b'B' | b'C' | b'F' | b'G' | b'H' | b'L' | b'J' | b'P' | b'T'
            )
            || !b[4].is_ascii_uppercase()
            || !b[5..9].iter().all(|c| c.is_ascii_digit())
            || !b[9].is_ascii_uppercase()
        {
            return ValidationStatus::Invalid;
        }
        if &candidate[5..9] == "0000" {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

/// Singapore NRIC / FIN validator (mod-11 with prefix offset and lookup table).
pub struct SgNricValidator;

impl Validator for SgNricValidator {
    fn id(&self) -> &'static str {
        "sg_nric"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if !s.is_ascii() || s.len() != 9 {
            return ValidationStatus::Invalid;
        }
        let b = s.as_bytes();
        if !b[1..8].iter().all(|c| c.is_ascii_digit()) || !b[8].is_ascii_uppercase() {
            return ValidationStatus::Invalid;
        }
        let (offset, table): (u32, &[u8; 11]) = match b[0] {
            b'S' => (0, b"JZIHGFEDCBA"),
            b'T' => (4, b"JZIHGFEDCBA"),
            b'F' => (0, b"XWUTRQPNMLK"),
            b'G' => (4, b"XWUTRQPNMLK"),
            b'M' => (3, b"XWUTRQPNJLK"),
            _ => return ValidationStatus::Invalid,
        };
        const WEIGHTS: [u32; 7] = [2, 7, 6, 5, 4, 3, 2];
        let sum: u32 = b[1..8]
            .iter()
            .zip(WEIGHTS.iter())
            .map(|(&ch, &w)| u32::from(ch - b'0') * w)
            .sum();
        let rem = ((sum + offset) % 11) as usize;
        if table[rem] != b[8] {
            return ValidationStatus::Invalid;
        }
        if &s[1..8] == "1234567" || all_same_char(&s[1..8]) {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

/// Japanese My Number (Individual Number) validator (12 digits, mod-11 check).
pub struct JpMyNumberValidator;

fn has_digit_boundary(candidate: &str, ctx: &ValidationContext<'_>) -> bool {
    let line_bytes = ctx.line_bytes;
    if line_bytes.is_empty() {
        return true;
    }
    let Some(start) = ctx.match_start else {
        return true;
    };
    let b = candidate.as_bytes();
    let Some(end) = start.checked_add(b.len()) else {
        return false;
    };
    if line_bytes.get(start..end) != Some(b) {
        return false;
    }
    let left_ok = start == 0 || !line_bytes[start - 1].is_ascii_digit();
    let right_ok = end >= line_bytes.len() || !line_bytes[end].is_ascii_digit();
    left_ok && right_ok
}

impl Validator for JpMyNumberValidator {
    fn id(&self) -> &'static str {
        "jp_my_number"
    }

    fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus {
        if !has_digit_boundary(candidate, ctx) {
            return ValidationStatus::Invalid;
        }
        let d = digits_only(candidate);
        if d.len() != 12 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        const WEIGHTS: [u32; 11] = [6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
        let b = d.as_bytes();
        let sum: u32 = b[..11]
            .iter()
            .zip(WEIGHTS.iter())
            .map(|(&ch, &w)| u32::from(ch - b'0') * w)
            .sum();
        let r = sum % 11;
        let expected = if r <= 1 { 0 } else { 11 - r };
        if u32::from(b[11] - b'0') != expected {
            return ValidationStatus::Invalid;
        }
        if matches!(d.as_str(), "123456789018" | "012345678902") {
            return ValidationStatus::SyntheticTest;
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
    fn au_tfn_valid_invalid_synthetic() {
        let v = AuTfnValidator;
        // 9-digit valid
        assert_eq!(v.validate("865 432 102", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("865432102", &ctx()), ValidationStatus::Valid);
        // 8-digit valid
        assert_eq!(v.validate("12345677", &ctx()), ValidationStatus::Valid);
        // Invalid checksum
        assert_eq!(v.validate("865432103", &ctx()), ValidationStatus::Invalid);
        assert_eq!(v.validate("12345678", &ctx()), ValidationStatus::Invalid);
        // 987654321 fails mod-11 (207 % 11 == 9) -> Invalid
        assert_eq!(v.validate("987654321", &ctx()), ValidationStatus::Invalid);
        // all_same_char (non-ATO) -> Invalid
        assert_eq!(v.validate("222222222", &ctx()), ValidationStatus::Invalid);
        assert_eq!(v.validate("55555555", &ctx()), ValidationStatus::Invalid);
        // ATO synthetic test numbers
        for s in [
            "123456782",
            "000000000",
            "111111111",
            "333333333",
            "444444444",
            "888888888",
        ] {
            assert_eq!(
                v.validate(s, &ctx()),
                ValidationStatus::SyntheticTest,
                "{s}"
            );
        }
    }

    #[test]
    fn au_medicare_valid_invalid_synthetic() {
        let v = AuMedicareValidator;
        assert_eq!(v.validate("3456 78908 1", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("34567890812", &ctx()), ValidationStatus::Valid);
        // Invalid check digit
        assert_eq!(v.validate("3456789091", &ctx()), ValidationStatus::Invalid);
        // Invalid first digit (not 2..=6)
        assert_eq!(v.validate("1456789081", &ctx()), ValidationStatus::Invalid);
        // Invalid issue number (0)
        assert_eq!(v.validate("3456789080", &ctx()), ValidationStatus::Invalid);
        // Invalid 11th digit (0)
        assert_eq!(v.validate("34567890810", &ctx()), ValidationStatus::Invalid);
        // all_same_char
        assert_eq!(v.validate("2222222222", &ctx()), ValidationStatus::Invalid);
        // Synthetic
        assert_eq!(
            v.validate("2123456701", &ctx()),
            ValidationStatus::SyntheticTest
        );
        assert_eq!(
            v.validate("2000000001", &ctx()),
            ValidationStatus::SyntheticTest
        );
        for d in '1'..='9' {
            let s = format!("2123456701{d}");
            assert_eq!(
                v.validate(&s, &ctx()),
                ValidationStatus::SyntheticTest,
                "{s}"
            );
        }
    }

    #[test]
    fn in_pan_valid_invalid_synthetic() {
        let v = InPanValidator;
        for valid_type in ['A', 'B', 'C', 'F', 'G', 'H', 'L', 'J', 'P', 'T'] {
            let pan = format!("BNZ{valid_type}M2501F");
            assert_eq!(v.validate(&pan, &ctx()), ValidationStatus::Valid, "{pan}");
        }
        // Lowercase rejected
        assert_eq!(v.validate("bnzpm2501f", &ctx()), ValidationStatus::Invalid);
        // Invalid 4th char
        assert_eq!(v.validate("BNZDM2501F", &ctx()), ValidationStatus::Invalid);
        // 0000 rejected
        assert_eq!(v.validate("BNZPM0000F", &ctx()), ValidationStatus::Invalid);
        // Synthetic
        for s in ["ABCDE1234F", "AAAAA1234A", "AAAAA0000A", "ABCPV1234D"] {
            assert_eq!(
                v.validate(s, &ctx()),
                ValidationStatus::SyntheticTest,
                "{s}"
            );
        }
    }

    #[test]
    fn sg_nric_all_prefixes_and_m_index_8() {
        let v = SgNricValidator;
        // S: offset 0, table JZIHGFEDCBA. 7654321 -> sum 126 % 11 = 5 -> 'F'
        assert_eq!(v.validate("S7654321F", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("s7654321f", &ctx()), ValidationStatus::Valid);
        // T: offset 4, table JZIHGFEDCBA. 7654321 -> (126+4)%11 = 9 -> 'B'
        assert_eq!(v.validate("T7654321B", &ctx()), ValidationStatus::Valid);
        // F: offset 0, table XWUTRQPNMLK. 7654321 -> 5 -> 'Q'
        assert_eq!(v.validate("F7654321Q", &ctx()), ValidationStatus::Valid);
        // G: offset 4, table XWUTRQPNMLK. 7654321 -> 9 -> 'L'
        assert_eq!(v.validate("G7654321L", &ctx()), ValidationStatus::Valid);
        // M: offset 3, table XWUTRQPNJLK, index 8 -> 'J'.
        // Need (sum + 3) % 11 == 8 => sum % 11 == 5. 7654321 has sum 126 (126 % 11 == 5).
        assert_eq!(v.validate("M7654321J", &ctx()), ValidationStatus::Valid);
        // Invalid check letter
        assert_eq!(v.validate("M7654321M", &ctx()), ValidationStatus::Invalid);
        assert_eq!(v.validate("S7654321A", &ctx()), ValidationStatus::Invalid);
        // Invalid prefix
        assert_eq!(v.validate("A7654321F", &ctx()), ValidationStatus::Invalid);
        // Synthetic: body 1234567 and all_same_char
        assert_eq!(
            v.validate("S1234567D", &ctx()),
            ValidationStatus::SyntheticTest
        );
        assert_eq!(
            v.validate("S0000000J", &ctx()),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn jp_my_number_branches_and_synthetic() {
        let v = JpMyNumberValidator;
        // r >= 2 branch: 98765432109 -> sum 228, r = 8, expected = 11 - 8 = 3
        assert_eq!(
            v.validate("9876 5432 1093", &ctx()),
            ValidationStatus::Valid
        );
        // r == 0 branch: 00000000019 -> 1*3 + 9*2 = 21? No, 21%11=10.
        // 00000000023 -> 2*3 + 3*2 = 12%11=1.
        // 00000000014 -> 1*3 + 4*2 = 11, r = 0 -> expected = 0
        assert_eq!(v.validate("000000000140", &ctx()), ValidationStatus::Valid);
        // r == 1 branch: 00000000023 -> 2*3 + 3*2 = 12, r = 1 -> expected = 0
        assert_eq!(v.validate("000000000230", &ctx()), ValidationStatus::Valid);
        // Invalid check digit
        assert_eq!(
            v.validate("987654321094", &ctx()),
            ValidationStatus::Invalid
        );
        // all_same_char
        assert_eq!(
            v.validate("000000000000", &ctx()),
            ValidationStatus::Invalid
        );
        // Synthetic
        assert_eq!(
            v.validate("123456789018", &ctx()),
            ValidationStatus::SyntheticTest
        );
        // 012345678902 fails mod-11 (r=8 -> expected 3 != 2)
        assert_eq!(
            v.validate("012345678902", &ctx()),
            ValidationStatus::Invalid
        );
        // Digit boundary checks via ctx.line_bytes and ctx.match_start
        let attached_line = concat!("個人番号", "987654", "321093");
        let attached_ctx = ValidationContext {
            line_bytes: attached_line.as_bytes(),
            path: Path::new("test.txt"),
            has_context_keyword: true,
            match_start: Some("個人番号".len()),
        };
        assert_eq!(
            v.validate(concat!("987654", "321093"), &attached_ctx),
            ValidationStatus::Valid
        );
        let leading_digit_ctx = ValidationContext {
            line_bytes: b"my_number=0987654321093",
            path: Path::new("test.txt"),
            has_context_keyword: true,
            match_start: Some("my_number=0".len()),
        };
        assert_eq!(
            v.validate("987654321093", &leading_digit_ctx),
            ValidationStatus::Invalid
        );
        let trailing_digit_ctx = ValidationContext {
            line_bytes: b"my_number=9876543210939",
            path: Path::new("test.txt"),
            has_context_keyword: true,
            match_start: Some("my_number=".len()),
        };
        assert_eq!(
            v.validate("987654321093", &trailing_digit_ctx),
            ValidationStatus::Invalid
        );
        let mixed_line = concat!("my_number=", "987654", "321093 ", "987654", "3210939");
        let standalone_ctx = ValidationContext {
            line_bytes: mixed_line.as_bytes(),
            path: Path::new("test.txt"),
            has_context_keyword: true,
            match_start: Some("my_number=".len()),
        };
        let embedded_ctx = ValidationContext {
            line_bytes: mixed_line.as_bytes(),
            path: Path::new("test.txt"),
            has_context_keyword: true,
            match_start: Some(concat!("my_number=", "987654", "321093 ").len()),
        };
        assert_eq!(
            v.validate(concat!("987654", "321093"), &standalone_ctx),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate(concat!("987654", "321093"), &embedded_ctx),
            ValidationStatus::Invalid
        );
    }
}
