use veripii_core::{ValidationContext, ValidationStatus, Validator};

use crate::{all_same_char, digits_only, luhn_check, normalize_alnum};

pub struct UsNpiValidator;

impl Validator for UsNpiValidator {
    fn id(&self) -> &'static str {
        "us_npi"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 10 || !matches!(d.as_bytes()[0], b'1' | b'2') {
            return ValidationStatus::Invalid;
        }
        let prefixed = format!("80840{d}");
        if !luhn_check(&prefixed) {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct UsMbiValidator;

fn is_mbi_letter(b: u8) -> bool {
    matches!(
        b,
        b'A' | b'C'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'R' | b'T'..=b'Y'
    )
}

fn is_mbi_alnum(b: u8) -> bool {
    b.is_ascii_digit() || is_mbi_letter(b)
}

impl Validator for UsMbiValidator {
    fn id(&self) -> &'static str {
        "us_mbi"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        let b = s.as_bytes();
        if b.len() != 11 {
            return ValidationStatus::Invalid;
        }
        let valid = matches!(b[0], b'1'..=b'9')
            && is_mbi_letter(b[1])
            && is_mbi_alnum(b[2])
            && b[3].is_ascii_digit()
            && is_mbi_letter(b[4])
            && is_mbi_alnum(b[5])
            && b[6].is_ascii_digit()
            && is_mbi_letter(b[7])
            && is_mbi_letter(b[8])
            && b[9].is_ascii_digit()
            && b[10].is_ascii_digit();
        if !valid {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct UsDeaValidator;

impl Validator for UsDeaValidator {
    fn id(&self) -> &'static str {
        "us_dea"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        let b = s.as_bytes();
        if b.len() != 9 {
            return ValidationStatus::Invalid;
        }
        let valid_first = matches!(b[0], b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z');
        let valid_second = b[1].is_ascii_uppercase() || b[1] == b'9';
        if !valid_first || !valid_second || !b[2..9].iter().all(|c| c.is_ascii_digit()) {
            return ValidationStatus::Invalid;
        }
        let d = |idx: usize| (b[idx] - b'0') as u32;
        let sum = d(2) + d(4) + d(6) + 2 * (d(3) + d(5) + d(7));
        if (sum % 10) != d(8) {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct BrCnsValidator;

impl Validator for BrCnsValidator {
    fn id(&self) -> &'static str {
        "br_cns"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 15 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        match d.as_bytes()[0] {
            b'1' | b'2' => {
                let sum: u32 = d[..11]
                    .bytes()
                    .enumerate()
                    .map(|(i, b)| ((b - b'0') as u32) * (15 - i as u32))
                    .sum();
                let mut dv = 11 - (sum % 11);
                if dv == 11 {
                    dv = 0;
                }
                let expected = if dv == 10 {
                    let mut dv2 = 11 - ((sum + 2) % 11);
                    if dv2 == 11 {
                        dv2 = 0;
                    }
                    format!("001{dv2}")
                } else {
                    format!("000{dv}")
                };
                if d[11..15] != expected {
                    return ValidationStatus::Invalid;
                }
            }
            b'7' | b'8' | b'9' => {
                let sum: u32 = d
                    .bytes()
                    .enumerate()
                    .map(|(i, b)| ((b - b'0') as u32) * (15 - i as u32))
                    .sum();
                if !sum.is_multiple_of(11) {
                    return ValidationStatus::Invalid;
                }
            }
            _ => return ValidationStatus::Invalid,
        }
        ValidationStatus::Valid
    }
}

pub struct BrCnhValidator;

impl Validator for BrCnhValidator {
    fn id(&self) -> &'static str {
        "br_cnh"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 11 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let digits: Vec<u32> = d.bytes().map(|b| (b - b'0') as u32).collect();
        let s1: u32 = digits[..9]
            .iter()
            .enumerate()
            .map(|(i, &x)| x * (9 - i as u32))
            .sum();
        let v1_raw = s1 % 11;
        let (v1, dsc) = if v1_raw >= 10 { (0, 2) } else { (v1_raw, 0) };
        if v1 != digits[9] {
            return ValidationStatus::Invalid;
        }
        let s2: u32 = digits[..9]
            .iter()
            .enumerate()
            .map(|(i, &x)| x * (i as u32 + 1))
            .sum();
        let mut v2 = (s2 % 11) as i32 - dsc;
        if v2 < 0 {
            v2 += 11;
        }
        if v2 >= 10 {
            v2 = 0;
        }
        if v2 as u32 != digits[10] {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct BrPisValidator;

impl Validator for BrPisValidator {
    fn id(&self) -> &'static str {
        "br_pis"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        const WEIGHTS: [u32; 10] = [3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
        let d = digits_only(candidate);
        if d.len() != 11 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let sum: u32 = d[..10]
            .bytes()
            .zip(WEIGHTS)
            .map(|(b, w)| ((b - b'0') as u32) * w)
            .sum();
        let rem = 11 - (sum % 11);
        let check = if rem >= 10 { 0 } else { rem };
        if check != (d.as_bytes()[10] - b'0') as u32 {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct BrCnpjValidator;

impl Validator for BrCnpjValidator {
    fn id(&self) -> &'static str {
        "br_cnpj"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        const W1: [u32; 12] = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
        const W2: [u32; 13] = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
        let d = digits_only(candidate);
        if d.len() != 14 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let digits: Vec<u32> = d.bytes().map(|b| (b - b'0') as u32).collect();
        let r1 = digits[..12].iter().zip(W1).map(|(x, w)| x * w).sum::<u32>() % 11;
        let c1 = if r1 < 2 { 0 } else { 11 - r1 };
        if c1 != digits[12] {
            return ValidationStatus::Invalid;
        }
        let r2 = digits[..13].iter().zip(W2).map(|(x, w)| x * w).sum::<u32>() % 11;
        let c2 = if r2 < 2 { 0 } else { 11 - r2 };
        if c2 != digits[13] {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct BrTituloEleitorValidator;

impl Validator for BrTituloEleitorValidator {
    fn id(&self) -> &'static str {
        "br_titulo_eleitor"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 12 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let uf: u32 = d[8..10].parse().unwrap_or(0);
        if !(1..=28).contains(&uf) {
            return ValidationStatus::Invalid;
        }
        let digits: Vec<u32> = d.bytes().map(|b| (b - b'0') as u32).collect();
        let s1: u32 = digits[..8]
            .iter()
            .enumerate()
            .map(|(i, &x)| x * (i as u32 + 2))
            .sum();
        let r1 = s1 % 11;
        let c1 = if r1 == 10 {
            0
        } else if r1 == 0 && matches!(uf, 1 | 2) {
            1
        } else {
            r1
        };
        if c1 != digits[10] {
            return ValidationStatus::Invalid;
        }
        let s2 = digits[8] * 7 + digits[9] * 8 + c1 * 9;
        let r2 = s2 % 11;
        let c2 = if r2 == 10 {
            0
        } else if r2 == 0 && matches!(uf, 1 | 2) {
            1
        } else {
            r2
        };
        if c2 != digits[11] {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct UkVatValidator;

impl Validator for UkVatValidator {
    fn id(&self) -> &'static str {
        "uk_vat"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        const WEIGHTS: [u32; 7] = [8, 7, 6, 5, 4, 3, 2];
        let s = normalize_alnum(candidate);
        if s.len() != 11 || !s.starts_with("GB") || !s[2..].bytes().all(|b| b.is_ascii_digit()) {
            return ValidationStatus::Invalid;
        }
        let d = &s[2..];
        if all_same_char(d) {
            return ValidationStatus::Invalid;
        }
        let sum: u32 = d[..7]
            .bytes()
            .zip(WEIGHTS)
            .map(|(b, w)| ((b - b'0') as u32) * w)
            .sum();
        let chk: u32 = d[7..9].parse().unwrap_or(u32::MAX);
        if !(sum + chk).is_multiple_of(97) && !(sum + chk + 55).is_multiple_of(97) {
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
    fn us_br_uk_validators() {
        assert_eq!(
            UsNpiValidator.validate("1234567893", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            UsNpiValidator.validate("1234567894", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            UsMbiValidator.validate("1EG4-TE5-MK72", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            UsMbiValidator.validate("1SG4-TE5-MK72", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            UsDeaValidator.validate("AB1234563", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            UsDeaValidator.validate("AB1234564", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            BrCnsValidator.validate("123456789010000", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            BrCnsValidator.validate("123456789010001", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            BrCnhValidator.validate("12345678900", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            BrCnhValidator.validate("12345678901", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            BrPisValidator.validate("120.56412.34-0", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            BrPisValidator.validate("120.56412.34-1", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            BrCnpjValidator.validate("11.222.333/0001-81", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            BrCnpjValidator.validate("11.222.333/0001-82", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            BrTituloEleitorValidator.validate("1234 5678 0396", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            BrTituloEleitorValidator.validate("1234 5678 0397", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            UkVatValidator.validate("GB123456782", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            UkVatValidator.validate("GB123456783", &ctx()),
            ValidationStatus::Invalid
        );
    }
}
