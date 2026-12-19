use veripii_core::{ValidationContext, ValidationStatus, Validator};

use crate::{all_same_char, digits_only, luhn_check, normalize_alnum};

pub struct EuEhicValidator;

impl Validator for EuEhicValidator {
    fn id(&self) -> &'static str {
        "eu_ehic"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 20 || !d.starts_with("80") || !luhn_check(&d) {
            return ValidationStatus::Invalid;
        }
        let valid_country = matches!(
            &d[2..5],
            "276"
                | "250"
                | "528"
                | "724"
                | "380"
                | "826"
                | "040"
                | "056"
                | "616"
                | "752"
                | "756"
                | "620"
                | "372"
                | "208"
                | "246"
                | "578"
        );
        if !valid_country {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct DeKvnrValidator;

impl Validator for DeKvnrValidator {
    fn id(&self) -> &'static str {
        "de_kvnr"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if s.len() != 10 {
            return ValidationStatus::Invalid;
        }
        let b = s.as_bytes();
        if !b[0].is_ascii_uppercase() || !b[1..].iter().all(|c| c.is_ascii_digit()) {
            return ValidationStatus::Invalid;
        }
        let letter_val = (b[0] - b'A' + 1) as u32;
        let expanded = format!("{letter_val:02}{}", &s[1..9]);
        let sum: u32 = expanded
            .bytes()
            .enumerate()
            .map(|(i, ch)| {
                let w = if i % 2 == 0 { 1 } else { 2 };
                let p = (ch - b'0') as u32 * w;
                (p / 10) + (p % 10)
            })
            .sum();
        if (sum % 10) != (b[9] - b'0') as u32 {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct EsNussValidator;

impl Validator for EsNussValidator {
    fn id(&self) -> &'static str {
        "es_nuss"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 12 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let pp: u64 = d[0..2].parse().unwrap_or(0);
        if !(1..=53).contains(&pp) && pp != 66 {
            return ValidationStatus::Invalid;
        }
        let b: u64 = d[2..10].parse().unwrap_or(0);
        let cc: u64 = d[10..12].parse().unwrap_or(u64::MAX);
        let n = if b < 10_000_000 {
            pp * 10_000_000 + b
        } else {
            pp * 100_000_000 + b
        };
        if (n % 97) != cc {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct NlBtwValidator;

impl Validator for NlBtwValidator {
    fn id(&self) -> &'static str {
        "nl_btw"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if s.len() != 14 || !s.starts_with("NL") || s.as_bytes()[11] != b'B' {
            return ValidationStatus::Invalid;
        }
        if !s[2..11].bytes().all(|b| b.is_ascii_digit())
            || !s[12..14].bytes().all(|b| b.is_ascii_digit())
        {
            return ValidationStatus::Invalid;
        }
        // ISO 7064 mod 97: N=23, L=21, B=11
        let expanded = format!("2321{}11{}", &s[2..11], &s[12..14]);
        let mut rem = 0u32;
        for b in expanded.bytes() {
            rem = (rem * 10 + (b - b'0') as u32) % 97;
        }
        if rem != 1 {
            return ValidationStatus::Invalid;
        }
        if s == "NL000099998B57" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct ItPartitaIvaValidator;

impl Validator for ItPartitaIvaValidator {
    fn id(&self) -> &'static str {
        "it_piva"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 11 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let prov: u32 = d[7..10].parse().unwrap_or(0);
        if !matches!(prov, 1..=100 | 120 | 121 | 888 | 999) {
            return ValidationStatus::Invalid;
        }
        let sum: u32 = d[..10]
            .bytes()
            .enumerate()
            .map(|(i, b)| {
                let v = (b - b'0') as u32;
                if i % 2 == 0 {
                    v
                } else {
                    let dbl = v * 2;
                    if dbl > 9 { dbl - 9 } else { dbl }
                }
            })
            .sum();
        let check = (10 - (sum % 10)) % 10;
        if check != (d.as_bytes()[10] - b'0') as u32 {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct FrSirenValidator;

impl Validator for FrSirenValidator {
    fn id(&self) -> &'static str {
        "fr_siren"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        match d.len() {
            9 => {
                if !luhn_check(&d) {
                    return ValidationStatus::Invalid;
                }
            }
            14 => {
                if !luhn_check(&d[..9]) || !luhn_check(&d) {
                    return ValidationStatus::Invalid;
                }
            }
            _ => return ValidationStatus::Invalid,
        }
        ValidationStatus::Valid
    }
}

pub struct UkDvlaValidator;

impl Validator for UkDvlaValidator {
    fn id(&self) -> &'static str {
        "uk_dvla"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if s.len() != 16 {
            return ValidationStatus::Invalid;
        }
        let b = s.as_bytes();
        let valid_surname = b[0..5].iter().all(|&c| c.is_ascii_uppercase() || c == b'9');
        let valid_dob_digits = b[5..11].iter().all(|c| c.is_ascii_digit());
        let valid_initials = b[11..13]
            .iter()
            .all(|&c| c.is_ascii_uppercase() || c == b'9');
        let valid_tail = b[13].is_ascii_digit() && b[14..16].iter().all(|c| c.is_ascii_uppercase());
        if !valid_surname || !valid_dob_digits || !valid_initials || !valid_tail {
            return ValidationStatus::Invalid;
        }
        let month_raw: u32 = s[6..8].parse().unwrap_or(0);
        let month = month_raw % 50;
        let day: u32 = s[8..10].parse().unwrap_or(0);
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct UkUtrValidator;

impl Validator for UkUtrValidator {
    fn id(&self) -> &'static str {
        "uk_utr"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        const WEIGHTS: [u32; 9] = [6, 7, 8, 9, 10, 5, 4, 3, 2];
        const CHECK_TABLE: [u32; 11] = [2, 1, 9, 8, 7, 6, 5, 4, 3, 2, 1];

        let d = digits_only(candidate);
        if d.len() != 10 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let sum: u32 = d[1..10]
            .bytes()
            .zip(WEIGHTS)
            .map(|(b, w)| ((b - b'0') as u32) * w)
            .sum();
        let check = CHECK_TABLE[(sum % 11) as usize];
        if check != (d.as_bytes()[0] - b'0') as u32 {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct UkChiValidator;

impl Validator for UkChiValidator {
    fn id(&self) -> &'static str {
        "uk_chi"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 10 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let day: u32 = d[0..2].parse().unwrap_or(0);
        let month: u32 = d[2..4].parse().unwrap_or(0);
        if !(1..=31).contains(&day) || !(1..=12).contains(&month) {
            return ValidationStatus::Invalid;
        }
        let sum: u32 = d[0..9]
            .bytes()
            .enumerate()
            .map(|(i, b)| ((b - b'0') as u32) * (10 - i as u32))
            .sum();
        let rem = 11 - (sum % 11);
        let check = if rem == 11 {
            0
        } else if rem == 10 {
            return ValidationStatus::Invalid;
        } else {
            rem
        };
        if check != (d.as_bytes()[9] - b'0') as u32 {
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
    fn eu_extended_validators() {
        assert_eq!(
            EuEhicValidator.validate("80276001234567890127", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            EuEhicValidator.validate("80276001234567890128", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            DeKvnrValidator.validate("A123456780", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            DeKvnrValidator.validate("A123456781", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            EsNussValidator.validate("281234567840", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            EsNussValidator.validate("281234567841", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            NlBtwValidator.validate("NL123456789B13", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            NlBtwValidator.validate("NL123456789B14", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            NlBtwValidator.validate("NL000099998B57", &ctx()),
            ValidationStatus::SyntheticTest
        );

        assert_eq!(
            ItPartitaIvaValidator.validate("12345670157", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            ItPartitaIvaValidator.validate("12345670158", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            FrSirenValidator.validate("552100554", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            FrSirenValidator.validate("55210055400013", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            FrSirenValidator.validate("552100555", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            UkDvlaValidator.validate("SMITH807095AB9CD", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            UkDvlaValidator.validate("SMITH899095AB9CD", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            UkUtrValidator.validate("1123456789", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            UkUtrValidator.validate("2123456789", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            UkChiValidator.validate("1205851232", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            UkChiValidator.validate("1205851233", &ctx()),
            ValidationStatus::Invalid
        );
    }
}
