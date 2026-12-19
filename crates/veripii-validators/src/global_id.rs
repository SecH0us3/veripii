use veripii_core::{ValidationContext, ValidationStatus, Validator};

use crate::{all_same_char, digits_only, luhn_check};

pub struct RuSnilsValidator;

impl Validator for RuSnilsValidator {
    fn id(&self) -> &'static str {
        "ru_snils"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 11 {
            return ValidationStatus::Invalid;
        }
        let num_part: u64 = d[..9].parse().unwrap_or(0);
        if num_part <= 1_001_998 {
            return ValidationStatus::Invalid;
        }
        let sum: u32 = d[..9]
            .bytes()
            .enumerate()
            .map(|(i, b)| ((b - b'0') as u32) * (9 - i as u32))
            .sum();
        let rem = sum % 101;
        let check = if rem >= 100 { 0 } else { rem };
        let expected: u32 = d[9..11].parse().unwrap_or(u32::MAX);
        if check != expected {
            return ValidationStatus::Invalid;
        }
        if d == "11223344595" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct RuInnValidator;

impl Validator for RuInnValidator {
    fn id(&self) -> &'static str {
        "ru_inn"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 12 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let digits: Vec<u32> = d.bytes().map(|b| (b - b'0') as u32).collect();
        let w11 = [7u32, 2, 4, 10, 3, 5, 9, 4, 6, 8];
        let c11 = (digits[..10]
            .iter()
            .zip(w11)
            .map(|(a, w)| a * w)
            .sum::<u32>()
            % 11)
            % 10;
        if c11 != digits[10] {
            return ValidationStatus::Invalid;
        }
        let w12 = [3u32, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
        let c12 = (digits[..11]
            .iter()
            .zip(w12)
            .map(|(a, w)| a * w)
            .sum::<u32>()
            % 11)
            % 10;
        if c12 != digits[11] {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct UaRnokppValidator;

impl Validator for UaRnokppValidator {
    fn id(&self) -> &'static str {
        "ua_rnokpp"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 10 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let days: u32 = d[..5].parse().unwrap_or(0);
        if !(1..=55_000).contains(&days) {
            return ValidationStatus::Invalid;
        }
        const WEIGHTS: [i32; 9] = [-1, 5, 7, 9, 4, 6, 10, 5, 7];
        let sum: i32 = d[..9]
            .bytes()
            .zip(WEIGHTS)
            .map(|(b, w)| ((b - b'0') as i32) * w)
            .sum();
        let check = sum.rem_euclid(11) % 10;
        if check != (d.as_bytes()[9] - b'0') as i32 {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct KzIinValidator;

impl Validator for KzIinValidator {
    fn id(&self) -> &'static str {
        "kz_iin"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 12 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let month: u32 = d[2..4].parse().unwrap_or(0);
        let day: u32 = d[4..6].parse().unwrap_or(0);
        let century_sex = (d.as_bytes()[6] - b'0') as u32;
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) || !(1..=6).contains(&century_sex)
        {
            return ValidationStatus::Invalid;
        }
        let digits: Vec<u32> = d.bytes().map(|b| (b - b'0') as u32).collect();
        let w1 = [1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let mut check = digits[..11].iter().zip(w1).map(|(a, w)| a * w).sum::<u32>() % 11;
        if check == 10 {
            let w2 = [3u32, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2];
            check = digits[..11].iter().zip(w2).map(|(a, w)| a * w).sum::<u32>() % 11;
        }
        if check == 10 || check != digits[11] {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct CaSinValidator;

impl Validator for CaSinValidator {
    fn id(&self) -> &'static str {
        "ca_sin"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 9 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        if matches!(d.as_bytes()[0], b'0' | b'8') && d != "046454286" {
            return ValidationStatus::Invalid;
        }
        if !luhn_check(&d) {
            return ValidationStatus::Invalid;
        }
        if d == "046454286" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct BrCpfValidator;

impl Validator for BrCpfValidator {
    fn id(&self) -> &'static str {
        "br_cpf"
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
            .map(|(i, &x)| x * (10 - i as u32))
            .sum();
        let c1 = ((s1 * 10) % 11) % 10;
        if c1 != digits[9] {
            return ValidationStatus::Invalid;
        }
        let s2: u32 = digits[..10]
            .iter()
            .enumerate()
            .map(|(i, &x)| x * (11 - i as u32))
            .sum();
        let c2 = ((s2 * 10) % 11) % 10;
        if c2 != digits[10] {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub(crate) fn verhoeff_check(digits: &str) -> bool {
    const D: [[usize; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const P: [[usize; 10]; 8] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ];

    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut c = 0usize;
    for (i, b) in digits.bytes().rev().enumerate() {
        let digit = (b - b'0') as usize;
        c = D[c][P[i % 8][digit]];
    }
    c == 0
}

pub struct InAadhaarValidator;

impl Validator for InAadhaarValidator {
    fn id(&self) -> &'static str {
        "in_aadhaar"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 12 || all_same_char(&d) || !matches!(d.as_bytes()[0], b'2'..=b'9') {
            return ValidationStatus::Invalid;
        }
        if !verhoeff_check(&d) {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct ChAhvValidator;

impl Validator for ChAhvValidator {
    fn id(&self) -> &'static str {
        "ch_ahv"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 13 || !d.starts_with("756") {
            return ValidationStatus::Invalid;
        }
        let sum: u32 = d[..12]
            .bytes()
            .enumerate()
            .map(|(i, b)| {
                let w = if i % 2 == 0 { 1 } else { 3 };
                ((b - b'0') as u32) * w
            })
            .sum();
        let check = (10 - (sum % 10)) % 10;
        if check != (d.as_bytes()[12] - b'0') as u32 {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct UkNhsValidator;

impl Validator for UkNhsValidator {
    fn id(&self) -> &'static str {
        "uk_nhs"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 10 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let sum: u32 = d[..9]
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

pub struct ImeiValidator;

impl Validator for ImeiValidator {
    fn id(&self) -> &'static str {
        "imei"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 15 || all_same_char(&d) || !luhn_check(&d) {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct RuOmsValidator;

impl Validator for RuOmsValidator {
    fn id(&self) -> &'static str {
        "ru_oms"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 16 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let b = d.as_bytes();
        let mut odd_num: u64 = 0;
        for &idx in &[14usize, 12, 10, 8, 6, 4, 2, 0] {
            odd_num = odd_num * 10 + u64::from(b[idx] - b'0');
        }
        let mut doubled = odd_num * 2;
        let mut sum: u32 = 0;
        while doubled > 0 {
            sum += (doubled % 10) as u32;
            doubled /= 10;
        }
        for &idx in &[13usize, 11, 9, 7, 5, 3, 1] {
            sum += u32::from(b[idx] - b'0');
        }
        let check = (10 - (sum % 10)) % 10;
        if check != u32::from(b[15] - b'0') {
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
    fn ru_and_cis_validators() {
        let snils = RuSnilsValidator;
        assert_eq!(
            snils.validate("159-753-842 23", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            snils.validate("159-753-842 24", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            snils.validate("112-233-445 95", &ctx()),
            ValidationStatus::SyntheticTest
        );

        let inn = RuInnValidator;
        assert_eq!(
            inn.validate("500100732259", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            inn.validate("500100732250", &ctx()),
            ValidationStatus::Invalid
        );

        let ua = UaRnokppValidator;
        assert_eq!(ua.validate("3141592650", &ctx()), ValidationStatus::Valid);
        assert_eq!(ua.validate("3141592651", &ctx()), ValidationStatus::Invalid);

        let kz = KzIinValidator;
        assert_eq!(kz.validate("900101300116", &ctx()), ValidationStatus::Valid);
        assert_eq!(
            kz.validate("900101300117", &ctx()),
            ValidationStatus::Invalid
        );
    }

    #[test]
    fn global_id_and_imei_validators() {
        let sin = CaSinValidator;
        assert_eq!(sin.validate("130-692-544", &ctx()), ValidationStatus::Valid);
        assert_eq!(
            sin.validate("130-692-545", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            sin.validate("046-454-286", &ctx()),
            ValidationStatus::SyntheticTest
        );

        let cpf = BrCpfValidator;
        assert_eq!(
            cpf.validate("529.982.247-25", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            cpf.validate("529.982.247-26", &ctx()),
            ValidationStatus::Invalid
        );

        let aadhaar = InAadhaarValidator;
        assert_eq!(
            aadhaar.validate("2345 6789 0124", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            aadhaar.validate("2345 6789 0125", &ctx()),
            ValidationStatus::Invalid
        );

        let ahv = ChAhvValidator;
        assert_eq!(
            ahv.validate("756.9217.0769.85", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            ahv.validate("756.9217.0769.86", &ctx()),
            ValidationStatus::Invalid
        );

        let nhs = UkNhsValidator;
        assert_eq!(
            nhs.validate("943 476 5919", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            nhs.validate("943 476 5910", &ctx()),
            ValidationStatus::Invalid
        );

        let imei = ImeiValidator;
        assert_eq!(
            imei.validate("490154203237518", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            imei.validate("490154203237519", &ctx()),
            ValidationStatus::Invalid
        );

        let oms = RuOmsValidator;
        assert_eq!(
            oms.validate("1234 5678 9012 3452", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            oms.validate("1234 5678 9012 3453", &ctx()),
            ValidationStatus::Invalid
        );
    }
}
