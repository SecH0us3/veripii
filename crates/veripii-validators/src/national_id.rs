use veripii_core::{ValidationContext, ValidationStatus, Validator};

use crate::{all_same_char, digits_only, luhn_check, normalize_alnum};

pub struct UsSsnValidator;

impl Validator for UsSsnValidator {
    fn id(&self) -> &'static str {
        "us_ssn"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 9 {
            return ValidationStatus::Invalid;
        }
        let area: u32 = d[..3].parse().unwrap_or(0);
        let group: u32 = d[3..5].parse().unwrap_or(0);
        let serial: u32 = d[5..].parse().unwrap_or(0);
        if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
            return ValidationStatus::Invalid;
        }
        if matches!(
            d.as_str(),
            "123456789" | "987654321" | "078051120" | "219099999" | "457555462"
        ) || all_same_char(&d)
        {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct UsItinValidator;

impl Validator for UsItinValidator {
    fn id(&self) -> &'static str {
        "us_itin"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 9 || !d.starts_with('9') {
            return ValidationStatus::Invalid;
        }
        let middle: u32 = d[3..5].parse().unwrap_or(0);
        let valid_middle = (50..=65).contains(&middle)
            || (70..=88).contains(&middle)
            || (90..=92).contains(&middle)
            || (94..=99).contains(&middle);
        if !valid_middle || &d[5..] == "0000" {
            return ValidationStatus::Invalid;
        }
        if d == "900700001" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct DeSteuerIdValidator;

impl Validator for DeSteuerIdValidator {
    fn id(&self) -> &'static str {
        "de_steuer_id"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 11 || d.starts_with('0') {
            return ValidationStatus::Invalid;
        }
        // Первые 10 цифр: ровно одна цифра встречается 2 или 3 раза, но не подряд 3 раза
        let mut counts = [0u8; 10];
        for b in d[..10].bytes() {
            counts[(b - b'0') as usize] += 1;
        }
        let multi: Vec<u8> = counts.iter().copied().filter(|&c| c > 1).collect();
        if multi.len() != 1 || !matches!(multi[0], 2 | 3) {
            return ValidationStatus::Invalid;
        }
        if multi[0] == 3
            && d.as_bytes()[..10]
                .windows(3)
                .any(|w| w[0] == w[1] && w[1] == w[2])
        {
            return ValidationStatus::Invalid;
        }
        // ISO 7064 Mod 11, 10
        let mut product: u32 = 10;
        for b in d[..10].bytes() {
            let digit = (b - b'0') as u32;
            let mut sum = (digit + product) % 10;
            if sum == 0 {
                sum = 10;
            }
            product = (sum * 2) % 11;
        }
        let mut check = 11 - product;
        if check == 10 {
            check = 0;
        }
        if check != (d.as_bytes()[10] - b'0') as u32 {
            return ValidationStatus::Invalid;
        }
        if d == "12345678911" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct DeRvnrValidator;

impl Validator for DeRvnrValidator {
    fn id(&self) -> &'static str {
        "de_rvnr"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if s.len() != 12 {
            return ValidationStatus::Invalid;
        }
        let b = s.as_bytes();
        if !b[..8].iter().all(|c| c.is_ascii_digit())
            || !b[8].is_ascii_uppercase()
            || !b[9..].iter().all(|c| c.is_ascii_digit())
        {
            return ValidationStatus::Invalid;
        }
        let day: u32 = s[2..4].parse().unwrap_or(0);
        let month: u32 = s[4..6].parse().unwrap_or(0);
        if !(1..=31).contains(&day) || !(1..=12).contains(&month) {
            return ValidationStatus::Invalid;
        }
        let letter_val = (b[8] - b'A' + 1) as u32;
        let mut expanded = String::with_capacity(13);
        expanded.push_str(&s[..8]);
        expanded.push_str(&format!("{letter_val:02}"));
        expanded.push_str(&s[9..11]);
        let weights = [2u32, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1];
        let sum: u32 = expanded
            .bytes()
            .zip(weights)
            .map(|(ch, w)| {
                let prod = (ch - b'0') as u32 * w;
                (prod / 10) + (prod % 10)
            })
            .sum();
        if (sum % 10) != (b[11] - b'0') as u32 {
            return ValidationStatus::Invalid;
        }
        if s == "65170839J003" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct FrNirValidator;

impl Validator for FrNirValidator {
    fn id(&self) -> &'static str {
        "fr_nir"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if !s.is_ascii() || s.len() != 15 {
            return ValidationStatus::Invalid;
        }
        let sex = s.as_bytes()[0];
        if !matches!(sex, b'1' | b'2' | b'3' | b'4' | b'7' | b'8') {
            return ValidationStatus::Invalid;
        }
        let dept = &s[5..7];
        let base_str = if dept == "2A" {
            format!("{}19{}", &s[..5], &s[7..13])
        } else if dept == "2B" {
            format!("{}18{}", &s[..5], &s[7..13])
        } else {
            s[..13].to_string()
        };
        let Ok(base) = base_str.parse::<u64>() else {
            return ValidationStatus::Invalid;
        };
        let Ok(key) = s[13..15].parse::<u64>() else {
            return ValidationStatus::Invalid;
        };
        if !(1..=97).contains(&key) || (97 - (base % 97)) != key {
            return ValidationStatus::Invalid;
        }
        if s == "185057800608491" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct UkNinoValidator;

impl Validator for UkNinoValidator {
    fn id(&self) -> &'static str {
        "uk_nino"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if !s.is_ascii() || s.len() != 9 {
            return ValidationStatus::Invalid;
        }
        let b = s.as_bytes();
        let first = b[0] as char;
        let second = b[1] as char;
        let suffix = b[8] as char;
        if matches!(first, 'D' | 'F' | 'I' | 'Q' | 'U' | 'V')
            || matches!(second, 'D' | 'F' | 'I' | 'O' | 'Q' | 'U' | 'V')
            || !matches!(suffix, 'A'..='D')
            || !b[2..8].iter().all(|c| c.is_ascii_digit())
        {
            return ValidationStatus::Invalid;
        }
        let prefix = &s[..2];
        if matches!(prefix, "BG" | "GB" | "NK" | "KN" | "TN" | "NT" | "ZZ") {
            return ValidationStatus::Invalid;
        }
        if prefix == "AA" && &s[2..8] == "123456" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct EsDniNieValidator;

impl Validator for EsDniNieValidator {
    fn id(&self) -> &'static str {
        "es_dni_nie"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if !s.is_ascii() || s.len() != 9 {
            return ValidationStatus::Invalid;
        }
        let first = s.as_bytes()[0];
        let num_str = match first {
            b'X' => format!("0{}", &s[1..8]),
            b'Y' => format!("1{}", &s[1..8]),
            b'Z' => format!("2{}", &s[1..8]),
            b'K' | b'L' | b'M' => s[1..8].to_string(),
            b'0'..=b'9' => s[..8].to_string(),
            _ => return ValidationStatus::Invalid,
        };
        let Ok(num) = num_str.parse::<usize>() else {
            return ValidationStatus::Invalid;
        };
        const TABLE: &[u8] = b"TRWAGMYFPDXBNJZSQVHLCKE";
        if TABLE[num % 23] != s.as_bytes()[8] {
            return ValidationStatus::Invalid;
        }
        if s == "12345678Z" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct ItCodiceFiscaleValidator;

impl Validator for ItCodiceFiscaleValidator {
    fn id(&self) -> &'static str {
        "it_codice_fiscale"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let s = normalize_alnum(candidate);
        if !s.is_ascii() || s.len() != 16 {
            return ValidationStatus::Invalid;
        }
        let b = s.as_bytes();
        if !b[..6].iter().all(|c| c.is_ascii_uppercase())
            || !b[6..8].iter().all(|c| c.is_ascii_digit())
            || !b[8].is_ascii_uppercase()
            || !b[9..11].iter().all(|c| c.is_ascii_digit())
            || !b[11].is_ascii_uppercase()
            || !b[12..15].iter().all(|c| c.is_ascii_digit())
            || !b[15].is_ascii_uppercase()
        {
            return ValidationStatus::Invalid;
        }
        let mut sum: u32 = 0;
        for (idx, &ch) in b[..15].iter().enumerate() {
            sum += if idx % 2 == 0 {
                cf_odd_value(ch)
            } else {
                cf_even_value(ch)
            };
        }
        let expected = b'A' + (sum % 26) as u8;
        if b[15] != expected {
            return ValidationStatus::Invalid;
        }
        if s == "RSSMRA85M01H501Q" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

fn cf_even_value(ch: u8) -> u32 {
    if ch.is_ascii_digit() {
        (ch - b'0') as u32
    } else {
        (ch - b'A') as u32
    }
}

fn cf_odd_value(ch: u8) -> u32 {
    match ch {
        b'0' | b'A' => 1,
        b'1' | b'B' => 0,
        b'2' | b'C' => 5,
        b'3' | b'D' => 7,
        b'4' | b'E' => 9,
        b'5' | b'F' => 13,
        b'6' | b'G' => 15,
        b'7' | b'H' => 17,
        b'8' | b'I' => 19,
        b'9' | b'J' => 21,
        b'K' => 2,
        b'L' => 4,
        b'M' => 18,
        b'N' => 20,
        b'O' => 11,
        b'P' => 3,
        b'Q' => 6,
        b'R' => 8,
        b'S' => 12,
        b'T' => 14,
        b'U' => 16,
        b'V' => 10,
        b'W' => 22,
        b'X' => 25,
        b'Y' => 24,
        b'Z' => 23,
        _ => 0,
    }
}

pub struct PlPeselValidator;

impl Validator for PlPeselValidator {
    fn id(&self) -> &'static str {
        "pl_pesel"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 11 {
            return ValidationStatus::Invalid;
        }
        let month_raw: u32 = d[2..4].parse().unwrap_or(0);
        let day: u32 = d[4..6].parse().unwrap_or(0);
        let month = month_raw % 20;
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return ValidationStatus::Invalid;
        }
        let weights = [1u32, 3, 7, 9, 1, 3, 7, 9, 1, 3];
        let sum: u32 = d[..10]
            .bytes()
            .zip(weights)
            .map(|(b, w)| (b - b'0') as u32 * w)
            .sum();
        let check = (10 - (sum % 10)) % 10;
        if check != (d.as_bytes()[10] - b'0') as u32 {
            return ValidationStatus::Invalid;
        }
        if d == "44051401359" || all_same_char(&d) {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct NlBsnValidator;

impl Validator for NlBsnValidator {
    fn id(&self) -> &'static str {
        "nl_bsn"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 9 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let weights: [i32; 9] = [9, 8, 7, 6, 5, 4, 3, 2, -1];
        let sum: i32 = d
            .bytes()
            .zip(weights)
            .map(|(b, w)| (b - b'0') as i32 * w)
            .sum();
        if sum <= 0 || sum % 11 != 0 {
            return ValidationStatus::Invalid;
        }
        if d == "111222333" || d == "999999990" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct SePersonnummerValidator;

impl Validator for SePersonnummerValidator {
    fn id(&self) -> &'static str {
        "se_personnummer"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        let ten = if d.len() == 12 {
            &d[2..]
        } else if d.len() == 10 {
            &d[..]
        } else {
            return ValidationStatus::Invalid;
        };
        let month: u32 = ten[2..4].parse().unwrap_or(0);
        let day: u32 = ten[4..6].parse().unwrap_or(0);
        let effective_day = if day > 60 { day - 60 } else { day };
        if !(1..=12).contains(&month) || !(1..=31).contains(&effective_day) {
            return ValidationStatus::Invalid;
        }
        if !luhn_check(ten) {
            return ValidationStatus::Invalid;
        }
        if ten == "8112189876" {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct MrzTd3Validator;

fn mrz_char_val(b: u8) -> Option<u32> {
    match b {
        b'<' => Some(0),
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'A'..=b'Z' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

fn mrz_check_digit(slice: &[u8]) -> Option<u8> {
    const WEIGHTS: [u32; 3] = [7, 3, 1];
    let mut sum = 0u32;
    for (idx, &b) in slice.iter().enumerate() {
        let v = mrz_char_val(b)?;
        sum += v * WEIGHTS[idx % 3];
    }
    Some(b'0' + (sum % 10) as u8)
}

impl Validator for MrzTd3Validator {
    fn id(&self) -> &'static str {
        "mrz_td3"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let b = candidate.as_bytes();
        if b.len() != 44 {
            return ValidationStatus::Invalid;
        }
        if !b
            .iter()
            .all(|&c| c == b'<' || c.is_ascii_digit() || c.is_ascii_uppercase())
        {
            return ValidationStatus::Invalid;
        }
        if mrz_check_digit(&b[0..9]) != Some(b[9]) {
            return ValidationStatus::Invalid;
        }
        let birth_mm: u32 = candidate[15..17].parse().unwrap_or(0);
        let birth_dd: u32 = candidate[17..19].parse().unwrap_or(0);
        if !(1..=12).contains(&birth_mm) || !(1..=31).contains(&birth_dd) {
            return ValidationStatus::Invalid;
        }
        if mrz_check_digit(&b[13..19]) != Some(b[19]) {
            return ValidationStatus::Invalid;
        }
        if !matches!(b[20], b'M' | b'F' | b'<') {
            return ValidationStatus::Invalid;
        }
        let exp_mm: u32 = candidate[23..25].parse().unwrap_or(0);
        let exp_dd: u32 = candidate[25..27].parse().unwrap_or(0);
        if !(1..=12).contains(&exp_mm) || !(1..=31).contains(&exp_dd) {
            return ValidationStatus::Invalid;
        }
        if mrz_check_digit(&b[21..27]) != Some(b[27]) {
            return ValidationStatus::Invalid;
        }
        let opt_all_fill = b[28..42].iter().all(|&c| c == b'<');
        if !(opt_all_fill && b[42] == b'<') && mrz_check_digit(&b[28..42]) != Some(b[42]) {
            return ValidationStatus::Invalid;
        }

        let mut composite = Vec::with_capacity(39);
        composite.extend_from_slice(&b[0..10]);
        composite.extend_from_slice(&b[13..20]);
        composite.extend_from_slice(&b[21..43]);
        if mrz_check_digit(&composite) != Some(b[43]) {
            return ValidationStatus::Invalid;
        }

        if matches!(
            candidate,
            "L898902C36UTO7408122F1204159ZE184226B<<<<<10"
                | "L898902C<3UTO6908061F9406236ZE184226B<<<<<14"
        ) {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct MrzTd1Validator;

impl Validator for MrzTd1Validator {
    fn id(&self) -> &'static str {
        "mrz_td1"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let b = candidate.as_bytes();
        if b.len() != 30 {
            return ValidationStatus::Invalid;
        }
        if !b
            .iter()
            .all(|&c| c == b'<' || c.is_ascii_digit() || c.is_ascii_uppercase())
        {
            return ValidationStatus::Invalid;
        }
        let birth_mm: u32 = candidate[2..4].parse().unwrap_or(0);
        let birth_dd: u32 = candidate[4..6].parse().unwrap_or(0);
        if !(1..=12).contains(&birth_mm) || !(1..=31).contains(&birth_dd) {
            return ValidationStatus::Invalid;
        }
        if mrz_check_digit(&b[0..6]) != Some(b[6]) {
            return ValidationStatus::Invalid;
        }
        if !matches!(b[7], b'M' | b'F' | b'<') {
            return ValidationStatus::Invalid;
        }
        let exp_mm: u32 = candidate[10..12].parse().unwrap_or(0);
        let exp_dd: u32 = candidate[12..14].parse().unwrap_or(0);
        if !(1..=12).contains(&exp_mm) || !(1..=31).contains(&exp_dd) {
            return ValidationStatus::Invalid;
        }
        if mrz_check_digit(&b[8..14]) != Some(b[14]) {
            return ValidationStatus::Invalid;
        }
        if !b[15].is_ascii_uppercase()
            || !(b[16].is_ascii_uppercase() || b[16] == b'<')
            || !(b[17].is_ascii_uppercase() || b[17] == b'<')
        {
            return ValidationStatus::Invalid;
        }
        if !b[18..29].contains(&b'<') || !b[29].is_ascii_digit() {
            return ValidationStatus::Invalid;
        }
        if candidate == "7408122F1204159UTO<<<<<<<<<<<6" {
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
    fn us_ssn_and_itin() {
        let ssn = UsSsnValidator;
        assert_eq!(ssn.validate("123-45-6780", &ctx()), ValidationStatus::Valid);
        assert_eq!(
            ssn.validate("666-12-3456", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            ssn.validate("123-45-6789", &ctx()),
            ValidationStatus::SyntheticTest
        );

        let itin = UsItinValidator;
        assert_eq!(
            itin.validate("912-70-1234", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            itin.validate("812-70-1234", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            itin.validate("900-70-0001", &ctx()),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn de_steuer_id_and_rvnr() {
        let st = DeSteuerIdValidator;
        assert_eq!(st.validate("86095742719", &ctx()), ValidationStatus::Valid);
        assert_eq!(
            st.validate("86095742718", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            st.validate("12345678911", &ctx()),
            ValidationStatus::SyntheticTest
        );

        let rvnr = DeRvnrValidator;
        assert_eq!(
            rvnr.validate("12 050784 M 015", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            rvnr.validate("12 050784 M 019", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            rvnr.validate("65170839J003", &ctx()),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn fr_nir_and_corsica() {
        let v = FrNirValidator;
        // 2 90 03 2A 123 456 -> 2900319123456 % 97 = 3 -> 97-3 = 94
        assert_eq!(
            v.validate("2 90 03 2A 123 456 94", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate("2 90 03 2A 123 456 99", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            v.validate("185057800608491", &ctx()),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn uk_nino_es_dni_it_cf() {
        let uk = UkNinoValidator;
        assert_eq!(
            uk.validate("QQ 12 34 56 C", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            uk.validate("AB 12 34 56 C", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            uk.validate("AA 12 34 56 A", &ctx()),
            ValidationStatus::SyntheticTest
        );

        let es = EsDniNieValidator;
        assert_eq!(es.validate("X1234567L", &ctx()), ValidationStatus::Valid);
        assert_eq!(es.validate("X1234567A", &ctx()), ValidationStatus::Invalid);
        assert_eq!(
            es.validate("12345678Z", &ctx()),
            ValidationStatus::SyntheticTest
        );

        let it = ItCodiceFiscaleValidator;
        assert_eq!(
            it.validate("VRDGPP80A01H501U", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            it.validate("VRDGPP80A01H501A", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            it.validate("RSSMRA85M01H501Q", &ctx()),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn pl_pesel_nl_bsn_se_personnummer() {
        let pl = PlPeselValidator;
        assert_eq!(pl.validate("90010112349", &ctx()), ValidationStatus::Valid);
        assert_eq!(
            pl.validate("90010112340", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            pl.validate("44051401359", &ctx()),
            ValidationStatus::SyntheticTest
        );

        let nl = NlBsnValidator;
        assert_eq!(nl.validate("123456782", &ctx()), ValidationStatus::Valid);
        assert_eq!(nl.validate("123456783", &ctx()), ValidationStatus::Invalid);
        assert_eq!(
            nl.validate("111222333", &ctx()),
            ValidationStatus::SyntheticTest
        );

        let se = SePersonnummerValidator;
        assert_eq!(
            se.validate("19850709-9805", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            se.validate("19850709-9806", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            se.validate("811218-9876", &ctx()),
            ValidationStatus::SyntheticTest
        );
    }

    #[test]
    fn mrz_td3_valid_invalid_synthetic() {
        let mrz = MrzTd3Validator;
        assert_eq!(
            mrz.validate("AB12345671D<<8507099M3012316<<<<<<<<<<<<<<06", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            mrz.validate("AB12345672D<<8507099M3012316<<<<<<<<<<<<<<06", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            mrz.validate("L898902C36UTO7408122F1204159ZE184226B<<<<<10", &ctx()),
            ValidationStatus::SyntheticTest
        );

        let td1 = MrzTd1Validator;
        assert_eq!(
            td1.validate("8507099M3012316D<<<<<<<<<<<<<2", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            td1.validate("8507090M3012316D<<<<<<<<<<<<<2", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            td1.validate("7408122F1204159UTO<<<<<<<<<<<6", &ctx()),
            ValidationStatus::SyntheticTest
        );

        let es = EsDniNieValidator;
        assert_eq!(es.validate("K1234567L", &ctx()), ValidationStatus::Valid);
    }

    #[test]
    fn stage0b_item17_non_ascii_does_not_panic() {
        assert_eq!(
            FrNirValidator.validate("18505Ж80060849", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            EsDniNieValidator.validate("Ж12345678", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            UkNinoValidator.validate("АБ123456В", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            ItCodiceFiscaleValidator.validate("АБВГДЕ12Ж34З567И", &ctx()),
            ValidationStatus::Invalid
        );
    }

    #[test]
    fn de_steuer_id_rejects_three_consecutive_identical_digits() {
        // 11123456786 has a valid ISO 7064 Mod 11,10 check digit (6) and digit '1' three times
        // in the first 10 positions, but consecutively, which Steuer-IdNr forbids.
        assert_eq!(
            DeSteuerIdValidator.validate("11123456786", &ctx()),
            ValidationStatus::Invalid
        );
    }
}
