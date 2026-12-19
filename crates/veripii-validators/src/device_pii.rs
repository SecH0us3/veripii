use std::net::Ipv4Addr;

use veripii_core::{ValidationContext, ValidationStatus, Validator};

use crate::{all_same_char, digits_only, normalize_alnum};

pub struct VinValidator;

fn vin_translit(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'A' | b'J' => Some(1),
        b'B' | b'K' | b'S' => Some(2),
        b'C' | b'L' | b'T' => Some(3),
        b'D' | b'M' | b'U' => Some(4),
        b'E' | b'N' | b'V' => Some(5),
        b'F' | b'W' => Some(6),
        b'G' | b'P' | b'X' => Some(7),
        b'H' | b'Y' => Some(8),
        b'R' | b'Z' => Some(9),
        _ => None,
    }
}

impl Validator for VinValidator {
    fn id(&self) -> &'static str {
        "vin"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        const WEIGHTS: [u32; 17] = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2];
        let s = normalize_alnum(candidate);
        if s.len() != 17 || all_same_char(&s) {
            return ValidationStatus::Invalid;
        }
        let b = s.as_bytes();
        let mut sum = 0u32;
        for (i, (&ch, &w)) in b.iter().zip(&WEIGHTS).enumerate() {
            let Some(val) = vin_translit(ch) else {
                return ValidationStatus::Invalid;
            };
            if i != 8 {
                sum += val * w;
            }
        }
        let rem = sum % 11;
        let expected = if rem == 10 { b'X' } else { b'0' + rem as u8 };
        if b[8] != expected {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct BankingPinValidator;

impl Validator for BankingPinValidator {
    fn id(&self) -> &'static str {
        "banking_pin"
    }

    fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus {
        if !ctx.has_context_keyword {
            return ValidationStatus::Invalid;
        }
        let d = digits_only(candidate);
        if !(4..=6).contains(&d.len()) {
            return ValidationStatus::Invalid;
        }
        if all_same_char(&d)
            || matches!(
                d.as_str(),
                "0000" | "1234" | "4321" | "000000" | "123456" | "654321"
            )
        {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct ImsiValidator;

impl Validator for ImsiValidator {
    fn id(&self) -> &'static str {
        "imsi"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let d = digits_only(candidate);
        if d.len() != 15 || all_same_char(&d) {
            return ValidationStatus::Invalid;
        }
        let mcc: u32 = d[0..3].parse().unwrap_or(0);
        if !(202..=750).contains(&mcc) {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct MacAddressValidator;

impl Validator for MacAddressValidator {
    fn id(&self) -> &'static str {
        "mac_address"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let hex: String = candidate
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if hex.len() != 12 {
            return ValidationStatus::Invalid;
        }
        if hex == "000000000000"
            || hex == "FFFFFFFFFFFF"
            || hex.starts_with("01005E")
            || hex.starts_with("DEADBEEF")
        {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct PublicIpv4Validator;

impl Validator for PublicIpv4Validator {
    fn id(&self) -> &'static str {
        "public_ipv4"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let Ok(ip) = candidate.trim().parse::<Ipv4Addr>() else {
            return ValidationStatus::Invalid;
        };
        let o = ip.octets();
        // RFC 5737 TEST-NET-1/2/3
        if (o[0] == 192 && o[1] == 0 && o[2] == 2)
            || (o[0] == 198 && o[1] == 51 && o[2] == 100)
            || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        {
            return ValidationStatus::SyntheticTest;
        }
        // CGNAT 100.64.0.0/10
        let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
        if ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_broadcast()
            || ip.is_multicast()
            || is_cgnat
            || o[0] == 0
            || o[0] >= 240
        {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct GpsCoordsValidator;

impl Validator for GpsCoordsValidator {
    fn id(&self) -> &'static str {
        "gps_coords"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let mut nums: Vec<(f64, usize)> = Vec::new();
        for tok in candidate.split(|c: char| !c.is_ascii_digit() && c != '.' && c != '-') {
            if tok.is_empty() || !tok.contains('.') {
                continue;
            }
            if let Ok(val) = tok.parse::<f64>()
                && let Some((_, frac)) = tok.split_once('.')
            {
                nums.push((val, frac.len()));
            }
        }
        if nums.len() < 2 {
            return ValidationStatus::Invalid;
        }
        let (lat, lat_frac) = nums[0];
        let (lon, lon_frac) = nums[1];
        if !(-90.0..=90.0).contains(&lat)
            || !(-180.0..=180.0).contains(&lon)
            || (lat == 0.0 && lon == 0.0)
            || (lat_frac < 4 && lon_frac < 4)
        {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

pub struct DobValidator;

impl Validator for DobValidator {
    fn id(&self) -> &'static str {
        "dob"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let parts: Vec<u32> = candidate
            .split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.parse::<u32>().ok())
            .collect();
        if parts.len() < 3 {
            return ValidationStatus::Invalid;
        }
        let n = parts.len();
        let (a, b, c) = (parts[n - 3], parts[n - 2], parts[n - 1]);
        let max_year = current_utc_year();
        let valid_ymd =
            (1900..=max_year).contains(&a) && (1..=12).contains(&b) && (1..=31).contains(&c);
        let valid_dmy =
            (1..=31).contains(&a) && (1..=12).contains(&b) && (1900..=max_year).contains(&c);
        if !valid_ymd && !valid_dmy {
            return ValidationStatus::Invalid;
        }
        ValidationStatus::Valid
    }
}

fn current_utc_year() -> u32 {
    let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return 2026;
    };
    let days = (dur.as_secs() / 86_400) as i64 + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let doe = (days - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    year.max(2026) as u32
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
    fn device_and_hibp_validators() {
        assert_eq!(
            VinValidator.validate("1M8GDM9AXKP042788", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            VinValidator.validate("1M8GDM9A1KP042788", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            BankingPinValidator.validate("7391", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            BankingPinValidator.validate("1234", &ctx()),
            ValidationStatus::SyntheticTest
        );

        assert_eq!(
            ImsiValidator.validate("310150123456789", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            ImsiValidator.validate("999150123456789", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            MacAddressValidator.validate("A4:5E:60:C1:22:33", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            MacAddressValidator.validate("00:00:00:00:00:00", &ctx()),
            ValidationStatus::SyntheticTest
        );

        assert_eq!(
            PublicIpv4Validator.validate("8.8.8.8", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            PublicIpv4Validator.validate("192.168.1.10", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            PublicIpv4Validator.validate("203.0.113.42", &ctx()),
            ValidationStatus::SyntheticTest
        );

        assert_eq!(
            GpsCoordsValidator.validate("latitude=52.520008, longitude=13.404954", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            GpsCoordsValidator.validate("latitude=95.520008, longitude=13.404954", &ctx()),
            ValidationStatus::Invalid
        );

        assert_eq!(
            DobValidator.validate("dob=1985-07-09", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            DobValidator.validate("dob=1985-13-09", &ctx()),
            ValidationStatus::Invalid
        );
    }
}
