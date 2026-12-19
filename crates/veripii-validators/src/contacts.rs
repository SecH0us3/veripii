use veripii_core::{ValidationContext, ValidationStatus, Validator};

use crate::{all_same_char, digits_only};

pub struct EmailValidator;

const SYNTHETIC_DOMAINS: &[&str] = &[
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "test.com",
    "invalid",
];

const ASSET_RETINA_PREFIXES: &[&str] = &["1x.", "2x.", "3x.", "4x."];

const NON_EMAIL_FILE_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "webp", "svg", "gif", "ico", "bmp", "tiff", "css", "scss", "less", "js",
    "ts", "tsx", "jsx", "mjs", "cjs", "map", "woff", "woff2", "ttf", "otf", "eot", "mp4", "mp3",
    "wav", "webm", "wasm", "json", "yaml", "yml", "xml", "html", "htm", "txt", "pdf", "zip", "gz",
    "tar", "rar", "7z", "exe", "dll", "dylib", "class", "pyc", "go", "cs", "java", "cpp", "hpp",
    "c", "h", "lock", "log", "bak", "sql", "csv", "toml", "ini", "env",
];

impl Validator for EmailValidator {
    fn id(&self) -> &'static str {
        "email"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let lower = candidate.trim().to_ascii_lowercase();
        let Some((local, domain)) = lower.split_once('@') else {
            return ValidationStatus::Invalid;
        };
        if local.is_empty() || !domain.contains('.') {
            return ValidationStatus::Invalid;
        }
        let tld = domain.rsplit('.').next().unwrap_or("");
        if ASSET_RETINA_PREFIXES.iter().any(|p| domain.starts_with(p))
            || NON_EMAIL_FILE_EXTENSIONS.contains(&tld)
        {
            return ValidationStatus::Invalid;
        }
        if SYNTHETIC_DOMAINS
            .iter()
            .any(|d| domain == *d || domain.ends_with(&format!(".{d}")))
            || local.starts_with("noreply")
            || local.starts_with("no-reply")
        {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

pub struct PhoneE164Validator;

impl Validator for PhoneE164Validator {
    fn id(&self) -> &'static str {
        "phone_e164"
    }

    fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
        let trimmed = candidate.trim();
        let body = trimmed.strip_prefix('+').unwrap_or(trimmed);
        if is_iso_date_like(body) {
            return ValidationStatus::Invalid;
        }
        if body.contains([' ', '-']) {
            let single_digit_groups = body
                .split([' ', '-'])
                .filter(|g| !g.is_empty() && g.len() == 1)
                .count();
            if single_digit_groups >= 3 {
                return ValidationStatus::Invalid;
            }
        }
        let d = digits_only(candidate);
        if !(8..=15).contains(&d.len()) {
            return ValidationStatus::Invalid;
        }
        if all_same_char(&d) || d.starts_with("1555") {
            return ValidationStatus::SyntheticTest;
        }
        ValidationStatus::Valid
    }
}

fn is_iso_date_like(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' || !b[..10].is_ascii() {
        return false;
    }
    if b.len() > 10 && b[10].is_ascii_digit() {
        return false;
    }
    let (Ok(y), Ok(m), Ok(d)) = (
        s[0..4].parse::<u32>(),
        s[5..7].parse::<u32>(),
        s[8..10].parse::<u32>(),
    ) else {
        return false;
    };
    (1900..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn ctx() -> ValidationContext<'static> {
        ValidationContext {
            line_bytes: b"",
            path: Path::new("test.txt"),
            has_context_keyword: false,
            match_start: None,
        }
    }

    #[test]
    fn email_valid_invalid_synthetic() {
        let v = EmailValidator;
        assert_eq!(
            v.validate("alice.smith@acme-corp.io", &ctx()),
            ValidationStatus::Valid
        );
        assert_eq!(
            v.validate("not-an-email", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            v.validate("user@example.com", &ctx()),
            ValidationStatus::SyntheticTest
        );
        assert_eq!(
            v.validate("percent_business@2x.dda25fe7166287f1.png", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            v.validate("permanent_block@1x.2c617d5cc3f0072d.webp", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(
            v.validate("bundle@3x.min.js", &ctx()),
            ValidationStatus::Invalid
        );
        assert_eq!(v.validate("icon@2x.svg", &ctx()), ValidationStatus::Invalid);
        assert_eq!(
            v.validate("styles@1x.css", &ctx()),
            ValidationStatus::Invalid
        );
        // P1-8: real ccTLDs (.rs, .md, .py, .so) must not be rejected as file extensions
        for addr in ["ivan@firma.rs", "user@site.md", "dev@org.py", "info@gov.so"] {
            assert_eq!(
                v.validate(addr, &ctx()),
                ValidationStatus::Valid,
                "{addr} must be Valid"
            );
        }
    }

    #[test]
    fn phone_e164_valid_invalid_synthetic() {
        let v = PhoneE164Validator;
        assert_eq!(v.validate("+491701234567", &ctx()), ValidationStatus::Valid);
        assert_eq!(v.validate("+1234", &ctx()), ValidationStatus::Invalid);
        assert_eq!(
            v.validate("+15550199999", &ctx()),
            ValidationStatus::SyntheticTest
        );
        // Non-ASCII byte straddling index 10 must not panic in is_iso_date_like.
        assert_eq!(v.validate("+2024-01-1Ж", &ctx()), ValidationStatus::Invalid);
    }
}
