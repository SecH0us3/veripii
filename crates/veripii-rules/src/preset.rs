use std::fmt;
use std::str::FromStr;

use veripii_core::NameEmailLineMode;

/// Named scan profile combining rule selection and behavioral defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanPreset {
    PciDss,
    Gdpr,
    Hipaa,
    Strict,
}

/// Behavioral defaults applied by a [`ScanPreset`] when not explicitly
/// overridden by a config file or CLI flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PresetScanDefaults {
    pub warn_exit_code: bool,
    pub fail_on_inline_allow: bool,
    pub fail_on_skipped: bool,
    pub decode_base64: bool,
    pub scan_commit_trailers: bool,
    pub name_email_line: Option<NameEmailLineMode>,
}

const PCI_DSS_TOKENS: &[&str] = &["pci", "binary_dump"];
const GDPR_TOKENS: &[&str] = &[
    "eu",
    "uk",
    "id.mrz_td3",
    "id.mrz_td1",
    "pci",
    "contact",
    "binary_dump",
];
const HIPAA_TOKENS: &[&str] = &[
    "us",
    "pci",
    "contact",
    "id.mrz_td3",
    "id.mrz_td1",
    "binary_dump",
];

impl ScanPreset {
    pub const ALL: &'static [ScanPreset] = &[Self::PciDss, Self::Gdpr, Self::Hipaa, Self::Strict];

    /// Parses a preset name case-insensitively (`pci-dss`, `gdpr`, `hipaa`, `strict`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pci-dss" => Some(Self::PciDss),
            "gdpr" => Some(Self::Gdpr),
            "hipaa" => Some(Self::Hipaa),
            "strict" => Some(Self::Strict),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PciDss => "pci-dss",
            Self::Gdpr => "gdpr",
            Self::Hipaa => "hipaa",
            Self::Strict => "strict",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::PciDss => "Payment card & bank account identifiers (PCI + binary dumps)",
            Self::Gdpr => "EU/UK personal data, MRZ, PCI, contact/composite, and binary dumps",
            Self::Hipaa => {
                "US healthcare & Safe Harbor identifiers (US, PCI, contact, MRZ, binary dumps)"
            }
            Self::Strict => {
                "All rules + strict defaults (warn_exit_code, fail_on_inline_allow, fail_on_skipped, decode_base64, trailers, name_email_line=block)"
            }
        }
    }

    /// Rule selector tokens passed to `filter_analyzers_by_only_and_exclude`,
    /// or `None` when all built-in and custom rules should remain enabled.
    pub const fn only_tokens(self) -> Option<&'static [&'static str]> {
        match self {
            Self::PciDss => Some(PCI_DSS_TOKENS),
            Self::Gdpr => Some(GDPR_TOKENS),
            Self::Hipaa => Some(HIPAA_TOKENS),
            Self::Strict => None,
        }
    }

    pub const fn scan_defaults(self) -> PresetScanDefaults {
        match self {
            Self::PciDss | Self::Gdpr | Self::Hipaa => PresetScanDefaults {
                warn_exit_code: false,
                fail_on_inline_allow: false,
                fail_on_skipped: false,
                decode_base64: false,
                scan_commit_trailers: false,
                name_email_line: None,
            },
            Self::Strict => PresetScanDefaults {
                warn_exit_code: true,
                fail_on_inline_allow: true,
                fail_on_skipped: true,
                decode_base64: true,
                scan_commit_trailers: true,
                name_email_line: Some(NameEmailLineMode::Block),
            },
        }
    }
}

impl fmt::Display for ScanPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScanPreset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            format!("invalid preset '{s}' (expected 'pci-dss', 'gdpr', 'hipaa', or 'strict')")
        })
    }
}

/// Computes effective `--only` selector tokens from CLI `--only`, an optional
/// active [`ScanPreset`], and custom rule IDs defined in `veripii.toml`.
///
/// Explicit CLI `--only` takes precedence over any preset filter. When a
/// preset with a rule subset is active, custom rule IDs are appended so
/// user-defined `[[rules]]` remain active unless excluded via `--exclude`.
pub fn effective_only_tokens<I>(
    cli_only: &[String],
    preset: Option<ScanPreset>,
    custom_rule_ids: I,
) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    if !cli_only.is_empty() {
        return cli_only.to_vec();
    }
    let Some(preset) = preset else {
        return Vec::new();
    };
    let Some(tokens) = preset.only_tokens() else {
        return Vec::new();
    };
    let mut out: Vec<String> = tokens.iter().map(|s| (*s).to_string()).collect();
    out.extend(custom_rule_ids);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{filter_analyzers_by_only_and_exclude, load_default_rules_and_categories};

    #[test]
    fn parses_all_presets_case_insensitively_and_rejects_unknown() {
        for (input, expected) in [
            ("pci-dss", ScanPreset::PciDss),
            ("PCI-DSS", ScanPreset::PciDss),
            (" gdpr ", ScanPreset::Gdpr),
            ("HIPAA", ScanPreset::Hipaa),
            ("Strict", ScanPreset::Strict),
        ] {
            assert_eq!(ScanPreset::parse(input), Some(expected));
        }
        assert_eq!(ScanPreset::parse("sox"), None);
        assert!("invalid".parse::<ScanPreset>().is_err());
    }

    #[test]
    fn preset_tokens_resolve_expected_rules() {
        let (cats, all_rules) = load_default_rules_and_categories();

        // pci-dss: pci.pan yes, contact.email and us.ssn_dashed no
        let pci_tokens = effective_only_tokens(&[], Some(ScanPreset::PciDss), std::iter::empty());
        let pci = filter_analyzers_by_only_and_exclude(all_rules.clone(), &cats, &pci_tokens, &[])
            .unwrap();
        assert!(pci.rules.iter().any(|r| r.id == "pci.pan"));
        assert!(!pci.rules.iter().any(|r| r.id == "contact.email"));
        assert!(!pci.rules.iter().any(|r| r.id == "us.ssn_dashed"));
        assert!(!pci.enabled_binary_rules.is_empty());

        // gdpr: eu.de_steuer_id, uk.nhs, contact.email yes; us.ssn_dashed, jp.my_number no
        let gdpr_tokens = effective_only_tokens(&[], Some(ScanPreset::Gdpr), std::iter::empty());
        let gdpr =
            filter_analyzers_by_only_and_exclude(all_rules.clone(), &cats, &gdpr_tokens, &[])
                .unwrap();
        assert!(gdpr.rules.iter().any(|r| r.id == "eu.de_steuer_id"));
        assert!(gdpr.rules.iter().any(|r| r.id == "uk.nhs"));
        assert!(gdpr.rules.iter().any(|r| r.id == "contact.email"));
        assert!(!gdpr.rules.iter().any(|r| r.id == "us.ssn_dashed"));
        assert!(!gdpr.rules.iter().any(|r| r.id == "jp.my_number"));
        assert!(!gdpr.enabled_composite_rules.is_empty());

        // hipaa: us.npi, us.mbi, us.ssn_dashed, contact.special_category_gdpr yes;
        // eu.de_steuer_id, ru.oms, uk.nhs no
        let hipaa_tokens = effective_only_tokens(&[], Some(ScanPreset::Hipaa), std::iter::empty());
        let hipaa =
            filter_analyzers_by_only_and_exclude(all_rules.clone(), &cats, &hipaa_tokens, &[])
                .unwrap();
        assert!(hipaa.rules.iter().any(|r| r.id == "us.npi"));
        assert!(hipaa.rules.iter().any(|r| r.id == "us.mbi"));
        assert!(hipaa.rules.iter().any(|r| r.id == "us.ssn_dashed"));
        assert!(
            hipaa
                .rules
                .iter()
                .any(|r| r.id == "contact.special_category_gdpr")
        );
        assert!(!hipaa.rules.iter().any(|r| r.id == "eu.de_steuer_id"));
        assert!(!hipaa.rules.iter().any(|r| r.id == "ru.oms"));
        assert!(!hipaa.rules.iter().any(|r| r.id == "uk.nhs"));

        // strict: all rules + all 5 strict bool flags + name_email_line = Block
        let strict_tokens =
            effective_only_tokens(&[], Some(ScanPreset::Strict), std::iter::empty());
        let strict =
            filter_analyzers_by_only_and_exclude(all_rules.clone(), &cats, &strict_tokens, &[])
                .unwrap();
        assert_eq!(strict.rules.len(), all_rules.len());
        let d = ScanPreset::Strict.scan_defaults();
        assert!(d.warn_exit_code);
        assert!(d.fail_on_inline_allow);
        assert!(d.fail_on_skipped);
        assert!(d.decode_base64);
        assert!(d.scan_commit_trailers);
        assert_eq!(d.name_email_line, Some(NameEmailLineMode::Block));
    }

    #[test]
    fn custom_rules_are_preserved_under_preset_unless_cli_only_is_used() {
        let tokens = effective_only_tokens(
            &[],
            Some(ScanPreset::PciDss),
            vec!["custom.mrn".to_string()],
        );
        assert_eq!(tokens, vec!["pci", "binary_dump", "custom.mrn"]);

        let cli_override = effective_only_tokens(
            &["email".to_string()],
            Some(ScanPreset::PciDss),
            vec!["custom.mrn".to_string()],
        );
        assert_eq!(cli_override, vec!["email"]);
    }
}
