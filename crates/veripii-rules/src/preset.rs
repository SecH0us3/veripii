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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{VeripiiConfig, apply_config};
    use crate::{filter_analyzers_with_preset, load_default_rules_and_categories};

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
        let pci = filter_analyzers_with_preset(
            all_rules.clone(),
            &cats,
            &[],
            Some(ScanPreset::PciDss),
            &[],
            &[],
        )
        .unwrap();
        assert!(pci.rules.iter().any(|r| r.id == "pci.pan"));
        assert!(!pci.rules.iter().any(|r| r.id == "contact.email"));
        assert!(!pci.rules.iter().any(|r| r.id == "us.ssn_dashed"));
        assert!(!pci.enabled_binary_rules.is_empty());

        // gdpr: eu.de_steuer_id, uk.nhs, contact.email yes; us.ssn_dashed, jp.my_number no
        let gdpr = filter_analyzers_with_preset(
            all_rules.clone(),
            &cats,
            &[],
            Some(ScanPreset::Gdpr),
            &[],
            &[],
        )
        .unwrap();
        assert!(gdpr.rules.iter().any(|r| r.id == "eu.de_steuer_id"));
        assert!(gdpr.rules.iter().any(|r| r.id == "uk.nhs"));
        assert!(gdpr.rules.iter().any(|r| r.id == "contact.email"));
        assert!(!gdpr.rules.iter().any(|r| r.id == "us.ssn_dashed"));
        assert!(!gdpr.rules.iter().any(|r| r.id == "jp.my_number"));
        assert!(!gdpr.enabled_composite_rules.is_empty());

        // hipaa: us.npi, us.mbi, us.ssn_dashed, contact.special_category_gdpr yes;
        // eu.de_steuer_id, ru.oms, uk.nhs no
        let hipaa = filter_analyzers_with_preset(
            all_rules.clone(),
            &cats,
            &[],
            Some(ScanPreset::Hipaa),
            &[],
            &[],
        )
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
        let strict = filter_analyzers_with_preset(
            all_rules.clone(),
            &cats,
            &[],
            Some(ScanPreset::Strict),
            &[],
            &[],
        )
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
    fn custom_rule_ids_colliding_with_selectors_do_not_shadow_preset_rules() {
        // 1) preset = "hipaa" + [[rules]] id = "us" must keep all built-in us.* rules AND custom "us"
        let (mut cats, mut rules) = load_default_rules_and_categories();
        let cfg = VeripiiConfig::from_toml_str(
            r#"
[scan]
preset = "hipaa"

[[rules]]
id = "us"
category = "national_id"
pattern = '\bUS-CUSTOM-[0-9]{4}\b'
"#,
        )
        .unwrap();
        apply_config(&cfg, &mut cats, &mut rules).unwrap();
        let custom_ids: Vec<String> = cfg.rules.iter().map(|r| r.id.clone()).collect();
        let hipaa = filter_analyzers_with_preset(
            rules,
            &cats,
            &[],
            Some(ScanPreset::Hipaa),
            &custom_ids,
            &[],
        )
        .unwrap();
        for expected in [
            "us",
            "us.ssn_dashed",
            "us.ssn_plain",
            "us.itin",
            "us.npi",
            "us.mbi",
            "us.dea",
        ] {
            assert!(
                hipaa.rules.iter().any(|r| r.id == expected),
                "expected '{expected}' to be active under hipaa"
            );
        }

        // 2) preset = "pci-dss" + [[rules]] id = "contact" (category = "national_id")
        // must include custom "contact" without enabling built-in contact.* rules
        let (mut cats, mut rules) = load_default_rules_and_categories();
        let cfg = VeripiiConfig::from_toml_str(
            r#"
[scan]
preset = "pci-dss"

[[rules]]
id = "contact"
category = "national_id"
pattern = '\bCUST-CONTACT-[0-9]{4}\b'
"#,
        )
        .unwrap();
        apply_config(&cfg, &mut cats, &mut rules).unwrap();
        let custom_ids: Vec<String> = cfg.rules.iter().map(|r| r.id.clone()).collect();
        let pci = filter_analyzers_with_preset(
            rules,
            &cats,
            &[],
            Some(ScanPreset::PciDss),
            &custom_ids,
            &[],
        )
        .unwrap();
        assert!(pci.rules.iter().any(|r| r.id == "contact"));
        assert!(pci.rules.iter().any(|r| r.id == "pci.pan"));
        assert!(!pci.rules.iter().any(|r| r.id == "contact.email"));

        // 3) preset = "pci-dss" + [[rules]] id = "Contact.Email" (case-variant of built-in)
        // must include custom "Contact.Email" without enabling built-in "contact.email"
        let (mut cats, mut rules) = load_default_rules_and_categories();
        let cfg = VeripiiConfig::from_toml_str(
            r#"
[scan]
preset = "pci-dss"

[[rules]]
id = "Contact.Email"
category = "national_id"
pattern = '\bCE-[0-9]{6}\b'
"#,
        )
        .unwrap();
        apply_config(&cfg, &mut cats, &mut rules).unwrap();
        let custom_ids: Vec<String> = cfg.rules.iter().map(|r| r.id.clone()).collect();
        let pci_case = filter_analyzers_with_preset(
            rules.clone(),
            &cats,
            &[],
            Some(ScanPreset::PciDss),
            &custom_ids,
            &[],
        )
        .unwrap();
        assert!(pci_case.rules.iter().any(|r| r.id == "Contact.Email"));
        assert!(!pci_case.rules.iter().any(|r| r.id == "contact.email"));

        // 4) --exclude Contact.Email excludes the custom rule while keeping preset rules
        let pci_excluded = filter_analyzers_with_preset(
            rules,
            &cats,
            &[],
            Some(ScanPreset::PciDss),
            &custom_ids,
            &["Contact.Email".to_string()],
        )
        .unwrap();
        assert!(!pci_excluded.rules.iter().any(|r| r.id == "Contact.Email"));
        assert!(pci_excluded.rules.iter().any(|r| r.id == "pci.pan"));
    }
}
