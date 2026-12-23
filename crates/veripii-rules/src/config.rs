use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use globset::Glob;
use regex::bytes::Regex;
use serde::Deserialize;
use thiserror::Error;
use veripii_core::{
    BaseVerdict, CategoryId, CategoryMeta, CategoryRegistry, DefaultCategoryRegistry, Rule,
    RuleTestCases, Verdict,
};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid TOML configuration: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid regex in rule '{rule_id}': {source}")]
    Regex {
        rule_id: String,
        source: regex::Error,
    },
    #[error("rule '{rule_id}' references unknown category '{category}'")]
    UnknownCategory { rule_id: String, category: String },
    #[error("rule '{rule_id}' references unknown validator '{validator_id}'")]
    UnknownValidator {
        rule_id: String,
        validator_id: String,
    },
    #[error(
        "rule '{rule_id}' references unknown checksum '{checksum}' (expected 'luhn', 'mod11', 'mod97', or 'verhoeff')"
    )]
    UnknownChecksum { rule_id: String, checksum: String },
    #[error("rule '{rule_id}' cannot specify both 'validator_id' and 'checksum'")]
    ConflictingValidatorAndChecksum { rule_id: String },
    #[error("duplicate rule id '{0}'")]
    DuplicateRuleId(String),
    #[error("invalid severity '{0}' (expected 'block' or 'warn')")]
    InvalidSeverity(String),
    #[error(
        "invalid base_verdict '{0}' (expected 'hard_block', 'context_required', or 'uncertain')"
    )]
    InvalidBaseVerdict(String),
    #[error("invalid scan.ai_threshold '{0}' (expected finite number in 0.0..=1.0)")]
    InvalidThreshold(f32),
    #[error("invalid exclude_paths glob '{pattern}': {message}")]
    InvalidGlob { pattern: String, message: String },
    #[error("path_ignores references unknown rule '{rule_id}'")]
    UnknownPathIgnoreRule { rule_id: String },
    #[error("invalid scan.name_email_line '{0}' (expected 'block', 'warn', or 'off')")]
    InvalidNameEmailLine(String),
    #[error(
        "invalid scan.ai_model '{0}' (must be a non-empty path without NUL or newline characters)"
    )]
    InvalidAiModel(String),
    #[error("invalid scan.preset '{0}' (expected 'pci-dss', 'gdpr', 'hipaa', or 'strict')")]
    InvalidPreset(String),
    #[error("invalid scan.theme '{0}' (expected 'auto', 'dark', or 'light')")]
    InvalidTheme(String),
    #[error("allowlist.value_hashes requires allowlist.key_id to be set")]
    MissingAllowlistKeyId,
    #[error("invalid allowlist.key_id '{0}' (expected 16 lowercase hex characters)")]
    InvalidAllowlistKeyId(String),
    #[error("invalid allowlist.value_hashes entry '{0}' (expected 64 lowercase hex characters)")]
    InvalidAllowlistValueHash(String),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VeripiiConfig {
    pub scan: ScanSection,
    pub allowlist: AllowlistSection,
    pub categories: BTreeMap<String, CategoryConfig>,
    pub rules: Vec<CustomRuleConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanSection {
    /// Named scan preset ("pci-dss", "gdpr", "hipaa", or "strict").
    pub preset: Option<String>,
    pub ai_enabled: Option<bool>,
    /// Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive).
    pub ai_model: Option<String>,
    pub ai_threshold: Option<f32>,
    pub decode_base64: Option<bool>,
    pub warn_exit_code: Option<bool>,
    pub fail_on_inline_allow: Option<bool>,
    /// Exit with code 2 if any files were skipped (e.g. non-text binary files).
    pub fail_on_skipped: Option<bool>,
    pub exclude_paths: Vec<String>,
    pub scan_commit_trailers: Option<bool>,
    pub builtin_path_ignores: Option<bool>,
    pub path_ignores: Vec<PathIgnoreConfig>,
    pub name_email_line: Option<String>,
    /// Open archives and office files and scan what is inside (default: true).
    pub extract_containers: Option<bool>,
    /// Run offline OCR on images and scanned PDF pages without text (default: true).
    pub ocr: Option<bool>,
    /// Scan file and directory names for PII/PCI (default: true).
    pub scan_filenames: Option<bool>,
    /// Findings of one rule and verdict listed per file (default: 100; 0: all).
    pub max_findings_per_file: Option<usize>,
    /// Path to baseline JSON file for suppressing known findings.
    pub baseline: Option<String>,
    /// Enable or disable interactive post-scan explorer on TTY (default: true).
    pub interactive: Option<bool>,
    /// Color theme for the interactive post-scan explorer ("auto", "dark", or "light").
    pub theme: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathIgnoreConfig {
    pub paths: Vec<String>,
    pub rules: Vec<String>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AllowlistSection {
    pub synthetic_values: Vec<String>,
    pub key_id: Option<String>,
    pub value_hashes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CategoryConfig {
    pub display_name: String,
    #[serde(default = "default_warn_str")]
    pub default_severity: String,
}

fn default_warn_str() -> String {
    "warn".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRuleConfig {
    pub id: String,
    pub category: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub prefilter_literals: Vec<String>,
    pub pattern: String,
    #[serde(default)]
    pub validator_id: Option<String>,
    #[serde(default)]
    pub checksum: Option<String>,
    #[serde(default)]
    pub context_keywords: Vec<String>,
    #[serde(default)]
    pub base_verdict: Option<String>,
    #[serde(default)]
    pub positive: Vec<String>,
    #[serde(default)]
    pub negative: Vec<String>,
}

impl VeripiiConfig {
    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(s)?)
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml_str(&content)
    }
}

pub fn apply_config(
    cfg: &VeripiiConfig,
    cats: &mut DefaultCategoryRegistry,
    rules: &mut Vec<Rule>,
) -> Result<(), ConfigError> {
    validate_config_and_apply(cfg, cats, rules, None)
}

pub fn validate_config_and_apply(
    cfg: &VeripiiConfig,
    cats: &mut DefaultCategoryRegistry,
    rules: &mut Vec<Rule>,
    known_validators: Option<&HashSet<&str>>,
) -> Result<(), ConfigError> {
    if let Some(ref raw_preset) = cfg.scan.preset
        && crate::ScanPreset::parse(raw_preset).is_none()
    {
        return Err(ConfigError::InvalidPreset(raw_preset.clone()));
    }

    if let Some(ref raw_theme) = cfg.scan.theme
        && !matches!(raw_theme.as_str(), "auto" | "dark" | "light")
    {
        return Err(ConfigError::InvalidTheme(raw_theme.clone()));
    }

    let is_lower_hex = |s: &str, expected_len: usize| -> bool {
        s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    if let Some(ref kid) = cfg.allowlist.key_id
        && !is_lower_hex(kid, 16)
    {
        return Err(ConfigError::InvalidAllowlistKeyId(kid.clone()));
    }
    if !cfg.allowlist.value_hashes.is_empty() && cfg.allowlist.key_id.is_none() {
        return Err(ConfigError::MissingAllowlistKeyId);
    }
    for h in &cfg.allowlist.value_hashes {
        if !is_lower_hex(h, 64) {
            return Err(ConfigError::InvalidAllowlistValueHash(h.clone()));
        }
    }

    if let Some(thr) = cfg.scan.ai_threshold
        && (!thr.is_finite() || !(0.0..=1.0).contains(&thr))
    {
        return Err(ConfigError::InvalidThreshold(thr));
    }

    for pattern in &cfg.scan.exclude_paths {
        Glob::new(pattern).map_err(|e| ConfigError::InvalidGlob {
            pattern: pattern.clone(),
            message: e.to_string(),
        })?;
    }

    if let Some(ref mode) = cfg.scan.name_email_line
        && !matches!(mode.as_str(), "block" | "warn" | "off")
    {
        return Err(ConfigError::InvalidNameEmailLine(mode.clone()));
    }

    if let Some(ref raw) = cfg.scan.ai_model
        && (raw.trim().is_empty() || raw.contains(['\0', '\n', '\r']))
    {
        return Err(ConfigError::InvalidAiModel(raw.clone()));
    }

    for (id_str, cat_cfg) in &cfg.categories {
        let default_severity = match cat_cfg.default_severity.as_str() {
            "block" | "hard_block" => Verdict::HardBlock,
            "warn" => Verdict::Warn,
            other => return Err(ConfigError::InvalidSeverity(other.to_string())),
        };
        cats.register(CategoryMeta {
            id: CategoryId::new(id_str.clone()),
            display_name: cat_cfg.display_name.clone(),
            default_severity,
        });
    }

    let mut seen_ids: HashSet<String> = rules.iter().map(|r| r.id.clone()).collect();

    for r_cfg in &cfg.rules {
        if !seen_ids.insert(r_cfg.id.clone()) {
            return Err(ConfigError::DuplicateRuleId(r_cfg.id.clone()));
        }
        let cat_id = CategoryId::new(r_cfg.category.clone());
        let Some(cat_meta) = cats.get(&cat_id) else {
            return Err(ConfigError::UnknownCategory {
                rule_id: r_cfg.id.clone(),
                category: r_cfg.category.clone(),
            });
        };
        if r_cfg.validator_id.is_some() && r_cfg.checksum.is_some() {
            return Err(ConfigError::ConflictingValidatorAndChecksum {
                rule_id: r_cfg.id.clone(),
            });
        }
        let resolved_validator_id = if let Some(ref vid) = r_cfg.validator_id {
            Some(vid.clone())
        } else if let Some(ref cs) = r_cfg.checksum {
            let mapped = match cs.as_str() {
                "luhn" => "checksum_luhn",
                "mod11" => "checksum_mod11",
                "mod97" => "checksum_mod97",
                "verhoeff" => "checksum_verhoeff",
                _ => {
                    return Err(ConfigError::UnknownChecksum {
                        rule_id: r_cfg.id.clone(),
                        checksum: cs.clone(),
                    });
                }
            };
            Some(mapped.to_string())
        } else {
            None
        };
        if let Some(ref vid) = resolved_validator_id
            && let Some(known) = known_validators
            && !known.contains(vid.as_str())
        {
            return Err(ConfigError::UnknownValidator {
                rule_id: r_cfg.id.clone(),
                validator_id: vid.clone(),
            });
        }
        let pattern = Regex::new(&r_cfg.pattern).map_err(|source| ConfigError::Regex {
            rule_id: r_cfg.id.clone(),
            source,
        })?;
        let base_verdict = match r_cfg.base_verdict.as_deref() {
            Some("hard_block") => BaseVerdict::HardBlockIfValid,
            Some("context_required") => BaseVerdict::ContextRequired,
            Some("uncertain") => BaseVerdict::Uncertain,
            Some(other) => return Err(ConfigError::InvalidBaseVerdict(other.to_string())),
            None => match cat_meta.default_severity {
                Verdict::HardBlock | Verdict::Block => BaseVerdict::HardBlockIfValid,
                _ => BaseVerdict::Uncertain,
            },
        };

        rules.push(Rule {
            id: r_cfg.id.clone(),
            category: cat_id,
            description: r_cfg.description.clone(),
            prefilter_literals: r_cfg.prefilter_literals.clone(),
            pattern,
            validator_id: resolved_validator_id,
            context_keywords: r_cfg.context_keywords.clone(),
            base_verdict,
            test_cases: RuleTestCases {
                positive: r_cfg.positive.clone(),
                negative: r_cfg.negative.clone(),
            },
        });
    }

    for pi in &cfg.scan.path_ignores {
        for pattern in &pi.paths {
            Glob::new(pattern).map_err(|e| ConfigError::InvalidGlob {
                pattern: pattern.clone(),
                message: e.to_string(),
            })?;
        }
        for rid in &pi.rules {
            if !seen_ids.contains(rid) {
                return Err(ConfigError::UnknownPathIgnoreRule {
                    rule_id: rid.clone(),
                });
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{load_default_rules_and_categories, verify_all_rules};

    #[test]
    fn parses_custom_category_and_rule_and_passes_verify() {
        let toml_str = r#"
[scan]
decode_base64 = true
exclude_paths = ["tests/**"]

[allowlist]
synthetic_values = ["MRN-0000000"]

[categories.health_phi]
display_name = "Healthcare / PHI"
default_severity = "block"

[[rules]]
id = "health.mrn"
category = "health_phi"
prefilter_literals = ["MRN"]
pattern = '\bMRN[-:]?[0-9]{7,10}\b'
context_keywords = ["patient", "clinic"]
base_verdict = "context_required"
positive = ["patient MRN-12345678"]
negative = ["order=12345678"]
"#;

        let cfg = VeripiiConfig::from_toml_str(toml_str).unwrap();
        assert_eq!(cfg.scan.decode_base64, Some(true));

        let (mut cats, mut rules) = load_default_rules_and_categories();
        apply_config(&cfg, &mut cats, &mut rules).unwrap();

        assert!(cats.get(&CategoryId::new("health_phi")).is_some());
        assert!(rules.iter().any(|r| r.id == "health.mrn"));

        let validators = veripii_validators::default_validators();
        let res = verify_all_rules(&rules, &validators);
        assert!(res.is_ok(), "unexpected errors: {:?}", res.err());
    }

    #[test]
    fn rejects_invalid_regex_and_unknown_category() {
        let bad_regex = r#"
[[rules]]
id = "bad.re"
category = "pci"
pattern = "[unclosed"
"#;
        let cfg1 = VeripiiConfig::from_toml_str(bad_regex).unwrap();
        let (mut cats, mut rules) = load_default_rules_and_categories();
        assert!(matches!(
            apply_config(&cfg1, &mut cats, &mut rules),
            Err(ConfigError::Regex { .. })
        ));

        let bad_cat = r#"
[[rules]]
id = "bad.cat"
category = "nonexistent"
pattern = "abc"
"#;
        let cfg2 = VeripiiConfig::from_toml_str(bad_cat).unwrap();
        assert!(matches!(
            apply_config(&cfg2, &mut cats, &mut rules),
            Err(ConfigError::UnknownCategory { .. })
        ));
    }

    #[test]
    fn p1_10_rejects_typos_bad_threshold_bad_glob_unknown_validator_and_duplicates() {
        // Unknown field (typo exclude_path)
        let typo = "[scan]\nexclude_path = [\"tests/**\"]\n";
        assert!(VeripiiConfig::from_toml_str(typo).is_err());

        // Bad ai_threshold
        let bad_thr = "[scan]\nai_threshold = 7.0\n";
        let cfg_thr = VeripiiConfig::from_toml_str(bad_thr).unwrap();
        let (mut cats, mut rules) = load_default_rules_and_categories();
        assert!(matches!(
            apply_config(&cfg_thr, &mut cats, &mut rules),
            Err(ConfigError::InvalidThreshold(_))
        ));

        // Bad glob
        let bad_glob = "[scan]\nexclude_paths = [\"[a\"]\n";
        let cfg_glob = VeripiiConfig::from_toml_str(bad_glob).unwrap();
        assert!(matches!(
            apply_config(&cfg_glob, &mut cats, &mut rules),
            Err(ConfigError::InvalidGlob { .. })
        ));

        // Unknown validator_id
        let bad_val = "[[rules]]\nid = \"x.y\"\ncategory = \"pci\"\npattern = \"abc\"\nvalidator_id = \"nope\"\n";
        let cfg_val = VeripiiConfig::from_toml_str(bad_val).unwrap();
        let known: HashSet<&str> = ["luhn_pan"].into_iter().collect();
        assert!(matches!(
            validate_config_and_apply(&cfg_val, &mut cats, &mut rules, Some(&known)),
            Err(ConfigError::UnknownValidator { .. })
        ));

        // Duplicate rule id + default_severity inheritance
        let dup = "[[rules]]\nid = \"pci.pan\"\ncategory = \"pci\"\npattern = \"abc\"\n";
        let cfg_dup = VeripiiConfig::from_toml_str(dup).unwrap();
        assert!(matches!(
            apply_config(&cfg_dup, &mut cats, &mut rules),
            Err(ConfigError::DuplicateRuleId(_))
        ));

        let inherit = "[categories.custom]\ndisplay_name = \"Custom\"\ndefault_severity = \"block\"\n[[rules]]\nid = \"custom.one\"\ncategory = \"custom\"\npattern = \"abc\"\n";
        let cfg_inh = VeripiiConfig::from_toml_str(inherit).unwrap();
        apply_config(&cfg_inh, &mut cats, &mut rules).unwrap();
        let r = rules.iter().find(|r| r.id == "custom.one").unwrap();
        assert_eq!(r.base_verdict, BaseVerdict::HardBlockIfValid);
    }

    #[test]
    fn scan_baseline_option_parses() {
        let raw = "[scan]\nbaseline = \".veripii-baseline.json\"\n";
        let cfg = VeripiiConfig::from_toml_str(raw).unwrap();
        assert_eq!(cfg.scan.baseline.as_deref(), Some(".veripii-baseline.json"));
    }

    #[test]
    fn scan_ai_model_validation() {
        let valid = "[scan]\nai_model = \"models/ner.tar.gz\"\n";
        let cfg = VeripiiConfig::from_toml_str(valid).unwrap();
        assert_eq!(cfg.scan.ai_model.as_deref(), Some("models/ner.tar.gz"));
        let (mut cats, mut rules) = load_default_rules_and_categories();
        apply_config(&cfg, &mut cats, &mut rules).unwrap();

        for bad in [
            "[scan]\nai_model = \"\"\n",
            "[scan]\nai_model = \"   \"\n",
            "[scan]\nai_model = \"bad\\u0000path\"\n",
            "[scan]\nai_model = \"bad\\npath\"\n",
            "[scan]\nai_model = \"bad\\rpath\"\n",
        ] {
            let cfg_bad = VeripiiConfig::from_toml_str(bad).unwrap();
            let (mut cats, mut rules) = load_default_rules_and_categories();
            assert!(
                matches!(
                    apply_config(&cfg_bad, &mut cats, &mut rules),
                    Err(ConfigError::InvalidAiModel(_))
                ),
                "expected InvalidAiModel for: {bad}"
            );
        }
    }

    #[test]
    fn checksum_maps_to_validator_and_validates_conflicts() {
        let validators = veripii_validators::default_validators();
        let known: HashSet<&str> = validators.keys().map(|s| s.as_str()).collect();

        for (cs, expected_vid) in [
            ("luhn", "checksum_luhn"),
            ("mod11", "checksum_mod11"),
            ("mod97", "checksum_mod97"),
            ("verhoeff", "checksum_verhoeff"),
        ] {
            let raw = format!(
                r#"
[[rules]]
id = "custom.{cs}"
category = "national_id"
pattern = "[0-9]{{4,12}}"
checksum = "{cs}"
"#
            );
            let cfg = VeripiiConfig::from_toml_str(&raw).unwrap();
            let (mut cats, mut rules) = load_default_rules_and_categories();
            validate_config_and_apply(&cfg, &mut cats, &mut rules, Some(&known)).unwrap();
            let rule = rules
                .iter()
                .find(|r| r.id == format!("custom.{cs}"))
                .unwrap();
            assert_eq!(rule.validator_id.as_deref(), Some(expected_vid));
        }

        // Unknown checksum
        let bad_cs = r#"
[[rules]]
id = "custom.bad"
category = "national_id"
pattern = "[0-9]+"
checksum = "crc32"
"#;
        let cfg_bad = VeripiiConfig::from_toml_str(bad_cs).unwrap();
        let (mut cats, mut rules) = load_default_rules_and_categories();
        assert!(matches!(
            validate_config_and_apply(&cfg_bad, &mut cats, &mut rules, Some(&known)),
            Err(ConfigError::UnknownChecksum { .. })
        ));

        // Conflicting validator_id and checksum
        let conflict = r#"
[[rules]]
id = "custom.conflict"
category = "national_id"
pattern = "[0-9]+"
validator_id = "checksum_luhn"
checksum = "luhn"
"#;
        let cfg_conflict = VeripiiConfig::from_toml_str(conflict).unwrap();
        let (mut cats, mut rules) = load_default_rules_and_categories();
        assert!(matches!(
            validate_config_and_apply(&cfg_conflict, &mut cats, &mut rules, Some(&known)),
            Err(ConfigError::ConflictingValidatorAndChecksum { .. })
        ));
    }

    #[test]
    fn scan_preset_and_fail_on_skipped_validate() {
        for preset in ["pci-dss", "gdpr", "hipaa", "strict", "GDPR"] {
            let raw = format!("[scan]\npreset = \"{preset}\"\nfail_on_skipped = true\n");
            let cfg = VeripiiConfig::from_toml_str(&raw).unwrap();
            assert_eq!(cfg.scan.preset.as_deref(), Some(preset));
            assert_eq!(cfg.scan.fail_on_skipped, Some(true));
            let (mut cats, mut rules) = load_default_rules_and_categories();
            apply_config(&cfg, &mut cats, &mut rules).unwrap();
        }

        let bad = "[scan]\npreset = \"unknown\"\n";
        let cfg_bad = VeripiiConfig::from_toml_str(bad).unwrap();
        let (mut cats, mut rules) = load_default_rules_and_categories();
        assert!(matches!(
            apply_config(&cfg_bad, &mut cats, &mut rules),
            Err(ConfigError::InvalidPreset(_))
        ));
    }

    #[test]
    fn scan_theme_validates_and_rejects_unknown() {
        for theme in ["auto", "dark", "light"] {
            let raw = format!("[scan]\ntheme = \"{theme}\"\n");
            let cfg = VeripiiConfig::from_toml_str(&raw).unwrap();
            assert_eq!(cfg.scan.theme.as_deref(), Some(theme));
            let (mut cats, mut rules) = load_default_rules_and_categories();
            apply_config(&cfg, &mut cats, &mut rules).unwrap();
        }

        let bad = "[scan]\ntheme = \"neon\"\n";
        let cfg_bad = VeripiiConfig::from_toml_str(bad).unwrap();
        let (mut cats, mut rules) = load_default_rules_and_categories();
        assert!(matches!(
            apply_config(&cfg_bad, &mut cats, &mut rules),
            Err(ConfigError::InvalidTheme(ref v)) if v == "neon"
        ));
    }
}
