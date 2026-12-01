use std::collections::BTreeMap;
use std::path::Path;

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
    #[error("invalid severity '{0}' (expected 'block' or 'warn')")]
    InvalidSeverity(String),
    #[error(
        "invalid base_verdict '{0}' (expected 'hard_block', 'context_required', or 'uncertain')"
    )]
    InvalidBaseVerdict(String),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct VeripiiConfig {
    pub scan: ScanSection,
    pub allowlist: AllowlistSection,
    pub categories: BTreeMap<String, CategoryConfig>,
    pub rules: Vec<CustomRuleConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ScanSection {
    pub ai_enabled: Option<bool>,
    pub ai_threshold: Option<f32>,
    pub decode_base64: Option<bool>,
    pub warn_exit_code: Option<bool>,
    pub fail_on_inline_allow: Option<bool>,
    pub exclude_paths: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AllowlistSection {
    pub synthetic_values: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CategoryConfig {
    pub display_name: String,
    #[serde(default = "default_warn_str")]
    pub default_severity: String,
}

fn default_warn_str() -> String {
    "warn".to_string()
}

#[derive(Debug, Deserialize)]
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
    pub context_keywords: Vec<String>,
    #[serde(default = "default_base_verdict_str")]
    pub base_verdict: String,
    #[serde(default)]
    pub positive: Vec<String>,
    #[serde(default)]
    pub negative: Vec<String>,
}

fn default_base_verdict_str() -> String {
    "uncertain".to_string()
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

    for r_cfg in &cfg.rules {
        let cat_id = CategoryId::new(r_cfg.category.clone());
        if cats.get(&cat_id).is_none() {
            return Err(ConfigError::UnknownCategory {
                rule_id: r_cfg.id.clone(),
                category: r_cfg.category.clone(),
            });
        }
        let pattern = Regex::new(&r_cfg.pattern).map_err(|source| ConfigError::Regex {
            rule_id: r_cfg.id.clone(),
            source,
        })?;
        let base_verdict = match r_cfg.base_verdict.as_str() {
            "hard_block" => BaseVerdict::HardBlockIfValid,
            "context_required" => BaseVerdict::ContextRequired,
            "uncertain" => BaseVerdict::Uncertain,
            other => return Err(ConfigError::InvalidBaseVerdict(other.to_string())),
        };

        rules.push(Rule {
            id: r_cfg.id.clone(),
            category: cat_id,
            description: r_cfg.description.clone(),
            prefilter_literals: r_cfg.prefilter_literals.clone(),
            pattern,
            validator_id: r_cfg.validator_id.clone(),
            context_keywords: r_cfg.context_keywords.clone(),
            base_verdict,
            test_cases: RuleTestCases {
                positive: r_cfg.positive.clone(),
                negative: r_cfg.negative.clone(),
            },
        });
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
}
