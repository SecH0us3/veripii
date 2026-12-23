#![forbid(unsafe_code)]

pub mod config;
pub mod preset;

pub use preset::{PresetScanDefaults, ScanPreset};

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use regex::bytes::Regex;
use veripii_core::{
    BaseVerdict, CategoryId, CategoryMeta, CategoryRegistry, DefaultCategoryRegistry, Rule,
    RulePack, RuleTestCases, ValidationContext, ValidationStatus, Validator, Verdict,
};

pub struct PciRulePack;

impl RulePack for PciRulePack {
    fn pack_id(&self) -> &'static str {
        "builtin.pci"
    }

    fn categories(&self) -> Vec<CategoryMeta> {
        vec![CategoryMeta {
            id: CategoryId::PCI,
            display_name: "PCI / Payment".to_string(),
            default_severity: Verdict::HardBlock,
        }]
    }

    fn rules(&self) -> Vec<Rule> {
        vec![
            Rule {
                id: "pci.pan".to_string(),
                category: CategoryId::PCI,
                description: "Payment card Primary Account Number (PAN) validated with Luhn".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(r"\b[2-6](?:[- ]?[0-9]){12,}\b").unwrap(),
                validator_id: Some("luhn_pan".to_string()),
                context_keywords: vec!["card", "pan", "visa", "mastercard", "amex", "payment"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["card=4532015112830366".to_string()],
                    negative: vec!["card=4532015112830367".to_string(), "test=4242424242424242".to_string()],
                },
            },
            Rule {
                id: "pci.iban".to_string(),
                category: CategoryId::PCI,
                description: "International Bank Account Number (IBAN) validated with ISO 7064 mod 97".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(r"\b[A-Z]{2}[0-9]{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b").unwrap(),
                validator_id: Some("iban_mod97".to_string()),
                context_keywords: vec!["iban", "bank", "account", "swift", "sepa"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["iban=PL61109010140000071219812874".to_string()],
                    negative: vec!["iban=PL61109010140000071219812875".to_string(), "iban=DE89370400440532013000".to_string()],
                },
            },
            Rule {
                id: "pci.swift_bic".to_string(),
                category: CategoryId::PCI,
                description: "SWIFT / BIC bank identifier code (ISO 9362, context required)".to_string(),
                prefilter_literals: vec!["swift", "bic", "iban", "wire_transfer", "wire transfer", "correspondent"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[A-Z]{4}[A-Z]{2}[A-Z2-9][A-NP-Z0-9](?:[A-Z0-9]{3})?\b").unwrap(),
                validator_id: Some("swift_bic".to_string()),
                context_keywords: vec![
                    "swift",
                    "bic",
                    "swift_code",
                    "swift/bic",
                    "bic/swift",
                    "iban",
                    "wire_transfer",
                    "wire transfer",
                    "correspondent",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["swift=DEUTDEFFXXX".to_string()],
                    negative: vec!["swift=BNPAFRP0".to_string(), "swift=1234DEFF".to_string()],
                },
            },
            Rule {
                id: "pci.cvv".to_string(),
                category: CategoryId::PCI,
                description: "Card verification value (CVV/CVC) with explicit context".to_string(),
                prefilter_literals: vec!["cvv", "cvc", "cvv2", "cvc2", "security_code", "card_code"]
                    .into_iter().map(String::from).collect(),
                pattern: Regex::new(r#"(?i)\b(?:cvv2?|cvc2?|security[_ -]?code|card[_ -]?code)\b["']?\s*[:=]\s*["']?[0-9]{3,4}["']?"#).unwrap(),
                validator_id: Some("cvv_context".to_string()),
                context_keywords: vec!["cvv", "cvc", "cvv2", "cvc2", "security_code", "card_code"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["cvv=742".to_string(), "cvv2=742".to_string()],
                    negative: vec![
                        "port=742".to_string(),
                        "cvv=123".to_string(),
                        "csc_mapping_table;font-weight:800;font-weight:900".to_string(),
                    ],
                },
            },
            Rule {
                id: "pci.us_aba".to_string(),
                category: CategoryId::PCI,
                description: "US ABA Routing Transit Number (context required)".to_string(),
                prefilter_literals: vec!["aba", "routing", "rtn"]
                    .into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[0-9]{9}\b").unwrap(),
                validator_id: Some("us_aba".to_string()),
                context_keywords: vec!["aba", "routing", "rtn", "bank"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["routing=121000358".to_string()],
                    negative: vec!["routing=121000359".to_string()],
                },
            },
            Rule {
                id: "pci.track1".to_string(),
                category: CategoryId::PCI,
                description: "Payment card Track 1 magnetic stripe data (ISO/IEC 7813)".to_string(),
                prefilter_literals: vec!["%B".to_string()],
                pattern: Regex::new(r"%B[2-6][0-9]{12,18}\^[^^\r\n]{2,26}\^[0-9]{7,}[0-9A-Za-z]*\?").unwrap(),
                validator_id: Some("pci_track1".to_string()),
                context_keywords: vec![],
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["%B4532015112830366^DOE/JOHN^281210100000000?".to_string()],
                    negative: vec![
                        "%B4532015112830367^DOE/JOHN^281210100000000?".to_string(),
                        "%B4242424242424242^TEST/USER^281210100000000?".to_string(),
                    ],
                },
            },
            Rule {
                id: "pci.track2".to_string(),
                category: CategoryId::PCI,
                description: "Payment card Track 2 magnetic stripe data (ISO/IEC 7813)".to_string(),
                prefilter_literals: vec![";".to_string()],
                pattern: Regex::new(r";[2-6][0-9]{12,18}[=D][0-9]{7,}\?").unwrap(),
                validator_id: Some("pci_track2".to_string()),
                context_keywords: vec![],
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec![";4532015112830366=281210100000000?".to_string()],
                    negative: vec![
                        ";4532015112830367=281210100000000?".to_string(),
                        ";4242424242424242=281210100000000?".to_string(),
                    ],
                },
            },
            Rule {
                id: "pci.banking_pin".to_string(),
                category: CategoryId::PCI,
                description: "Banking / card PIN with explicit context".to_string(),
                prefilter_literals: vec!["bank_pin", "card_pin", "atm_pin", "pin_code"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(
                    r#"(?i)\b(?:bank_pin|card_pin|atm_pin|pin_code)\b["']?\s*[:=]\s*["']?[0-9]{4,6}["']?"#,
                )
                .unwrap(),
                validator_id: Some("banking_pin".to_string()),
                context_keywords: vec!["bank_pin", "card_pin", "atm_pin", "pin_code"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["bank_pin=7391".to_string()],
                    negative: vec!["bank_pin=1234".to_string()],
                },
            },
        ]
    }
}

pub struct NationalIdRulePack;

impl RulePack for NationalIdRulePack {
    fn pack_id(&self) -> &'static str {
        "builtin.national_id"
    }

    fn categories(&self) -> Vec<CategoryMeta> {
        vec![CategoryMeta {
            id: CategoryId::NATIONAL_ID,
            display_name: "National IDs (Global)".to_string(),
            default_severity: Verdict::HardBlock,
        }]
    }

    fn rules(&self) -> Vec<Rule> {
        vec![
            Rule {
                id: "us.ssn_dashed".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "US Social Security Number (dashed)".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b").unwrap(),
                validator_id: Some("us_ssn".to_string()),
                context_keywords: vec!["ssn", "social_security", "tax_id"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["ssn=123-45-6780".to_string()],
                    negative: vec!["ssn=666-12-3456".to_string(), "ssn=123-45-6789".to_string()],
                },
            },
            Rule {
                id: "us.ssn_plain".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "US SSN without dashes (context required)".to_string(),
                prefilter_literals: vec!["ssn", "social_security"]
                    .into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[0-9]{9}\b").unwrap(),
                validator_id: Some("us_ssn".to_string()),
                context_keywords: vec!["ssn", "social_security"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["ssn=123456780".to_string()],
                    negative: vec!["ssn=666123456".to_string()],
                },
            },
            Rule {
                id: "us.itin".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "US Individual Taxpayer Identification Number (ITIN)".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(r"\b9[0-9]{2}-[0-9]{2}-[0-9]{4}\b").unwrap(),
                validator_id: Some("us_itin".to_string()),
                context_keywords: vec!["itin", "tax"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["itin=912-70-1234".to_string()],
                    negative: vec!["itin=812-70-1234".to_string()],
                },
            },
            Rule {
                id: "eu.fr_nir".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "French NIR / INSEE number (mod 97)".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(r"\b[123478][ -]?[0-9]{2}[ -]?(?:0[1-9]|1[0-2]|[2-9][0-9])[ -]?(?:2[AB]|[0-9]{2})[ -]?[0-9]{3}[ -]?[0-9]{3}[ -]?[0-9]{2}\b").unwrap(),
                validator_id: Some("fr_nir".to_string()),
                context_keywords: vec!["nir", "insee", "secu"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["nir=2 90 03 2A 123 456 94".to_string()],
                    negative: vec!["nir=2 90 03 2A 123 456 99".to_string()],
                },
            },
            Rule {
                id: "eu.it_cf".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Italian Codice Fiscale".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(r"\b[A-Z]{6}[0-9]{2}[A-Z][0-9]{2}[A-Z][0-9]{3}[A-Z]\b").unwrap(),
                validator_id: Some("it_codice_fiscale".to_string()),
                context_keywords: vec!["codice_fiscale", "cf", "fiscale"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["cf=VRDGPP80A01H501U".to_string()],
                    negative: vec!["cf=VRDGPP80A01H501A".to_string()],
                },
            },
            Rule {
                id: "eu.de_steuer_id".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "German Steuer-IdNr (context required)".to_string(),
                prefilter_literals: vec!["steuer", "idnr", "tin"]
                    .into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[1-9][0-9]{10}\b").unwrap(),
                validator_id: Some("de_steuer_id".to_string()),
                context_keywords: vec!["steuer", "idnr", "tin", "tax"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["steuer_id=86095742719".to_string()],
                    negative: vec!["steuer_id=86095742718".to_string()],
                },
            },
            Rule {
                id: "eu.de_rvnr".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "German Rentenversicherungsnummer (RVNR, context required)"
                    .to_string(),
                prefilter_literals: vec!["rvnr", "rentenversicherung", "sozialversicherung"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{2}[ -]?[0-9]{6}[ -]?[A-Z][ -]?[0-9]{3}\b").unwrap(),
                validator_id: Some("de_rvnr".to_string()),
                context_keywords: vec!["rvnr", "rentenversicherung", "sozialversicherung"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["rvnr=12 050784 M 015".to_string()],
                    negative: vec![
                        "rvnr=12 050784 M 019".to_string(),
                        "rvnr=65170839J003".to_string(),
                    ],
                },
            },
            Rule {
                id: "eu.pl_pesel".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Polish PESEL (context required)".to_string(),
                prefilter_literals: vec!["pesel"]
                    .into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[0-9]{11}\b").unwrap(),
                validator_id: Some("pl_pesel".to_string()),
                context_keywords: vec!["pesel"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["pesel=90010112349".to_string()],
                    negative: vec!["pesel=90010112340".to_string()],
                },
            },
            Rule {
                id: "eu.nl_bsn".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Dutch BSN (context required)".to_string(),
                prefilter_literals: vec!["bsn", "burgerservicenummer"]
                    .into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[0-9]{9}\b").unwrap(),
                validator_id: Some("nl_bsn".to_string()),
                context_keywords: vec!["bsn", "burgerservicenummer"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["bsn=123456782".to_string()],
                    negative: vec!["bsn=123456783".to_string()],
                },
            },
            Rule {
                id: "eu.uk_nino".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "UK National Insurance Number (NINO)".to_string(),
                prefilter_literals: vec!["nino", "national_insurance"]
                    .into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[A-CEGHJ-PR-TW-Z]{2}[ -]?[0-9]{2}[ -]?[0-9]{2}[ -]?[0-9]{2}[ -]?[A-D]\b").unwrap(),
                validator_id: Some("uk_nino".to_string()),
                context_keywords: vec!["nino", "national_insurance"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["nino=AB 12 34 56 C".to_string()],
                    negative: vec!["nino=QQ 12 34 56 C".to_string()],
                },
            },
            Rule {
                id: "eu.es_dni_nie".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Spanish DNI / NIE / NIF (K/L/M)".to_string(),
                prefilter_literals: vec!["dni", "nie", "nif"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[XYZKLM0-9][0-9]{7}[ -]?[A-Z]\b").unwrap(),
                validator_id: Some("es_dni_nie".to_string()),
                context_keywords: vec!["dni", "nie", "nif"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["nie=X1234567L".to_string(), "nif=K1234567L".to_string()],
                    negative: vec!["nie=X1234567A".to_string()],
                },
            },
            Rule {
                id: "eu.se_personnummer".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Swedish Personnummer (Luhn)".to_string(),
                prefilter_literals: vec!["personnummer", "pnr"]
                    .into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b(?:19|20)?[0-9]{6}[-+]?[0-9]{4}\b").unwrap(),
                validator_id: Some("se_personnummer".to_string()),
                context_keywords: vec!["personnummer", "pnr"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["personnummer=19850709-9805".to_string()],
                    negative: vec!["personnummer=19850709-9806".to_string()],
                },
            },
            Rule {
                id: "id.mrz_td3".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "ICAO 9303 TD3 passport machine-readable zone (line 2)".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(
                    r"\b[A-Z0-9<]{9}[0-9][A-Z<]{3}[0-9]{6}[0-9][MF<][0-9]{6}[0-9][A-Z0-9<]{14}[0-9<][0-9]\b",
                )
                .unwrap(),
                validator_id: Some("mrz_td3".to_string()),
                context_keywords: vec![],
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec![
                        "AB12345671D<<8507099M3012316<<<<<<<<<<<<<<06".to_string()
                    ],
                    negative: vec![
                        "AB12345672D<<8507099M3012316<<<<<<<<<<<<<<06".to_string(),
                        "L898902C36UTO7408122F1204159ZE184226B<<<<<10".to_string(),
                    ],
                },
            },
            Rule {
                id: "ru.snils".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Russian SNILS (mod 101, context required)".to_string(),
                prefilter_literals: vec!["snils", "снилс"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{3}[- ]?[0-9]{3}[- ]?[0-9]{3}[- ]?[0-9]{2}\b")
                    .unwrap(),
                validator_id: Some("ru_snils".to_string()),
                context_keywords: vec!["snils", "снилс"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["snils=159-753-842 23".to_string()],
                    negative: vec![
                        "snils=159-753-842 24".to_string(),
                        "snils=112-233-445 95".to_string(),
                    ],
                },
            },
            Rule {
                id: "ru.inn".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Russian individual INN (12 digits, context required)".to_string(),
                prefilter_literals: vec!["inn", "инн"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{12}\b").unwrap(),
                validator_id: Some("ru_inn".to_string()),
                context_keywords: vec!["inn", "инн"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["inn=500100732259".to_string()],
                    negative: vec!["inn=500100732250".to_string()],
                },
            },
            Rule {
                id: "ru.oms".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Russian OMS medical insurance policy (16-digit ENP with checksum)".to_string(),
                prefilter_literals: vec!["oms", "enp", "омс", "полис", "енп", "медполис"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b").unwrap(),
                validator_id: Some("ru_oms".to_string()),
                context_keywords: vec!["oms", "enp", "омс", "полис", "енп", "медполис", "полис омс", "номер полиса"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["полис омс 1234 5678 9012 3452".to_string()],
                    negative: vec!["полис омс 1234 5678 9012 3453".to_string()],
                },
            },
            Rule {
                id: "ua.rnokpp".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Ukrainian RNOKPP / IPN (10 digits, context required)".to_string(),
                prefilter_literals: vec!["rnokpp", "ipn", "рнокпп", "іпн"]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(r"\b[0-9]{10}\b").unwrap(),
                validator_id: Some("ua_rnokpp".to_string()),
                context_keywords: vec!["rnokpp", "ipn", "рнокпп", "іпн"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["rnokpp=3141592650".to_string()],
                    negative: vec!["rnokpp=3141592651".to_string()],
                },
            },
            Rule {
                id: "kz.iin".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Kazakhstan IIN (12 digits, context required)".to_string(),
                prefilter_literals: vec!["iin", "иин", "жсн"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{12}\b").unwrap(),
                validator_id: Some("kz_iin".to_string()),
                context_keywords: vec!["iin", "иин", "жсн"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["iin=900101300116".to_string()],
                    negative: vec!["iin=900101300117".to_string()],
                },
            },
            Rule {
                id: "ca.sin".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Canadian Social Insurance Number (Luhn, context required)".to_string(),
                prefilter_literals: vec!["sin", "social_insurance", "social insurance"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{3}[- ]?[0-9]{3}[- ]?[0-9]{3}\b").unwrap(),
                validator_id: Some("ca_sin".to_string()),
                context_keywords: vec!["sin", "social_insurance", "social insurance"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["sin=130-692-544".to_string()],
                    negative: vec![
                        "sin=130-692-545".to_string(),
                        "sin=046-454-286".to_string(),
                    ],
                },
            },
            Rule {
                id: "br.cpf".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Brazilian CPF (mod 11, context required)".to_string(),
                prefilter_literals: vec!["cpf"].into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[0-9]{3}\.?[0-9]{3}\.?[0-9]{3}-?[0-9]{2}\b").unwrap(),
                validator_id: Some("br_cpf".to_string()),
                context_keywords: vec!["cpf"].into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["cpf=529.982.247-25".to_string()],
                    negative: vec!["cpf=529.982.247-26".to_string()],
                },
            },
            Rule {
                id: "in.aadhaar".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Indian Aadhaar (Verhoeff, context required)".to_string(),
                prefilter_literals: vec!["aadhaar", "aadhar", "uidai"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[2-9][0-9]{3}[- ]?[0-9]{4}[- ]?[0-9]{4}\b").unwrap(),
                validator_id: Some("in_aadhaar".to_string()),
                context_keywords: vec!["aadhaar", "aadhar", "uidai"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["aadhaar=2345 6789 0124".to_string()],
                    negative: vec!["aadhaar=2345 6789 0125".to_string()],
                },
            },
            Rule {
                id: "au.tfn".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Australian Tax File Number (TFN, mod 11, context required)".to_string(),
                prefilter_literals: vec!["tfn", "tax_file_number", "tax file number", "ato"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{3}[- ]?[0-9]{3}[- ]?[0-9]{2,3}\b").unwrap(),
                validator_id: Some("au_tfn".to_string()),
                context_keywords: vec!["tfn", "tax_file_number", "tax file number", "ato"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["tfn=865432102".to_string()],
                    negative: vec![
                        "tfn=865432103".to_string(),
                        "tfn=123456782".to_string(),
                    ],
                },
            },
            Rule {
                id: "au.medicare".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Australian Medicare card number (mod 10, context required)".to_string(),
                prefilter_literals: vec!["medicare"].into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[2-6][0-9]{3}[- ]?[0-9]{5}[- ]?[0-9](?:[- ]?[0-9])?\b")
                    .unwrap(),
                validator_id: Some("au_medicare".to_string()),
                context_keywords: vec![
                    "medicare",
                    "medicare_number",
                    "medicare number",
                    "medicare_card",
                    "medicare card",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["medicare=3456 78908 1".to_string()],
                    negative: vec![
                        "medicare=3456 78909 1".to_string(),
                        "medicare=2123456701".to_string(),
                    ],
                },
            },
            Rule {
                id: "in.pan".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Indian Permanent Account Number (PAN, context required)".to_string(),
                prefilter_literals: vec![
                    "pan",
                    "permanent account number",
                    "income_tax",
                    "income tax",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b").unwrap(),
                validator_id: Some("in_pan".to_string()),
                context_keywords: vec![
                    "pan",
                    "pan_number",
                    "pan number",
                    "pan_card",
                    "pan card",
                    "permanent account number",
                    "income_tax",
                    "income tax",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["pan=BNZPM2501F".to_string()],
                    negative: vec![
                        "pan=AAAAA0000A".to_string(),
                        "pan=BNZPM0000F".to_string(),
                    ],
                },
            },
            Rule {
                id: "sg.nric".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Singapore NRIC / FIN (mod 11, context required)".to_string(),
                prefilter_literals: vec!["nric", "fin", "singpass", "ic_number", "ic number"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[STFGM][0-9]{7}[A-Z]\b").unwrap(),
                validator_id: Some("sg_nric".to_string()),
                context_keywords: vec!["nric", "fin", "singpass", "ic_number", "ic number"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["nric=S7654321F".to_string()],
                    negative: vec![
                        "nric=S7654321A".to_string(),
                        "nric=S1234567D".to_string(),
                    ],
                },
            },
            Rule {
                id: "jp.my_number".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Japanese My Number / Individual Number (mod 11, context required)"
                    .to_string(),
                prefilter_literals: vec![
                    "my_number",
                    "my number",
                    "mynumber",
                    "kojin_bango",
                    "個人番号",
                    "マイナンバー",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(r"(?-u:\b)[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}(?-u:\b)").unwrap(),
                validator_id: Some("jp_my_number".to_string()),
                context_keywords: vec![
                    "my_number",
                    "my number",
                    "mynumber",
                    "kojin_bango",
                    "個人番号",
                    "マイナンバー",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["my_number=9876 5432 1093".to_string()],
                    negative: vec![
                        "my_number=9876 5432 1094".to_string(),
                        "my_number=123456789018".to_string(),
                    ],
                },
            },
            Rule {
                id: "eu.ch_ahv".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Swiss AHV / AVS number (756.XXXX.XXXX.XX, EAN-13)".to_string(),
                prefilter_literals: vec!["756."].into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b756\.[0-9]{4}\.[0-9]{4}\.[0-9]{2}\b").unwrap(),
                validator_id: Some("ch_ahv".to_string()),
                context_keywords: vec!["ahv", "avs"].into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["ahv=756.9217.0769.85".to_string()],
                    negative: vec!["ahv=756.9217.0769.86".to_string()],
                },
            },
            Rule {
                id: "uk.nhs".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "UK NHS / NI H&C number (mod 11, context required)".to_string(),
                prefilter_literals: vec!["nhs", "hsc", "health_and_care"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{3}[- ]?[0-9]{3}[- ]?[0-9]{4}\b").unwrap(),
                validator_id: Some("uk_nhs".to_string()),
                context_keywords: vec!["nhs", "hsc", "health_and_care"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["nhs=943 476 5919".to_string()],
                    negative: vec!["nhs=943 476 5910".to_string()],
                },
            },
            Rule {
                id: "eu.ehic".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "European Health Insurance Card (EHIC, ISO 7812 Luhn)".to_string(),
                prefilter_literals: vec![
                    "80276", "80250", "80528", "80724", "80380", "80826", "80040", "80056",
                    "80616", "80752", "80756", "80620", "80372", "80208", "80246", "80578",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(r"\b80[0-9]{18}\b").unwrap(),
                validator_id: Some("eu_ehic".to_string()),
                context_keywords: vec!["ehic", "ekvk", "ceam", "tse"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["ehic=80276001234567890127".to_string()],
                    negative: vec!["ehic=80276001234567890128".to_string()],
                },
            },
            Rule {
                id: "id.mrz_td1".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "ICAO 9303 TD1 ID card machine-readable zone (line 2)".to_string(),
                prefilter_literals: vec!["<".to_string()],
                pattern: Regex::new(
                    r"\b[0-9]{6}[0-9][MF<][0-9]{6}[0-9][A-Z][A-Z<]{2}[A-Z0-9<]{11}[0-9]\b",
                )
                .unwrap(),
                validator_id: Some("mrz_td1".to_string()),
                context_keywords: vec![],
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["8507099M3012316D<<<<<<<<<<<<<2".to_string()],
                    negative: vec![
                        "8507090M3012316D<<<<<<<<<<<<<2".to_string(),
                        "7408122F1204159UTO<<<<<<<<<<<6".to_string(),
                    ],
                },
            },
            Rule {
                id: "eu.de_kvnr".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "German Krankenversichertennummer (KVNR / eGK, context required)"
                    .to_string(),
                prefilter_literals: vec![
                    "kvnr",
                    "egk",
                    "versichertennummer",
                    "krankenversicherung",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(r"\b[A-Z][0-9]{9}\b").unwrap(),
                validator_id: Some("de_kvnr".to_string()),
                context_keywords: vec![
                    "kvnr",
                    "egk",
                    "versichertennummer",
                    "krankenversicherung",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["kvnr=A123456780".to_string()],
                    negative: vec!["kvnr=A123456781".to_string()],
                },
            },
            Rule {
                id: "eu.es_nuss".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Spanish Social Security Number (NUSS / NAF, context required)"
                    .to_string(),
                prefilter_literals: vec!["nuss", "naf", "seguridad_social"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{2}[- /]?[0-9]{8}[- /]?[0-9]{2}\b").unwrap(),
                validator_id: Some("es_nuss".to_string()),
                context_keywords: vec!["nuss", "naf", "seguridad_social"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["nuss=281234567840".to_string()],
                    negative: vec!["nuss=281234567841".to_string()],
                },
            },
            Rule {
                id: "eu.nl_btw".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Dutch BTW-identificatienummer (mod 97)".to_string(),
                prefilter_literals: vec!["NL".to_string()],
                pattern: Regex::new(r"\bNL[0-9]{9}B[0-9]{2}\b").unwrap(),
                validator_id: Some("nl_btw".to_string()),
                context_keywords: vec!["btw", "vat"].into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["btw=NL123456789B13".to_string()],
                    negative: vec![
                        "btw=NL123456789B14".to_string(),
                        "btw=NL000099998B57".to_string(),
                    ],
                },
            },
            Rule {
                id: "eu.it_piva".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Italian Partita IVA (Luhn, context required)".to_string(),
                prefilter_literals: vec!["piva", "partita_iva", "p_iva"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{11}\b").unwrap(),
                validator_id: Some("it_piva".to_string()),
                context_keywords: vec!["piva", "partita_iva", "p_iva"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["piva=12345670157".to_string()],
                    negative: vec!["piva=12345670158".to_string()],
                },
            },
            Rule {
                id: "eu.fr_siren".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "French SIREN / SIRET (Luhn, context required)".to_string(),
                prefilter_literals: vec!["siren", "siret"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{3}[ ]?[0-9]{3}[ ]?[0-9]{3}(?:[ ]?[0-9]{5})?\b")
                    .unwrap(),
                validator_id: Some("fr_siren".to_string()),
                context_keywords: vec!["siren", "siret"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec![
                        "siren=552100554".to_string(),
                        "siret=55210055400013".to_string(),
                    ],
                    negative: vec!["siren=552100555".to_string()],
                },
            },
            Rule {
                id: "uk.driving_licence".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "UK DVLA driving licence number (context required)".to_string(),
                prefilter_literals: vec![
                    "dvla",
                    "driving_licence",
                    "driving_license",
                    "driver_license",
                    "licence_number",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(
                    r"\b[A-Z9]{5}[0-9][0156][0-9][0-3][0-9][0-9][A-Z9]{2}[0-9][A-Z]{2}\b",
                )
                .unwrap(),
                validator_id: Some("uk_dvla".to_string()),
                context_keywords: vec![
                    "dvla",
                    "driving_licence",
                    "driving_license",
                    "driver_license",
                    "licence_number",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["dvla=SMITH807095AB9CD".to_string()],
                    negative: vec!["dvla=SMITH899095AB9CD".to_string()],
                },
            },
            Rule {
                id: "uk.utr".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "UK HMRC Unique Taxpayer Reference (mod 11, context required)"
                    .to_string(),
                prefilter_literals: vec!["utr", "taxpayer_reference", "hmrc"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{10}\b").unwrap(),
                validator_id: Some("uk_utr".to_string()),
                context_keywords: vec!["utr", "taxpayer_reference", "hmrc"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["utr=1123456789".to_string()],
                    negative: vec!["utr=2123456789".to_string()],
                },
            },
            Rule {
                id: "uk.chi".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "UK Scotland CHI number (mod 11, context required)".to_string(),
                prefilter_literals: vec!["chi_number", "chi"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{10}\b").unwrap(),
                validator_id: Some("uk_chi".to_string()),
                context_keywords: vec!["chi_number", "chi"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["chi=1205851232".to_string()],
                    negative: vec!["chi=1205851233".to_string()],
                },
            },
            Rule {
                id: "us.npi".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "US National Provider Identifier (NPI, Luhn 80840, context required)"
                    .to_string(),
                prefilter_literals: vec!["npi"].into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[12][0-9]{9}\b").unwrap(),
                validator_id: Some("us_npi".to_string()),
                context_keywords: vec!["npi"].into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["npi=1234567893".to_string()],
                    negative: vec!["npi=1234567894".to_string()],
                },
            },
            Rule {
                id: "us.mbi".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "US Medicare Beneficiary Identifier (MBI, context required)"
                    .to_string(),
                prefilter_literals: vec!["mbi", "medicare"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(
                    r"\b[1-9][AC-HJKMNP-RT-Y][0-9AC-HJKMNP-RT-Y][0-9]-?[AC-HJKMNP-RT-Y][0-9AC-HJKMNP-RT-Y][0-9]-?[AC-HJKMNP-RT-Y]{2}[0-9]{2}\b",
                )
                .unwrap(),
                validator_id: Some("us_mbi".to_string()),
                context_keywords: vec!["mbi", "medicare"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["mbi=1EG4-TE5-MK72".to_string()],
                    negative: vec!["mbi=1SG4-TE5-MK72".to_string()],
                },
            },
            Rule {
                id: "us.dea".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "US DEA registration number (checksum, context required)".to_string(),
                prefilter_literals: vec!["dea"].into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[A-HJ-NP-Z][A-Z9][0-9]{7}\b").unwrap(),
                validator_id: Some("us_dea".to_string()),
                context_keywords: vec!["dea"].into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["dea=AB1234563".to_string()],
                    negative: vec!["dea=AB1234564".to_string()],
                },
            },
            Rule {
                id: "br.cns".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Brazilian Cartao Nacional de Saude (CNS, mod 11, context required)"
                    .to_string(),
                prefilter_literals: vec!["cns", "cartao_sus", "sus"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[12789][0-9]{2}[ ]?[0-9]{4}[ ]?[0-9]{4}[ ]?[0-9]{4}\b")
                    .unwrap(),
                validator_id: Some("br_cns".to_string()),
                context_keywords: vec!["cns", "cartao_sus", "sus"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["cns=123456789010000".to_string()],
                    negative: vec!["cns=123456789010001".to_string()],
                },
            },
            Rule {
                id: "br.cnh".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Brazilian Driver Licence (CNH, mod 11, context required)"
                    .to_string(),
                prefilter_literals: vec!["cnh", "habilitacao"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{11}\b").unwrap(),
                validator_id: Some("br_cnh".to_string()),
                context_keywords: vec!["cnh", "habilitacao"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["cnh=12345678900".to_string()],
                    negative: vec!["cnh=12345678901".to_string()],
                },
            },
            Rule {
                id: "br.pis".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Brazilian PIS / PASEP / NIT (mod 11, context required)".to_string(),
                prefilter_literals: vec!["pis", "pasep", "nit"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{3}\.?[0-9]{5}\.?[0-9]{2}-?[0-9]\b").unwrap(),
                validator_id: Some("br_pis".to_string()),
                context_keywords: vec!["pis", "pasep", "nit"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["pis=120.56412.34-0".to_string()],
                    negative: vec!["pis=120.56412.34-1".to_string()],
                },
            },
            Rule {
                id: "br.cnpj".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Brazilian CNPJ (mod 11, context required)".to_string(),
                prefilter_literals: vec!["cnpj"].into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[0-9]{2}\.?[0-9]{3}\.?[0-9]{3}/?[0-9]{4}-?[0-9]{2}\b")
                    .unwrap(),
                validator_id: Some("br_cnpj".to_string()),
                context_keywords: vec!["cnpj"].into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["cnpj=11.222.333/0001-81".to_string()],
                    negative: vec!["cnpj=11.222.333/0001-82".to_string()],
                },
            },
            Rule {
                id: "br.titulo_eleitor".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "Brazilian Titulo de Eleitor (mod 11, context required)".to_string(),
                prefilter_literals: vec!["titulo_eleitor", "eleitor"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[0-9]{4}[ ]?[0-9]{4}[ ]?[0-9]{4}\b").unwrap(),
                validator_id: Some("br_titulo_eleitor".to_string()),
                context_keywords: vec!["titulo_eleitor", "eleitor"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["eleitor=1234 5678 0396".to_string()],
                    negative: vec!["eleitor=1234 5678 0397".to_string()],
                },
            },
            Rule {
                id: "uk.vat".to_string(),
                category: CategoryId::NATIONAL_ID,
                description: "UK VAT registration number (GB + mod 97)".to_string(),
                prefilter_literals: vec!["GB"].into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\bGB[0-9]{9}\b").unwrap(),
                validator_id: Some("uk_vat".to_string()),
                context_keywords: vec!["vat", "hmrc"].into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec!["vat=GB123456782".to_string()],
                    negative: vec!["vat=GB123456783".to_string()],
                },
            },
        ]
    }
}

pub struct ContactRulePack;

impl RulePack for ContactRulePack {
    fn pack_id(&self) -> &'static str {
        "builtin.contact"
    }

    fn categories(&self) -> Vec<CategoryMeta> {
        vec![CategoryMeta {
            id: CategoryId::CONTACT,
            display_name: "Contacts & Personal Fields".to_string(),
            default_severity: Verdict::Warn,
        }]
    }

    fn rules(&self) -> Vec<Rule> {
        vec![
            Rule {
                id: "contact.email".to_string(),
                category: CategoryId::CONTACT,
                description: "Email address (uncertain without AI verification)".to_string(),
                prefilter_literals: vec!["@".to_string()],
                pattern: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap(),
                validator_id: Some("email".to_string()),
                context_keywords: vec![],
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec!["email=alice.smith@acme-corp.io".to_string()],
                    negative: vec!["email=user@example.com".to_string()],
                },
            },
            Rule {
                id: "contact.phone_e164".to_string(),
                category: CategoryId::CONTACT,
                description: "International phone number (E.164)".to_string(),
                prefilter_literals: vec!["+".to_string()],
                pattern: Regex::new(r"\+[1-9](?:[ -]?[0-9]){7,14}\b").unwrap(),
                validator_id: Some("phone_e164".to_string()),
                context_keywords: vec!["phone", "tel", "mobile"]
                    .into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec!["phone=+491701234567".to_string()],
                    negative: vec!["phone=+15550199999".to_string()],
                },
            },
            Rule {
                id: "contact.person_name_field".to_string(),
                category: CategoryId::CONTACT,
                description: "Structured personal name / cardholder / FIO field".to_string(),
                prefilter_literals: vec![
                    "first_name",
                    "firstName",
                    "last_name",
                    "lastName",
                    "full_name",
                    "fullName",
                    "cardholder",
                    "fio",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(r#"(?i)\b(?:first_?name|last_?name|full_?name|cardholder|fio)\b["']?\s*[:=]\s*["'][^"'\r\n]{3,60}["']"#).unwrap(),
                validator_id: None,
                context_keywords: vec![],
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec![r#"cardholder = "Ivan Petrov""#.to_string()],
                    negative: vec!["let x = 42;".to_string()],
                },
            },
            Rule {
                id: "contact.imei".to_string(),
                category: CategoryId::CONTACT,
                description: "Mobile device IMEI (Luhn, context required)".to_string(),
                prefilter_literals: vec!["imei"].into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[0-9]{2}[- ]?[0-9]{6}[- ]?[0-9]{6}[- ]?[0-9]\b").unwrap(),
                validator_id: Some("imei".to_string()),
                context_keywords: vec!["imei"].into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["imei=490154203237518".to_string()],
                    negative: vec!["imei=490154203237519".to_string()],
                },
            },
            Rule {
                id: "contact.vin".to_string(),
                category: CategoryId::CONTACT,
                description: "Vehicle Identification Number (VIN, ISO 3779, context required)"
                    .to_string(),
                prefilter_literals: vec!["vin", "vehicle_id", "chassis"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[A-HJ-NPR-Z0-9]{17}\b").unwrap(),
                validator_id: Some("vin".to_string()),
                context_keywords: vec!["vin", "vehicle_id", "chassis"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["vin=1M8GDM9AXKP042788".to_string()],
                    negative: vec!["vin=1M8GDM9A1KP042788".to_string()],
                },
            },
            Rule {
                id: "contact.imsi".to_string(),
                category: CategoryId::CONTACT,
                description: "Subscriber IMSI (15 digits, valid MCC, context required)".to_string(),
                prefilter_literals: vec!["imsi"].into_iter().map(String::from).collect(),
                pattern: Regex::new(r"\b[2-7][0-9]{14}\b").unwrap(),
                validator_id: Some("imsi".to_string()),
                context_keywords: vec!["imsi"].into_iter().map(String::from).collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["imsi=310150123456789".to_string()],
                    negative: vec!["imsi=999150123456789".to_string()],
                },
            },
            Rule {
                id: "contact.mac_address".to_string(),
                category: CategoryId::CONTACT,
                description: "Device MAC address (context required)".to_string(),
                prefilter_literals: vec!["mac_address", "client_mac", "device_mac", "bssid"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b").unwrap(),
                validator_id: Some("mac_address".to_string()),
                context_keywords: vec!["mac_address", "client_mac", "device_mac", "bssid"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec!["mac_address=A4:5E:60:C1:22:33".to_string()],
                    negative: vec!["mac_address=00:00:00:00:00:00".to_string()],
                },
            },
            Rule {
                id: "contact.user_ip".to_string(),
                category: CategoryId::CONTACT,
                description: "Routable public IPv4 address with user/client context".to_string(),
                prefilter_literals: vec![
                    "client_ip",
                    "user_ip",
                    "remote_addr",
                    "x_forwarded_for",
                    "ip_address",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").unwrap(),
                validator_id: Some("public_ipv4".to_string()),
                context_keywords: vec![
                    "client_ip",
                    "user_ip",
                    "remote_addr",
                    "x_forwarded_for",
                    "ip_address",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec!["client_ip=8.8.8.8".to_string()],
                    negative: vec![
                        "client_ip=192.168.1.10".to_string(),
                        "client_ip=203.0.113.42".to_string(),
                    ],
                },
            },
            Rule {
                id: "contact.gps_location".to_string(),
                category: CategoryId::CONTACT,
                description: "Precise GPS coordinates (latitude/longitude)".to_string(),
                prefilter_literals: vec!["latitude", "longitude", "geo_coords", "gps"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(
                    r#"(?i)(?:latitude|lat)["']?\s*[:=]\s*["']?-?[0-9]{1,2}\.[0-9]{4,8}["']?[,;\s]+["']?(?:longitude|lon|lng)["']?\s*[:=]\s*["']?-?[0-9]{1,3}\.[0-9]{4,8}["']?"#,
                )
                .unwrap(),
                validator_id: Some("gps_coords".to_string()),
                context_keywords: vec![],
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec!["latitude=52.520008, longitude=13.404954".to_string()],
                    negative: vec!["latitude=95.520008, longitude=13.404954".to_string()],
                },
            },
            Rule {
                id: "contact.dob".to_string(),
                category: CategoryId::CONTACT,
                description: "Date of birth field (DOB)".to_string(),
                prefilter_literals: vec!["date_of_birth", "birth_date", "birthdate", "dob"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(
                    r#"(?i)\b(?:date_of_birth|birth_date|birthdate|dob)\b["']?\s*[:=]\s*["']?(?:[12][09][0-9]{2}[-/.][01][0-9][-/.][0-3][0-9]|[0-3][0-9][-/.][01][0-9][-/.][12][09][0-9]{2})["']?"#,
                )
                .unwrap(),
                validator_id: Some("dob".to_string()),
                context_keywords: vec![],
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec!["dob=1985-07-09".to_string()],
                    negative: vec!["dob=1985-13-09".to_string()],
                },
            },
            Rule {
                id: "contact.physical_address".to_string(),
                category: CategoryId::CONTACT,
                description: "Structured physical / home / billing address field".to_string(),
                prefilter_literals: vec![
                    "street_address",
                    "home_address",
                    "billing_address",
                    "shipping_address",
                    "postal_address",
                    "address",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(
                    r#"(?i)(?:\b(?:street_address|home_address|billing_address|shipping_address|postal_address)\b["']?\s*[:=]\s*["'][^"'\r\n]{6,120}["']|\baddress\b["']?\s*[:=]\s*["']?[0-9]{1,6}[A-Za-z]?\s+[^"'\r\n]{2,100}\b(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Drive|Dr\.?|Lane|Ln\.?|Way|Court|Ct\.?|Place|Pl\.?|Parkway|Pkwy\.?|Circle|Cir\.?)\b[^"'\r\n]{0,60})"#,
                )
                .unwrap(),
                validator_id: None,
                context_keywords: vec![],
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec![r#"home_address = "221B Baker Street""#.to_string()],
                    negative: vec!["let x = 1;".to_string()],
                },
            },
            Rule {
                id: "contact.security_qa".to_string(),
                category: CategoryId::CONTACT,
                description: "Mother's maiden name / security question answer".to_string(),
                prefilter_literals: vec![
                    "mothers_maiden_name",
                    "maiden_name",
                    "security_answer",
                    "secret_answer",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(
                    r#"(?i)\b(?:mothers_maiden_name|maiden_name|security_answer|secret_answer)\b["']?\s*[:=]\s*["'][^"'\r\n]{2,80}["']"#,
                )
                .unwrap(),
                validator_id: None,
                context_keywords: vec![
                    "mothers_maiden_name",
                    "maiden_name",
                    "security_answer",
                    "secret_answer",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec![r#"mothers_maiden_name = "Sidorova""#.to_string()],
                    negative: vec!["let x = 1;".to_string()],
                },
            },
            Rule {
                id: "contact.special_category_gdpr".to_string(),
                category: CategoryId::CONTACT,
                description: "GDPR Art. 9 special category personal data (health, biometric, ethnicity, religion)".to_string(),
                prefilter_literals: vec![
                    "hiv_status",
                    "medical_condition",
                    "diagnosis",
                    "icd10",
                    "blood_type",
                    "biometric_template",
                    "voiceprint",
                    "ethnicity",
                    "sexual_orientation",
                    "political_views",
                    "religion",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(
                    r#"(?i)\b(?:hiv_status|medical_condition|diagnosis|icd10|blood_type|biometric_template|voiceprint|ethnicity|sexual_orientation|political_views|religion)\b["']?\s*[:=]\s*["'][^"'\r\n]{2,80}["']"#,
                )
                .unwrap(),
                validator_id: None,
                context_keywords: vec![],
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec![r#"diagnosis = "Type 2 diabetes""#.to_string()],
                    negative: vec!["let x = 1;".to_string()],
                },
            },
            Rule {
                id: "contact.person_full_name".to_string(),
                category: CategoryId::CONTACT,
                description: "Popular US & European full name (Latin, Cyrillic, Greek; diacritics, hyphens, apostrophes)".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(
                    r"\b\p{Lu}[\p{Ll}\p{Mn}]{1,20}(?:-\p{Lu}[\p{Ll}\p{Mn}]{1,20})? (?:(?:van|von|de|del|della|degli|di|du|da|do|dos|das|la|le|der|den) ){0,2}(?:(?:[Dd]ell|[DdLlOo])['’])?\p{Lu}(?:[\p{Ll}\p{Mn}]{1,22}|c\p{Lu}[\p{Ll}\p{Mn}]{1,18}|ac\p{Lu}[\p{Ll}\p{Mn}]{1,18})(?:-\p{Lu}[\p{Ll}\p{Mn}]{1,22})?\b",
                )
                .unwrap(),
                validator_id: Some("person_full_name".to_string()),
                context_keywords: vec![],
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec![
                        "Michael Johnson".to_string(),
                        "Lukas Müller".to_string(),
                        "Jean-Pierre Moreau".to_string(),
                        "Marco D'Angelo".to_string(),
                        "Елена Соколова".to_string(),
                        "Νίκος Γεωργίου".to_string(),
                    ],
                    negative: vec!["Docker Image".to_string()],
                },
            },
        ]
    }
}

pub struct BinaryDumpRulePack;

impl RulePack for BinaryDumpRulePack {
    fn pack_id(&self) -> &'static str {
        "builtin.binary_dump"
    }

    fn categories(&self) -> Vec<CategoryMeta> {
        vec![CategoryMeta {
            id: CategoryId::BINARY_DUMP,
            display_name: "Binary Dumps & Databases".to_string(),
            default_severity: Verdict::HardBlock,
        }]
    }

    fn rules(&self) -> Vec<Rule> {
        vec![]
    }
}

pub struct CryptoRecoveryRulePack;

impl RulePack for CryptoRecoveryRulePack {
    fn pack_id(&self) -> &'static str {
        "builtin.crypto"
    }

    fn categories(&self) -> Vec<CategoryMeta> {
        vec![CategoryMeta {
            id: CategoryId::CRYPTO,
            display_name: "Crypto & Recovery Keys".to_string(),
            default_severity: Verdict::HardBlock,
        }]
    }

    fn rules(&self) -> Vec<Rule> {
        vec![
            Rule {
                id: "crypto.bip39_mnemonic".to_string(),
                category: CategoryId::CRYPTO,
                description: "BIP-39 mnemonic seed phrase (12/15/18/21/24 words, checksum validated)".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(
                    r#"\b[A-Za-z]{3,8}(?:(?:[\s,"'\[\]-]|\d{1,2}[.)])+[A-Za-z]{3,8}){11,}\b"#,
                )
                .unwrap(),
                validator_id: Some("bip39_mnemonic".to_string()),
                context_keywords: vec![
                    "mnemonic",
                    "seed",
                    "bip39",
                    "phrase",
                    "recovery",
                    "recovery_phrase",
                    "seed_phrase",
                    "wallet",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec![[
                        "seed=",
                        "battle rubber water emotion member job ",
                        "duty edit dust private over awkward",
                    ]
                    .concat()],
                    negative: vec![
                        [
                            "seed=",
                            "battle rubber water emotion member job ",
                            "duty edit dust private over abandon",
                        ]
                        .concat(),
                        format!("seed={} about", ["abandon"; 11].join(" ")),
                    ],
                },
            },
            Rule {
                id: "crypto.btc_wif".to_string(),
                category: CategoryId::CRYPTO,
                description: "Bitcoin Wallet Import Format (WIF) private key (Base58Check 0x80)".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(
                    r"\b(?:5[1-9A-HJ-NP-Za-km-z]{50}|[KL][1-9A-HJ-NP-Za-km-z]{51})\b",
                )
                .unwrap(),
                validator_id: Some("btc_wif".to_string()),
                context_keywords: vec![
                    "wif",
                    "bitcoin",
                    "btc",
                    "privkey",
                    "private_key",
                    "wallet",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec![[
                        "wif=",
                        "Kx4VrAUPd3cbNcyKcCPKRxmQmD2h",
                        "XRrR2i59XECrU2GU9UV7Xe2U",
                    ]
                    .concat()],
                    negative: vec![[
                        "wif=",
                        "Kx4VrAUPd3cbNcyKcCPKRxmQmD2h",
                        "XRrR2i59XECrU2GU9UV7Xe2V",
                    ]
                    .concat()],
                },
            },
            Rule {
                id: "crypto.bip32_xprv".to_string(),
                category: CategoryId::CRYPTO,
                description: "BIP-32 extended private key (xprv/yprv/zprv, Base58Check)".to_string(),
                prefilter_literals: vec!["xprv", "yprv", "zprv"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                pattern: Regex::new(r"\b[xyz]prv[1-9A-HJ-NP-Za-km-z]{100,112}\b").unwrap(),
                validator_id: Some("bip32_xprv".to_string()),
                context_keywords: vec![
                    "xprv",
                    "yprv",
                    "zprv",
                    "bip32",
                    "hd_key",
                    "master_key",
                    "wallet",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec![[
                        "hd=",
                        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMM",
                        "o63oStZzF9JZyaXQ5Q9GvL2qi9fgGUMge7gjFt3QMscUqWTwLkKZYdcxy4h",
                    ]
                    .concat()],
                    negative: vec![[
                        "hd=",
                        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMM",
                        "o63oStZzF9JZyaXQ5Q9GvL2qi9fgGUMge7gjFt3QMscUqWTwLkKZYdcxy4i",
                    ]
                    .concat()],
                },
            },
            Rule {
                id: "crypto.btc_address".to_string(),
                category: CategoryId::CRYPTO,
                description: "Bitcoin address (Bech32/Bech32m or Base58Check P2PKH/P2SH)".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(
                    r"\b(?:(?:bc1|tb1|BC1|TB1)[qpzry9x8gf2tvdw0s3jn54khce6mua7lQPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{11,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b",
                )
                .unwrap(),
                validator_id: Some("btc_address".to_string()),
                context_keywords: vec!["btc", "bitcoin", "address", "wallet", "bc1", "tb1"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec![
                        ["btc=", "173LyQTzYp4YaRvx", "Cy7NAKwaeRdcyjnHTG"].concat(),
                    ],
                    negative: vec![
                        ["btc=", "173LyQTzYp4YaRvx", "Cy7NAKwaeRdcyjnHTH"].concat(),
                    ],
                },
            },
            Rule {
                id: "crypto.eth_address".to_string(),
                category: CategoryId::CRYPTO,
                description: "Ethereum address (EIP-55 mixed-case Keccak-256 checksum)".to_string(),
                prefilter_literals: vec!["0x".to_string()],
                pattern: Regex::new(r"\b0x[0-9a-fA-F]{40}\b").unwrap(),
                validator_id: Some("eth_address".to_string()),
                context_keywords: vec!["eth", "ethereum", "evm", "wallet", "address", "erc20"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec![
                        ["eth=", "0x", "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"].concat(),
                    ],
                    negative: vec![
                        ["eth=", "0x", "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"].concat(),
                    ],
                },
            },
            Rule {
                id: "recovery.onepassword_secret_key".to_string(),
                category: CategoryId::CRYPTO,
                description: "1Password Secret Key (A3-6-6-5-5-5-5 or A3-6-11-5-5-5)".to_string(),
                prefilter_literals: vec!["A3-".to_string()],
                pattern: Regex::new(
                    r"\bA3-[2-9A-HJ-NP-TV-Z]{6}-(?:[2-9A-HJ-NP-TV-Z]{6}-[2-9A-HJ-NP-TV-Z]{5}-[2-9A-HJ-NP-TV-Z]{5}-[2-9A-HJ-NP-TV-Z]{5}-[2-9A-HJ-NP-TV-Z]{5}|[2-9A-HJ-NP-TV-Z]{11}-[2-9A-HJ-NP-TV-Z]{5}-[2-9A-HJ-NP-TV-Z]{5}-[2-9A-HJ-NP-TV-Z]{5})\b",
                )
                .unwrap(),
                validator_id: Some("onepassword_secret_key".to_string()),
                context_keywords: vec!["1password", "onepassword", "secret_key", "emergency_kit"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec![
                        ["A3-", "9X2K4M", "-7P3Q8R", "-2W5Z9", "-4B6C8", "-3D7F2", "-5G9H4"]
                            .concat(),
                        ["A3-", "9X2K4M", "-7P3Q8R2W5Z9", "-4B6C8", "-3D7F2", "-5G9H4"]
                            .concat(),
                        ["A3-", "9X2K4M", "-7P3Q8R", "-LJVD4", "-4B6C8", "-3D7F2", "-5G9H4"]
                            .concat(),
                    ],
                    negative: vec![
                        ["A3-", "1X2K4M", "-7P3Q8R", "-2W5Z9", "-4B6C8", "-3D7F2", "-5G9H4"]
                            .concat(),
                        ["A3-", "UX2K4M", "-7P3Q8R", "-2W5Z9", "-4B6C8", "-3D7F2", "-5G9H4"]
                            .concat(),
                    ],
                },
            },
            Rule {
                id: "recovery.bitlocker_key".to_string(),
                category: CategoryId::CRYPTO,
                description: "Windows BitLocker 48-digit recovery key (8x6 digits divisible by 11)".to_string(),
                prefilter_literals: vec![],
                pattern: Regex::new(r"\b\d{6}(?:-\d{6}){7}\b").unwrap(),
                validator_id: Some("bitlocker_key".to_string()),
                context_keywords: vec![
                    "bitlocker",
                    "recovery_key",
                    "recovery key",
                    "drive_encryption",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec![[
                        "000011", "000022", "000033", "000044", "000055", "000066", "000077",
                        "720885",
                    ]
                    .join("-")],
                    negative: vec![[
                        "000011", "000022", "000033", "000044", "000055", "000066", "000077",
                        "720886",
                    ]
                    .join("-")],
                },
            },
            Rule {
                id: "recovery.age_secret_key".to_string(),
                category: CategoryId::CRYPTO,
                description: "age encryption secret key (AGE-SECRET-KEY-1..., Bech32)".to_string(),
                prefilter_literals: vec!["AGE-SECRET-KEY-1".to_string()],
                pattern: Regex::new(
                    r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b",
                )
                .unwrap(),
                validator_id: Some("age_secret_key".to_string()),
                context_keywords: vec!["age", "secret_key", "identity", "AGE-SECRET-KEY"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                base_verdict: BaseVerdict::HardBlockIfValid,
                test_cases: RuleTestCases {
                    positive: vec![[
                        "AGE-SECRET-KEY-1",
                        "XVENXVENXVENXVENXVENXVENXVENXVEN",
                        "XVENXVENXVENXVENXVES5R36HA",
                    ]
                    .concat()],
                    negative: vec![[
                        "AGE-SECRET-KEY-1",
                        "XVENXVENXVENXVENXVENXVENXVENXVEN",
                        "XVENXVENXVENXVENXVES5R36HB",
                    ]
                    .concat()],
                },
            },
            Rule {
                id: "recovery.apple_filevault_key".to_string(),
                category: CategoryId::CRYPTO,
                description: "Apple FileVault / iCloud recovery key (6x4 or 7x4 alphanumeric, context required)".to_string(),
                prefilter_literals: vec![
                    "recovery",
                    "filevault",
                    "apple",
                    "icloud",
                    "emergency",
                    "prk",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                pattern: Regex::new(r"\b[A-Z0-9]{4}(?:-[A-Z0-9]{4}){5,6}\b").unwrap(),
                validator_id: Some("apple_filevault_key".to_string()),
                context_keywords: vec![
                    "recovery",
                    "filevault",
                    "apple",
                    "icloud",
                    "emergency kit",
                    "recovery_key",
                    "recovery key",
                    "personal recovery key",
                    "prk",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                base_verdict: BaseVerdict::ContextRequired,
                test_cases: RuleTestCases {
                    positive: vec![format!(
                        "FileVault recovery key: {}",
                        ["X8K2", "P9M4", "Q3R7", "V5W9", "Z2N6", "B4T8"].join("-")
                    )],
                    negative: vec![
                        ["X8K2", "P9M4", "Q3R7", "V5W9", "Z2N6", "B4T8"].join("-"),
                        format!(
                            "FileVault recovery key: {}",
                            ["AAAA", "AAAA", "AAAA", "AAAA", "AAAA", "AAAA"].join("-")
                        ),
                    ],
                },
            },
        ]
    }
}

pub fn default_rule_packs() -> Vec<Box<dyn RulePack>> {
    vec![
        Box::new(PciRulePack),
        Box::new(NationalIdRulePack),
        Box::new(ContactRulePack),
        Box::new(BinaryDumpRulePack),
        Box::new(CryptoRecoveryRulePack),
    ]
}

pub fn load_default_rules_and_categories() -> (DefaultCategoryRegistry, Vec<Rule>) {
    let mut reg = DefaultCategoryRegistry::new();
    let mut rules = Vec::new();
    for pack in default_rule_packs() {
        for cat in pack.categories() {
            reg.register(cat);
        }
        rules.extend(pack.rules());
    }
    (reg, rules)
}

pub fn verify_all_rules(
    rules: &[Rule],
    validators: &HashMap<String, Arc<dyn Validator>>,
) -> Result<usize, Vec<String>> {
    let mut errors = Vec::new();
    let mut checked = 0usize;

    for rule in rules {
        for pos in &rule.test_cases.positive {
            checked += 1;
            let matched = eval_rule_sample(rule, pos, validators);
            if !matched {
                errors.push(format!("Rule '{}' positive case failed: {}", rule.id, pos));
            }
        }
        for neg in &rule.test_cases.negative {
            checked += 1;
            let matched = eval_rule_sample(rule, neg, validators);
            if matched {
                errors.push(format!(
                    "Rule '{}' negative case unexpectedly matched: {}",
                    rule.id, neg
                ));
            }
        }
    }

    if errors.is_empty() {
        Ok(checked)
    } else {
        Err(errors)
    }
}

fn eval_rule_sample(
    rule: &Rule,
    sample: &str,
    validators: &HashMap<String, Arc<dyn Validator>>,
) -> bool {
    let bytes = sample.as_bytes();
    let lower = sample.to_ascii_lowercase();
    let has_kw = rule
        .context_keywords
        .iter()
        .any(|kw| lower.contains(&kw.to_ascii_lowercase()));

    for m in rule.pattern.find_iter(bytes) {
        let cand = String::from_utf8_lossy(m.as_bytes());
        let status = if let Some(ref vid) = rule.validator_id {
            if let Some(v) = validators.get(vid) {
                let ctx = ValidationContext {
                    line_bytes: bytes,
                    path: Path::new("rule_check.txt"),
                    has_context_keyword: has_kw,
                    match_start: Some(m.start()),
                };
                v.validate(&cand, &ctx)
            } else {
                ValidationStatus::Valid
            }
        } else {
            ValidationStatus::Valid
        };
        if status == ValidationStatus::Valid {
            return true;
        }
    }
    false
}

pub const ALL_BINARY_RULES: &[&str] = &[
    "binary.sqlite_db",
    "binary.pg_dump",
    "binary.parquet",
    "binary.excel",
    "binary.archive",
    "binary.database_backup",
];

pub const ALL_COMPOSITE_RULES: &[&str] = &[
    "composite.multi_pii_line",
    "composite.pii_table_dump",
    "composite.bulk_emails",
];

pub struct FilteredAnalyzers {
    pub rules: Vec<Rule>,
    pub enabled_binary_rules: HashSet<String>,
    pub enabled_composite_rules: HashSet<String>,
}

pub fn filter_rules_by_only(
    all_rules: Vec<Rule>,
    cats: &DefaultCategoryRegistry,
    only_tokens: &[String],
) -> Result<(Vec<Rule>, bool), String> {
    filter_rules_by_only_and_exclude(all_rules, cats, only_tokens, &[])
}

pub fn filter_rules_by_only_and_exclude(
    all_rules: Vec<Rule>,
    cats: &DefaultCategoryRegistry,
    only_tokens: &[String],
    exclude_tokens: &[String],
) -> Result<(Vec<Rule>, bool), String> {
    let res = filter_analyzers_by_only_and_exclude(all_rules, cats, only_tokens, exclude_tokens)?;
    let scan_binaries = !res.enabled_binary_rules.is_empty();
    Ok((res.rules, scan_binaries))
}

pub fn filter_analyzers_by_only_and_exclude(
    all_rules: Vec<Rule>,
    cats: &DefaultCategoryRegistry,
    only_tokens: &[String],
    exclude_tokens: &[String],
) -> Result<FilteredAnalyzers, String> {
    filter_analyzers_with_preset(all_rules, cats, only_tokens, None, &[], exclude_tokens)
}

/// Filters built-in, custom, binary, and composite analyzers using CLI `--only`,
/// an optional active [`ScanPreset`], exact custom `[[rules]]` IDs from config,
/// and `--exclude`.
///
/// Preset selector tokens are resolved strictly against built-in rules so a
/// custom rule ID that collides with a region/category/rule name (such as
/// `"us"`, `"contact"`, or `"Contact.Email"`) cannot shadow built-in rules;
/// custom rule IDs are then added by exact ID unless excluded via `--exclude`.
pub fn filter_analyzers_with_preset(
    all_rules: Vec<Rule>,
    cats: &DefaultCategoryRegistry,
    cli_only: &[String],
    preset: Option<ScanPreset>,
    custom_rule_ids: &[String],
    exclude_tokens: &[String],
) -> Result<FilteredAnalyzers, String> {
    let custom_set: HashSet<&str> = custom_rule_ids.iter().map(String::as_str).collect();

    let (selected_cats, selected_ids, mut enabled_binary_rules, mut enabled_composite_rules) =
        if !cli_only.is_empty() {
            let sel = resolve_selector_tokens(&all_rules, cats, cli_only)?;
            (
                Some(sel.categories),
                Some(sel.rule_ids),
                sel.binary_rules,
                sel.composite_rules,
            )
        } else if let Some(preset_tokens) = preset.and_then(ScanPreset::only_tokens) {
            let tokens: Vec<String> = preset_tokens.iter().map(|s| (*s).to_string()).collect();
            let builtin_rules: Vec<Rule> = all_rules
                .iter()
                .filter(|r| !custom_set.contains(r.id.as_str()))
                .cloned()
                .collect();
            let mut sel = resolve_selector_tokens(&builtin_rules, cats, &tokens)?;
            for id in custom_rule_ids {
                sel.rule_ids.insert(id.clone());
            }
            (
                Some(sel.categories),
                Some(sel.rule_ids),
                sel.binary_rules,
                sel.composite_rules,
            )
        } else {
            (
                None,
                None,
                ALL_BINARY_RULES.iter().map(|s| (*s).to_string()).collect(),
                ALL_COMPOSITE_RULES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            )
        };

    if !exclude_tokens.is_empty() {
        let mut excl = resolve_selector_tokens(&all_rules, cats, exclude_tokens)?;
        for raw_tok in exclude_tokens {
            let trimmed = raw_tok.trim();
            if custom_set.contains(trimmed) {
                excl.rule_ids.insert(trimmed.to_string());
            }
        }
        for b in &excl.binary_rules {
            enabled_binary_rules.remove(b);
        }
        for c in &excl.composite_rules {
            enabled_composite_rules.remove(c);
        }
        let excluded_cats = excl.categories;
        let excluded_ids = excl.rule_ids;
        let filtered = all_rules
            .into_iter()
            .filter(|r| {
                let cat_lower = r.category.as_str().to_ascii_lowercase();
                let included = match (&selected_cats, &selected_ids) {
                    (Some(sc), Some(si)) => sc.contains(&cat_lower) || si.contains(&r.id),
                    _ => true,
                };
                let excluded = excluded_cats.contains(&cat_lower) || excluded_ids.contains(&r.id);
                included && !excluded
            })
            .collect();
        return Ok(FilteredAnalyzers {
            rules: filtered,
            enabled_binary_rules,
            enabled_composite_rules,
        });
    }

    let filtered = all_rules
        .into_iter()
        .filter(|r| {
            let cat_lower = r.category.as_str().to_ascii_lowercase();
            match (&selected_cats, &selected_ids) {
                (Some(sc), Some(si)) => sc.contains(&cat_lower) || si.contains(&r.id),
                _ => true,
            }
        })
        .collect();

    Ok(FilteredAnalyzers {
        rules: filtered,
        enabled_binary_rules,
        enabled_composite_rules,
    })
}

struct SelectorResolution {
    categories: HashSet<String>,
    rule_ids: HashSet<String>,
    binary_rules: HashSet<String>,
    composite_rules: HashSet<String>,
}

fn resolve_selector_tokens(
    all_rules: &[Rule],
    cats: &DefaultCategoryRegistry,
    tokens: &[String],
) -> Result<SelectorResolution, String> {
    let mut selected_categories = HashSet::new();
    let mut selected_rule_ids = HashSet::new();
    let mut selected_binary_rules = HashSet::new();
    let mut selected_composite_rules = HashSet::new();

    for raw_tok in tokens {
        let tok = raw_tok.trim().to_ascii_lowercase();
        if tok.is_empty() {
            continue;
        }

        if matches!(
            tok.as_str(),
            "binary_dump" | "binary" | "binaries" | "binary.dump"
        ) {
            selected_categories.insert("binary_dump".to_string());
            for &b in ALL_BINARY_RULES {
                selected_binary_rules.insert(b.to_string());
            }
            continue;
        }

        if let Some(exact_bin) = match tok.as_str() {
            "binary.sqlite_db" => Some("binary.sqlite_db"),
            "binary.pg_dump" | "binary.postgres_dump" => Some("binary.pg_dump"),
            "binary.excel" | "binary.excel_spreadsheet" => Some("binary.excel"),
            "binary.parquet" => Some("binary.parquet"),
            "binary.archive" => Some("binary.archive"),
            "binary.database_backup" => Some("binary.database_backup"),
            _ => None,
        } {
            selected_binary_rules.insert(exact_bin.to_string());
            continue;
        }

        if tok == "composite" {
            for &c in ALL_COMPOSITE_RULES {
                selected_composite_rules.insert(c.to_string());
            }
            continue;
        }

        if let Some(&exact_comp) = ALL_COMPOSITE_RULES.iter().find(|&&c| c == tok) {
            selected_composite_rules.insert(exact_comp.to_string());
            continue;
        }

        if cats
            .all()
            .iter()
            .any(|c| c.id.as_str().eq_ignore_ascii_case(&tok))
        {
            if tok == "contact" {
                for &c in ALL_COMPOSITE_RULES {
                    selected_composite_rules.insert(c.to_string());
                }
            }
            selected_categories.insert(tok);
            continue;
        }

        if let Some(matched) = all_rules.iter().find(|r| r.id.eq_ignore_ascii_case(&tok)) {
            selected_rule_ids.insert(matched.id.clone());
            continue;
        }

        let region_prefixes: &[&str] = match tok.as_str() {
            "us" => &["us."],
            "eu" => &["eu."],
            "uk" => &["uk."],
            "br" => &["br."],
            "cis" | "ru" => &["ru.", "ua.", "kz."],
            "ca" => &["ca."],
            "in" => &["in."],
            "au" => &["au."],
            "sg" => &["sg."],
            "jp" => &["jp."],
            "apac" => &["au.", "in.", "sg.", "jp."],
            "recovery" => &["recovery."],
            _ => &[],
        };
        if !region_prefixes.is_empty() {
            for r in all_rules {
                if region_prefixes.iter().any(|p| r.id.starts_with(p)) {
                    selected_rule_ids.insert(r.id.clone());
                }
            }
            if tok == "us" {
                selected_rule_ids.insert("pci.us_aba".to_string());
            } else if tok == "uk" {
                selected_rule_ids.insert("eu.uk_nino".to_string());
            }
            continue;
        }

        let alias_rules: &[&str] = match tok.as_str() {
            "email" | "emails" => &["contact.email"],
            "phone" | "phones" => &["contact.phone_e164"],
            "name" | "names" => &["contact.person_name_field", "contact.person_full_name"],
            "pan" | "card" | "cards" => &["pci.pan"],
            "track" => &["pci.track1", "pci.track2"],
            "track1" => &["pci.track1"],
            "track2" => &["pci.track2"],
            "iban" => &["pci.iban"],
            "swift" | "bic" => &["pci.swift_bic"],
            "cvv" | "cvc" => &["pci.cvv"],
            "aba" => &["pci.us_aba"],
            "ssn" => &["us.ssn_dashed", "us.ssn_plain"],
            "itin" => &["us.itin"],
            "nir" => &["eu.fr_nir"],
            "cf" => &["eu.it_cf"],
            "steuer" => &["eu.de_steuer_id"],
            "rvnr" => &["eu.de_rvnr"],
            "pesel" => &["eu.pl_pesel"],
            "bsn" => &["eu.nl_bsn"],
            "nino" => &["eu.uk_nino"],
            "dni" | "nie" => &["eu.es_dni_nie"],
            "personnummer" => &["eu.se_personnummer"],
            "mrz" | "passport" => &["id.mrz_td3", "id.mrz_td1"],
            "mrz_td1" => &["id.mrz_td1"],
            "ehic" => &["eu.ehic"],
            "kvnr" => &["eu.de_kvnr"],
            "nuss" | "naf" => &["eu.es_nuss"],
            "btw" => &["eu.nl_btw"],
            "piva" => &["eu.it_piva"],
            "siren" | "siret" => &["eu.fr_siren"],
            "dvla" => &["uk.driving_licence"],
            "utr" => &["uk.utr"],
            "chi" => &["uk.chi"],
            "npi" => &["us.npi"],
            "mbi" | "medicare" => &["us.mbi"],
            "dea" => &["us.dea"],
            "cns" => &["br.cns"],
            "cnh" => &["br.cnh"],
            "pis" | "pasep" | "nit" => &["br.pis"],
            "cnpj" => &["br.cnpj"],
            "titulo" | "titulo_eleitor" => &["br.titulo_eleitor"],
            "uk_vat" => &["uk.vat"],
            "snils" => &["ru.snils"],
            "inn" => &["ru.inn"],
            "oms" | "enp" => &["ru.oms"],
            "phi" | "medical" => &[
                "uk.nhs",
                "uk.chi",
                "eu.ehic",
                "eu.de_kvnr",
                "us.npi",
                "us.mbi",
                "us.dea",
                "br.cns",
                "ru.oms",
                "contact.special_category_gdpr",
            ],
            "rnokpp" | "ipn" => &["ua.rnokpp"],
            "iin" => &["kz.iin"],
            "sin" => &["ca.sin"],
            "cpf" => &["br.cpf"],
            "aadhaar" | "aadhar" => &["in.aadhaar"],
            "ahv" | "avs" => &["eu.ch_ahv"],
            "nhs" => &["uk.nhs"],
            "imei" => &["contact.imei"],
            "pin" | "banking_pin" => &["pci.banking_pin"],
            "vin" => &["contact.vin"],
            "imsi" => &["contact.imsi"],
            "mac" => &["contact.mac_address"],
            "ip" => &["contact.user_ip"],
            "gps" | "geo" => &["contact.gps_location"],
            "dob" => &["contact.dob"],
            "address" => &["contact.physical_address"],
            "security_qa" | "maiden_name" => &["contact.security_qa"],
            "bip39" | "mnemonic" | "seed" => &["crypto.bip39_mnemonic"],
            "wif" => &["crypto.btc_wif"],
            "xprv" | "bip32" => &["crypto.bip32_xprv"],
            "btc" => &["crypto.btc_address", "crypto.btc_wif"],
            "eth" => &["crypto.eth_address"],
            "1password" | "onepassword" => &["recovery.onepassword_secret_key"],
            "bitlocker" => &["recovery.bitlocker_key"],
            "age" => &["recovery.age_secret_key"],
            "filevault" => &["recovery.apple_filevault_key"],
            "gdpr_special" | "health" => &["contact.special_category_gdpr"],
            "full_name" | "person_name" => &["contact.person_full_name"],
            _ => {
                return Err(format!(
                    "unknown analyzer '{raw_tok}'. Run 'veripii rules list' to see available categories, aliases, and rule IDs."
                ));
            }
        };

        for &id in alias_rules {
            selected_rule_ids.insert(id.to_string());
        }
    }

    Ok(SelectorResolution {
        categories: selected_categories,
        rule_ids: selected_rule_ids,
        binary_rules: selected_binary_rules,
        composite_rules: selected_composite_rules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_rules_pass_self_check() {
        let (_cats, rules) = load_default_rules_and_categories();
        let validators = veripii_validators::default_validators();
        let res = verify_all_rules(&rules, &validators);
        assert!(res.is_ok(), "rule check errors: {:?}", res.err());
        assert!(res.unwrap() >= 30);
    }

    #[test]
    fn filter_rules_by_only_supports_aliases_categories_and_rejects_unknown() {
        let (cats, rules) = load_default_rules_and_categories();

        let (email_phone, bin1) =
            filter_rules_by_only(rules.clone(), &cats, &["email".into(), "phone".into()]).unwrap();
        assert!(!bin1);
        assert_eq!(email_phone.len(), 2);
        assert!(email_phone.iter().any(|r| r.id == "contact.email"));
        assert!(email_phone.iter().any(|r| r.id == "contact.phone_e164"));

        let (pci_only, bin2) = filter_rules_by_only(rules.clone(), &cats, &["pci".into()]).unwrap();
        assert!(!bin2);
        assert!(pci_only.iter().all(|r| r.category == CategoryId::PCI));
        assert!(pci_only.len() >= 4);

        let err =
            filter_rules_by_only(rules.clone(), &cats, &["unknown_thing".into()]).unwrap_err();
        assert!(err.contains("unknown analyzer 'unknown_thing'"));
    }

    #[test]
    fn p2_1_de_rvnr_rule_and_binary_only_filters() {
        let (cats, rules) = load_default_rules_and_categories();
        assert!(
            rules.iter().any(|r| r.id == "eu.de_rvnr"),
            "eu.de_rvnr rule must be registered in NationalIdRulePack"
        );
        let validators = veripii_validators::default_validators();
        let res = verify_all_rules(&rules, &validators);
        assert!(res.is_ok(), "rule check errors: {:?}", res.err());

        let (rvnr_only, bin_rvnr) =
            filter_rules_by_only(rules.clone(), &cats, &["rvnr".into()]).unwrap();
        assert!(!bin_rvnr);
        assert_eq!(rvnr_only.len(), 1);
        assert_eq!(rvnr_only[0].id, "eu.de_rvnr");

        for tok in ["binary.dump", "binary.database_backup", "binary.sqlite_db"] {
            let (_bin_rules, scan_bin) =
                filter_rules_by_only(rules.clone(), &cats, &[tok.into()]).unwrap();
            assert!(scan_bin, "{tok} must enable binary scanning");
        }
    }

    #[test]
    fn filter_rules_supports_exclude_and_region_aliases() {
        let (cats, rules) = load_default_rules_and_categories();

        let (br_only, bin_br) =
            filter_rules_by_only_and_exclude(rules.clone(), &cats, &["br".into()], &[]).unwrap();
        assert!(!bin_br);
        assert!(br_only.iter().any(|r| r.id == "br.cpf"));
        assert!(br_only.iter().any(|r| r.id == "br.cns"));
        assert!(br_only.iter().all(|r| r.id.starts_with("br.")));

        let (uk_only, _) =
            filter_rules_by_only_and_exclude(rules.clone(), &cats, &["uk".into()], &[]).unwrap();
        assert!(uk_only.iter().any(|r| r.id == "uk.nhs"));
        assert!(uk_only.iter().any(|r| r.id == "eu.uk_nino"));
        assert!(uk_only.iter().any(|r| r.id == "uk.vat"));

        let (no_br_cis, bin_after_excl) = filter_rules_by_only_and_exclude(
            rules.clone(),
            &cats,
            &[],
            &["br".into(), "cis".into(), "binary".into()],
        )
        .unwrap();
        assert!(!bin_after_excl);
        assert!(!no_br_cis.iter().any(|r| r.id.starts_with("br.")));
        assert!(!no_br_cis.iter().any(|r| r.id.starts_with("ru.")));
        assert!(no_br_cis.iter().any(|r| r.id == "pci.pan"));

        let (nat_no_us, _) = filter_rules_by_only_and_exclude(
            rules.clone(),
            &cats,
            &["national_id".into()],
            &["us".into()],
        )
        .unwrap();
        assert!(!nat_no_us.iter().any(|r| r.id.starts_with("us.")));
        assert!(nat_no_us.iter().any(|r| r.id == "eu.fr_nir"));

        let (apac_only, _) =
            filter_rules_by_only_and_exclude(rules.clone(), &cats, &["apac".into()], &[]).unwrap();
        let apac_ids: Vec<&str> = apac_only.iter().map(|r| r.id.as_str()).collect();
        for expected in [
            "au.tfn",
            "au.medicare",
            "in.aadhaar",
            "in.pan",
            "sg.nric",
            "jp.my_number",
        ] {
            assert!(apac_ids.contains(&expected), "missing {expected} in apac");
        }
        assert_eq!(apac_ids.len(), 6);

        for (alias, expected_prefix) in [("au", "au."), ("sg", "sg."), ("jp", "jp.")] {
            let (filtered, _) =
                filter_rules_by_only_and_exclude(rules.clone(), &cats, &[alias.into()], &[])
                    .unwrap();
            assert!(!filtered.is_empty(), "{alias} should match rules");
            assert!(filtered.iter().all(|r| r.id.starts_with(expected_prefix)));
        }
    }

    #[test]
    fn eu_ehic_prefilter_covers_all_supported_countries() {
        let (_, rules) = load_default_rules_and_categories();
        let ehic = rules.iter().find(|r| r.id == "eu.ehic").unwrap();
        for prefix in ["80620", "80372", "80208", "80246", "80578"] {
            assert!(
                ehic.prefilter_literals.iter().any(|p| p == prefix),
                "missing eu.ehic prefilter literal {prefix}"
            );
        }
    }

    #[test]
    fn phi_and_oms_selectors_resolve() {
        let (cats, rules) = load_default_rules_and_categories();
        let (phi, _) =
            filter_rules_by_only_and_exclude(rules.clone(), &cats, &["phi".into()], &[]).unwrap();
        assert!(phi.iter().any(|r| r.id == "ru.oms"));
        assert!(phi.iter().any(|r| r.id == "uk.nhs"));
        assert!(phi.iter().any(|r| r.id == "us.mbi"));

        let (oms, _) =
            filter_rules_by_only_and_exclude(rules, &cats, &["oms".into()], &[]).unwrap();
        assert_eq!(oms.len(), 1);
        assert_eq!(oms[0].id, "ru.oms");
    }

    #[test]
    fn jp_my_number_regex_ascii_word_boundary() {
        let (_, rules) = load_default_rules_and_categories();
        let rule = rules.iter().find(|r| r.id == "jp.my_number").unwrap();

        let jp_line = "個人番号：1234567890123456 234567890121".as_bytes();
        let jp_matches: Vec<&[u8]> = rule
            .pattern
            .find_iter(jp_line)
            .map(|m| m.as_bytes())
            .collect();
        assert_eq!(jp_matches, vec![b"234567890121".as_slice()]);

        let ascii_line = b"my_number=1234567890123456 234567890121";
        let ascii_matches: Vec<&[u8]> = rule
            .pattern
            .find_iter(ascii_line)
            .map(|m| m.as_bytes())
            .collect();
        assert_eq!(ascii_matches, vec![b"234567890121".as_slice()]);

        assert_eq!(
            rule.pattern
                .find_iter("個人番号：1234567890123456".as_bytes())
                .count(),
            0
        );

        let attached: Vec<&[u8]> = rule
            .pattern
            .find_iter("個人番号234567890121".as_bytes())
            .map(|m| m.as_bytes())
            .collect();
        assert_eq!(attached, vec![b"234567890121".as_slice()]);
    }

    #[test]
    fn crypto_and_recovery_selectors_resolve() {
        let (cats, rules) = load_default_rules_and_categories();
        assert!(cats.get(&CategoryId::CRYPTO).is_some());

        let (crypto_all, _) =
            filter_rules_by_only_and_exclude(rules.clone(), &cats, &["crypto".into()], &[])
                .unwrap();
        assert_eq!(crypto_all.len(), 9);
        assert!(crypto_all.iter().all(|r| r.category == CategoryId::CRYPTO));

        let (recovery_only, _) =
            filter_rules_by_only_and_exclude(rules.clone(), &cats, &["recovery".into()], &[])
                .unwrap();
        assert_eq!(recovery_only.len(), 4);
        assert!(recovery_only.iter().all(|r| r.id.starts_with("recovery.")));

        let (bip39_only, _) =
            filter_rules_by_only_and_exclude(rules, &cats, &["bip39".into()], &[]).unwrap();
        assert_eq!(bip39_only.len(), 1);
        assert_eq!(bip39_only[0].id, "crypto.bip39_mnemonic");
    }
}
