use std::sync::OnceLock;

use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

/// Сырое значение PII/PCI. Живёт только между Stage 2 и Stage 4.
/// Намеренно НЕ реализует Serialize, Display, Clone.
pub struct SensitiveText(String);

impl SensitiveText {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SensitiveText {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SensitiveText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[REDACTED:len={}]", self.0.len())
    }
}

/// Безопасное представление находки для отчётов и логов.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedMatch {
    pub length: usize,
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    #[serde(skip)]
    value_digest: ValueDigest,
}

/// Digest of the matched value, kept in memory only so that a baseline can
/// key it. Unkeyed, so it is never serialized, printed or written to disk.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValueDigest(pub(crate) [u8; 32]);

impl ValueDigest {
    fn of(value: &[u8]) -> Self {
        Self(*blake3::hash(value).as_bytes())
    }
}

impl std::fmt::Debug for ValueDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

static FINGERPRINT_KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn process_fingerprint_key() -> &'static [u8; 32] {
    FINGERPRINT_KEY.get_or_init(|| {
        if let Ok(env_key) = std::env::var("VERIPII_FINGERPRINT_KEY")
            && !env_key.is_empty()
        {
            return blake3::derive_key("veripii-fingerprint-key-v1", env_key.as_bytes());
        }
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("OS CSPRNG failure generating fingerprint key");
        key
    })
}

impl RedactedMatch {
    pub fn from_raw(rule_id: &str, raw: &SensitiveText, unsafe_unredacted: bool) -> Self {
        Self::from_raw_keyed(rule_id, raw, unsafe_unredacted, process_fingerprint_key())
    }

    pub fn from_raw_keyed(
        rule_id: &str,
        raw: &SensitiveText,
        unsafe_unredacted: bool,
        key: &[u8; 32],
    ) -> Self {
        let mut hasher = blake3::Hasher::new_keyed(key);
        hasher.update(rule_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(raw.as_str().as_bytes());
        let hash = hasher.finalize();
        let hex = hash.to_hex();
        let fingerprint = hex[..16].to_string();

        let preview = if unsafe_unredacted {
            Some(raw.as_str().to_string())
        } else {
            None
        };

        Self {
            length: raw.len(),
            fingerprint,
            preview,
            value_digest: ValueDigest::of(raw.as_str().as_bytes()),
        }
    }

    /// For a composite finding, whose `raw` is only a description: names the
    /// data the finding stands for, so that a baseline notices when it changes.
    pub(crate) fn with_value(mut self, value: &[u8]) -> Self {
        self.value_digest = ValueDigest::of(value);
        self
    }

    pub(crate) fn value_digest(&self) -> &[u8; 32] {
        &self.value_digest.0
    }
}

/// Computes a BLAKE3 hex digest of arbitrary bytes (for in-memory TOCTOU checks).
pub fn hash_bytes_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Computes a deterministic BLAKE3 hex digest of a line after all sensitive spans
/// have been replaced with `<REDACTED>`.
pub fn hash_redacted_line(redacted_line: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"veripii:line:v1\0");
    hasher.update(redacted_line.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Computes a deterministic, length-independent SARIF `partialFingerprints["veripii/v1"]`
/// value from rule ID, normalized path, 0-based occurrence index in the file, and the
/// redacted line hash.
pub fn stable_sarif_fingerprint(
    rule_id: &str,
    normalized_path: &str,
    occurrence_index: usize,
    redacted_line_hash: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"veripii:fp:v1\0");
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(normalized_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(occurrence_index.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(redacted_line_hash.as_bytes());
    hasher.finalize().to_hex()[..32].to_string()
}

/// Returns a 32-byte key for deterministic, format-safe pseudonymization.
///
/// Uses `VERIPII_FINGERPRINT_KEY` (derived via BLAKE3 KDF with a dedicated
/// domain separator) when set and non-empty; otherwise generates an ephemeral
/// CSPRNG key for the current run/session.
pub fn pseudonym_key() -> Zeroizing<[u8; 32]> {
    if let Ok(env_key) = std::env::var("VERIPII_FINGERPRINT_KEY") {
        let env_key = Zeroizing::new(env_key);
        if !env_key.is_empty() {
            return Zeroizing::new(blake3::derive_key(
                "veripii-pseudonym-key-v1",
                env_key.as_bytes(),
            ));
        }
    }
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *key).expect("OS CSPRNG failure generating pseudonym key");
    key
}

/// Maps a rule ID (or `table.<kind>` column label) to a canonical pseudonym
/// kind and token prefix/suffix so that the same data in a CSV column, log line,
/// or JSON field hashes to the exact same token.
fn canonical_pseudonym_spec(rule_id: &str) -> (&str, &'static str, &'static str) {
    if rule_id == "contact.email" || rule_id.contains("email") {
        ("email", "user_", "@example.invalid")
    } else if rule_id.starts_with("pci.iban") || rule_id == "table.iban" {
        ("iban", "IBAN_", "")
    } else if rule_id.starts_with("pci.pan")
        || matches!(rule_id, "table.pan" | "table.card" | "table.pci")
    {
        ("pan", "CARD_", "")
    } else if rule_id.starts_with("pci.cvv")
        || rule_id.starts_with("pci.pin")
        || rule_id.starts_with("pci.track")
        || rule_id.starts_with("pci.aba")
        || rule_id.starts_with("pci.bic")
    {
        ("pci", "PCI_", "")
    } else if rule_id.starts_with("contact.phone") || rule_id == "table.phone" {
        ("phone", "PHONE_", "")
    } else if rule_id.starts_with("contact.address") || rule_id == "table.address" {
        ("address", "ADDR_", "")
    } else if rule_id.starts_with("device.ip") || rule_id == "table.ip" {
        ("ip", "IP_", "")
    } else if rule_id.starts_with("device.") {
        ("device", "DEVICE_", "")
    } else if rule_id.starts_with("crypto.") {
        ("crypto", "CRYPTO_", "")
    } else if rule_id.starts_with("recovery.") {
        ("recovery", "RECOVERY_", "")
    } else if rule_id.starts_with("gov.")
        || rule_id.starts_with("national_id.")
        || rule_id.starts_with("id.")
        || rule_id.starts_with("passport")
        || matches!(
            rule_id,
            "table.ssn" | "table.passport" | "table.snils" | "table.inn"
        )
    {
        ("id", "ID_", "")
    } else if rule_id.starts_with("health.") || rule_id == "table.health" {
        ("health", "HEALTH_", "")
    } else if rule_id.starts_with("person.") || rule_id == "table.name" {
        ("person", "PERSON_", "")
    } else {
        (rule_id, "PII_", "")
    }
}

/// Normalizes a matched value for canonical pseudonym hashing so that equivalent
/// formats (e.g. spaced/hyphenated card or phone numbers, mixed-case emails or
/// IBANs) map to the same token.
fn normalize_for_pseudonym(canonical_kind: &str, raw_value: &str) -> Zeroizing<String> {
    match canonical_kind {
        "email" => Zeroizing::new(raw_value.trim().to_ascii_lowercase()),
        "iban" => Zeroizing::new(
            raw_value
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        ),
        "pan" | "phone" => Zeroizing::new(
            raw_value
                .chars()
                .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '(' | ')' | '.'))
                .collect(),
        ),
        _ => Zeroizing::new(raw_value.to_string()),
    }
}

/// Computes a deterministic, structurally safe pseudonym token using keyed BLAKE3.
///
/// Output tokens contain only ASCII `[a-zA-Z0-9_@.-]` (48-bit / 12-hex tag) so they
/// stay valid in JSON/CSV string fields, SQL, YAML, and logs, and are chosen so a
/// second scan does not re-detect them.
pub fn pseudonym_for(rule_id: &str, raw_value: &str, key: &[u8; 32]) -> String {
    let (canonical_kind, prefix, suffix) = canonical_pseudonym_spec(rule_id);
    let normalized = normalize_for_pseudonym(canonical_kind, raw_value);
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"veripii-pseudonym-v1\0");
    hasher.update(canonical_kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(normalized.as_bytes());
    let hex = hasher.finalize().to_hex();
    let tag = &hex[..12];
    format!("{prefix}{tag}{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_text_debug_does_not_leak_raw_value() {
        let secret = SensitiveText::new("4532015112830366");
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "[REDACTED:len=16]");
        assert!(!dbg.contains("4532"));
    }

    #[test]
    fn redacted_match_fingerprint_is_deterministic_and_safe() {
        let secret = SensitiveText::new("4532015112830366");
        let m1 = RedactedMatch::from_raw("pci.pan.visa", &secret, false);
        let m2 = RedactedMatch::from_raw("pci.pan.visa", &secret, false);
        assert_eq!(m1.fingerprint, m2.fingerprint);
        assert_eq!(m1.fingerprint.len(), 16);
        assert_eq!(m1.length, 16);
        assert!(m1.preview.is_none());

        let json = serde_json::to_string(&m1).unwrap();
        assert!(!json.contains("4532015112830366"));
    }

    #[test]
    fn p0_7_fingerprint_is_keyed_and_not_plain_unkeyed_blake3() {
        let secret = SensitiveText::new("4532015112830366");
        let m = RedactedMatch::from_raw("pci.pan", &secret, false);
        let mut plain = blake3::Hasher::new();
        plain.update(b"pci.pan\x004532015112830366");
        let unkeyed_fp = plain.finalize().to_hex()[..16].to_string();
        assert_ne!(
            m.fingerprint, unkeyed_fp,
            "fingerprint must use keyed BLAKE3, not unkeyed hash"
        );
    }

    #[test]
    fn stage1_stable_sarif_fingerprint_is_independent_of_raw_hash() {
        let raw = "4532015112830366";
        let line_hash = hash_redacted_line("card=<REDACTED>");
        let fp0 = stable_sarif_fingerprint("pci.pan", "src/pay.rs", 0, &line_hash);
        let fp0_again = stable_sarif_fingerprint("pci.pan", "src/pay.rs", 0, &line_hash);
        let fp1 = stable_sarif_fingerprint("pci.pan", "src/pay.rs", 1, &line_hash);
        assert_eq!(fp0, fp0_again);
        assert_ne!(fp0, fp1);

        let raw_hash = blake3::hash(raw.as_bytes()).to_hex().to_string();
        assert_ne!(fp0, raw_hash[..32]);
        assert!(!fp0.contains(&raw_hash[..16]));
    }

    #[test]
    fn pseudonym_for_is_deterministic_keyed_normalized_and_format_safe() {
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let e1 = pseudonym_for("contact.email", "alice@acme.test", &k1);
        let e2 = pseudonym_for("contact.email", "Alice@ACME.test", &k1);
        let e3 = pseudonym_for("contact.email", "bob@acme.test", &k1);
        let e4 = pseudonym_for("contact.email", "alice@acme.test", &k2);
        assert_eq!(e1, e2, "email pseudonym must be case-insensitive");
        assert_ne!(e1, e3);
        assert_ne!(e1, e4);
        assert!(e1.starts_with("user_") && e1.ends_with("@example.invalid"));
        assert_eq!(e1.len(), "user_".len() + 12 + "@example.invalid".len());

        // PAN, phone, and IBAN normalize separators and case before hashing.
        assert_eq!(
            pseudonym_for("pci.pan", "4532-0151-1283-0366", &k1),
            pseudonym_for("pci.pan", "4532 0151 1283 0366", &k1)
        );
        assert_eq!(
            pseudonym_for("contact.phone.us", "+1 (555) 234-5678", &k1),
            pseudonym_for("contact.phone.us", "+15552345678", &k1)
        );
        assert_eq!(
            pseudonym_for("pci.iban.de", "de89 3704 0044 0532 0130 00", &k1),
            pseudonym_for("pci.iban.de", "DE89370400440532013000", &k1)
        );

        let cases = [
            ("pci.pan.visa", "CARD_"),
            ("pci.iban.de", "IBAN_"),
            ("pci.cvv", "PCI_"),
            ("contact.phone.us", "PHONE_"),
            ("contact.address", "ADDR_"),
            ("device.ip.v4", "IP_"),
            ("device.mac", "DEVICE_"),
            ("crypto.btc", "CRYPTO_"),
            ("recovery.bip39", "RECOVERY_"),
            ("national_id.us.ssn", "ID_"),
            ("gov.passport", "ID_"),
            ("health.mrn", "HEALTH_"),
            ("person.full_name", "PERSON_"),
            ("custom.secret", "PII_"),
        ];
        for (rule_id, prefix) in cases {
            let token = pseudonym_for(rule_id, "sample-value", &k1);
            assert!(
                token.starts_with(prefix),
                "rule {rule_id}: expected prefix {prefix}, got {token}"
            );
            assert_eq!(token.len(), prefix.len() + 12);
            assert!(
                token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'.' | b'-')),
                "token {token} contains unsafe characters"
            );
        }
    }
}
