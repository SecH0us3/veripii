use std::sync::OnceLock;

use serde::Serialize;
use zeroize::Zeroize;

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
        }
    }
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
}
