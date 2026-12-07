#![forbid(unsafe_code)]

pub mod bundle;
pub mod decision_model;
pub mod guard;
pub mod sanitize;

pub use bundle::{
    BundleError, MAX_PAYLOAD_BYTES, TRAILER_MAGIC, append_model_payload, read_appended_payload,
    sha256_hex, verify_file_sha256,
};
pub use decision_model::EmbeddedDecisionVerifier;
pub use guard::{GuardConfig, GuardedVerifier};
pub use sanitize::sanitize_untrusted_context;
