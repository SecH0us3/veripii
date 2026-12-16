#![forbid(unsafe_code)]

pub mod bundle;
pub mod decision_model;
pub mod guard;
#[cfg(feature = "ml")]
pub mod model_bundle;
#[cfg(feature = "ml")]
pub mod onnx_ner;
pub mod sanitize;
#[cfg(feature = "ml")]
pub mod tokenizer;

pub use bundle::{
    BundleError, MAX_PAYLOAD_BYTES, TRAILER_MAGIC, append_framed_payload, append_model_payload,
    patch_pack_state_slot, read_appended_payload, sha256_hex, verify_file_sha256,
};
pub use decision_model::EmbeddedDecisionVerifier;
pub use guard::{GuardConfig, GuardedVerifier};
#[cfg(feature = "ml")]
pub use model_bundle::{
    LoadedModelBundle, ModelBundleError, ModelInputs, ModelManifest, pack_dir_to_tar,
};
#[cfg(feature = "ml")]
pub use onnx_ner::{OnnxNerError, OnnxNerVerifier};
pub use sanitize::sanitize_untrusted_context;
#[cfg(feature = "ml")]
pub use tokenizer::{EncodedSequence, Tokenizer, TokenizerError};
