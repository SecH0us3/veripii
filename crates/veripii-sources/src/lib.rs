#![forbid(unsafe_code)]

pub mod binary;
pub mod ci;
mod container;
pub mod fs;
pub mod git;
pub mod image;
pub mod push;
pub mod registry;
pub mod stdin;

pub use ci::CiAutoSource;
pub use container::image_meta::extract_image_metadata_text;
pub use container::is_datalake_container;
pub use container::ocr::{
    OcrBackendStatus, OcrBoxesOutcome, OcrWordBox, ocr_backend_status, ocr_enabled,
    ocr_image_boxes, prewarm_ocr_backend, set_ocr_allow_jit_compile, set_ocr_enabled,
    set_ocr_max_pdf_pages, set_ocr_timeout, set_ocr_total_budget,
};
#[cfg(feature = "pdf")]
pub use container::pdf::{
    PDF_WORKER_ARG, PdfWorker, run_pdf_worker, run_pdf_worker_with, set_pdf_worker,
};
pub use fs::FsSource;
pub use git::{
    CliGitBackend, GitBackend, GitDiffSource, GitHistorySource, GitPushSource, PushRemote,
    units_from_patch,
};
pub use image::ImageSource;
pub use push::{PushUpdate, parse_pre_push, parse_pre_receive};
pub use registry::DefaultSourceRegistry;
pub use stdin::StdinSource;
