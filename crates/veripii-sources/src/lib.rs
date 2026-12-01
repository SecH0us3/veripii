#![forbid(unsafe_code)]

pub mod binary;
pub mod ci;
pub mod fs;
pub mod git;
pub mod registry;
pub mod stdin;

pub use ci::CiAutoSource;
pub use fs::FsSource;
pub use git::{CliGitBackend, GitBackend, GitDiffSource, GitHistorySource};
pub use registry::DefaultSourceRegistry;
pub use stdin::StdinSource;
