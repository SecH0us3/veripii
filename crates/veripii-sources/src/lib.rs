#![forbid(unsafe_code)]

pub mod binary;
pub mod ci;
mod container;
pub mod fs;
pub mod git;
pub mod push;
pub mod registry;
pub mod stdin;

pub use ci::CiAutoSource;
pub use fs::FsSource;
pub use git::{
    CliGitBackend, GitBackend, GitDiffSource, GitHistorySource, GitPushSource, PushRemote,
};
pub use push::{PushUpdate, parse_pre_push, parse_pre_receive};
pub use registry::DefaultSourceRegistry;
pub use stdin::StdinSource;
