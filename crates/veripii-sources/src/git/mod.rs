//! Git sources. Git is run as the `git` command (`CliGitBackend`), not a
//! library. The imports below are shared by the submodules (`use super::*`).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use veripii_core::{GitDiffMode, Location, ScanUnit, Source, SourceError};

use crate::binary::{
    classify_in_memory_blob, decode_utf16_bytes, detect_dangerous_binary, detect_utf16,
    is_probably_binary,
};
use crate::container::is_container;
use crate::fs::is_ignored_dir_or_file;
use crate::push::PushUpdate;

mod backend;
mod diff;
mod history;
mod patch;
mod push_source;

use backend::*;
pub use backend::{CliGitBackend, GitBackend, PathOidMap};
pub use diff::GitDiffSource;
use diff::*;
pub use history::GitHistorySource;
use history::*;
pub use patch::units_from_patch;
use patch::*;
pub use push_source::{GitPushSource, PushRemote};

#[cfg(test)]
mod tests;
