use std::collections::HashMap;
use std::io::IsTerminal;
use std::path::PathBuf;

use veripii_core::{
    GitDiffMode, Source, SourceDescriptor, SourceError, SourceOptions, SourceRegistry,
};

use crate::ci::CiAutoSource;
use crate::fs::FsSource;
use crate::git::GitDiffSource;
use crate::stdin::StdinSource;

pub struct FsDescriptor;
impl SourceDescriptor for FsDescriptor {
    fn scheme(&self) -> &'static str {
        "fs"
    }
    fn can_auto_detect(&self) -> bool {
        false
    }
    fn build(&self, target: &str, opts: &SourceOptions) -> Result<Box<dyn Source>, SourceError> {
        Ok(Box::new(
            FsSource::new(target, opts.max_file_size_bytes)
                .extract_containers(!opts.skip_containers),
        ))
    }
}

pub struct StdinDescriptor;
impl SourceDescriptor for StdinDescriptor {
    fn scheme(&self) -> &'static str {
        "stdin"
    }
    fn can_auto_detect(&self) -> bool {
        !std::io::stdin().is_terminal()
    }
    fn build(&self, _target: &str, opts: &SourceOptions) -> Result<Box<dyn Source>, SourceError> {
        Ok(Box::new(
            StdinSource::new(opts.virtual_name.clone()).extract_containers(!opts.skip_containers),
        ))
    }
}

pub struct GitDescriptor;
impl SourceDescriptor for GitDescriptor {
    fn scheme(&self) -> &'static str {
        "git"
    }
    fn can_auto_detect(&self) -> bool {
        false
    }
    fn build(&self, target: &str, opts: &SourceOptions) -> Result<Box<dyn Source>, SourceError> {
        let base = opts
            .base_ref
            .clone()
            .unwrap_or_else(|| "HEAD~1".to_string());
        let head = opts.head_ref.clone().unwrap_or_else(|| "HEAD".to_string());
        let mode = opts.diff_mode.unwrap_or(GitDiffMode::PerCommit);
        let path = if target.is_empty() { "." } else { target };
        Ok(Box::new(
            GitDiffSource::new(path, base, head, mode).extract_containers(!opts.skip_containers),
        ))
    }
}

pub struct CiDescriptor;
impl SourceDescriptor for CiDescriptor {
    fn scheme(&self) -> &'static str {
        "ci"
    }
    fn can_auto_detect(&self) -> bool {
        std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
            || std::env::var("GITLAB_CI").as_deref() == Ok("true")
    }
    fn build(&self, target: &str, opts: &SourceOptions) -> Result<Box<dyn Source>, SourceError> {
        let path = if target.is_empty() {
            PathBuf::from(".")
        } else {
            PathBuf::from(target)
        };
        Ok(Box::new(
            CiAutoSource::from_env(path)?.extract_containers(!opts.skip_containers),
        ))
    }
}

pub struct DefaultSourceRegistry {
    descriptors: HashMap<String, Box<dyn SourceDescriptor>>,
    order: Vec<String>,
}

impl Default for DefaultSourceRegistry {
    fn default() -> Self {
        let mut reg = Self {
            descriptors: HashMap::new(),
            order: Vec::new(),
        };
        // Порядок приоритета авто-детекции: CI -> stdin pipe -> fs
        reg.register(Box::new(CiDescriptor));
        reg.register(Box::new(StdinDescriptor));
        reg.register(Box::new(GitDescriptor));
        reg.register(Box::new(FsDescriptor));
        reg
    }
}

impl SourceRegistry for DefaultSourceRegistry {
    fn register(&mut self, descriptor: Box<dyn SourceDescriptor>) {
        let key = descriptor.scheme().to_string();
        if !self.descriptors.contains_key(&key) {
            self.order.push(key.clone());
        }
        self.descriptors.insert(key, descriptor);
    }

    fn resolve(
        &self,
        explicit_target: Option<&str>,
        opts: &SourceOptions,
    ) -> Result<Box<dyn Source>, SourceError> {
        if let Some(target) = explicit_target {
            if target == "-" {
                return self
                    .descriptors
                    .get("stdin")
                    .ok_or_else(|| SourceError::Config("stdin source not registered".to_string()))?
                    .build("-", opts);
            }
            if let Some((scheme, rest)) = target.split_once("://")
                && let Some(desc) = self.descriptors.get(scheme)
            {
                return desc.build(rest, opts);
            }
            return self
                .descriptors
                .get("fs")
                .ok_or_else(|| SourceError::Config("fs source not registered".to_string()))?
                .build(target, opts);
        }

        for scheme in &self.order {
            if let Some(desc) = self.descriptors.get(scheme)
                && desc.can_auto_detect()
            {
                return desc.build(".", opts);
            }
        }

        self.descriptors
            .get("fs")
            .ok_or_else(|| SourceError::Config("fs source not registered".to_string()))?
            .build(".", opts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p0_9_ci_descriptor_precedes_stdin_in_auto_detect_order() {
        let reg = DefaultSourceRegistry::default();
        let ci_pos = reg.order.iter().position(|s| s == "ci").unwrap();
        let stdin_pos = reg.order.iter().position(|s| s == "stdin").unwrap();
        assert!(
            ci_pos < stdin_pos,
            "CI auto-detection must run before stdin auto-detection (order={:?})",
            reg.order
        );
    }
}
