//! Picks the source for a `scan` subcommand.

use super::*;

pub(crate) fn resolve_source(
    registry: &DefaultSourceRegistry,
    command: &Option<Commands>,
    extract_containers: bool,
) -> Result<Box<dyn veripii_core::Source>, veripii_core::SourceError> {
    let defaults = SourceOptions {
        skip_containers: !extract_containers,
        ..SourceOptions::default()
    };
    match command {
        None => registry.resolve(None, &defaults),
        Some(Commands::Scan { target, raw_target }) => match target {
            Some(ScanTarget::Fs { path }) => {
                let target_str = format!("fs://{}", path.display());
                registry.resolve(Some(&target_str), &defaults)
            }
            Some(ScanTarget::Git {
                repo,
                base,
                head,
                mode,
                all_history,
                include_stashes,
                scan_authors,
                blame: _,
            }) => {
                if *all_history {
                    return Ok(Box::new(
                        GitHistorySource::new(repo, None)
                            .extract_containers(extract_containers)
                            .include_stashes(*include_stashes)
                            .scan_authors(*scan_authors),
                    ));
                }
                let opts = SourceOptions {
                    base_ref: base.clone(),
                    head_ref: head.clone(),
                    diff_mode: Some(mode.unwrap_or(CliGitMode::Commits).into()),
                    ..defaults.clone()
                };
                let target_str = format!("git://{}", repo.display());
                registry.resolve(Some(&target_str), &opts)
            }
            Some(ScanTarget::Image {
                reference,
                input,
                base_image,
                platform,
            }) => {
                #[cfg(feature = "net")]
                {
                    use veripii_net::{ImageTarget, NetImageSource};
                    // A reference, or a base image that is not a file: the
                    // network build downloads what it needs.
                    if reference.is_some() || base_image.iter().any(|p| !p.exists()) {
                        let target = match (reference, input) {
                            (Some(reference), _) => ImageTarget::Registry(reference.clone()),
                            (None, Some(input)) => ImageTarget::File(input.clone()),
                            (None, None) => {
                                return Err(veripii_core::SourceError::Config(
                                    "give an image reference or --input".to_string(),
                                ));
                            }
                        };
                        let base = base_image
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect();
                        return Ok(Box::new(
                            NetImageSource::new(target)
                                .with_base_images(base)
                                .with_platform(platform.clone())
                                .with_extract_containers(extract_containers),
                        ));
                    }
                }
                let Some(input) = input else {
                    return Err(veripii_core::SourceError::Config(format!(
                        "this build does not download images; save '{}' to a file with \
                         `docker save -o image.tar {0}` (or `skopeo copy docker://{0} \
                         docker-archive:image.tar`) and run `veripii scan image --input image.tar`",
                        reference.as_deref().unwrap_or_default()
                    )));
                };
                Ok(Box::new(
                    ImageSource::new(input.clone())
                        .with_base_images(base_image.clone())
                        .with_platform(platform.clone())
                        .with_extract_containers(extract_containers),
                ))
            }
            Some(ScanTarget::Stdin { name }) => {
                let opts = SourceOptions {
                    virtual_name: name.clone(),
                    ..defaults.clone()
                };
                registry.resolve(Some("stdin://"), &opts)
            }
            Some(ScanTarget::PrePush {
                remote, url, hook, ..
            }) => {
                let updates = read_hook_stdin().and_then(|input| parse_pre_push(&input))?;
                let (updates, remote) = if updates.is_empty() {
                    pre_commit_updates(|key| std::env::var(key).ok(), remote.as_deref())?
                } else {
                    let name = remote.clone().or_else(|| url.clone()).unwrap_or_default();
                    (updates, name)
                };
                Ok(Box::new(
                    GitPushSource::new(&hook.repo, updates, PushRemote::Tracking(remote))
                        .extract_containers(extract_containers),
                ))
            }
            Some(ScanTarget::PreReceive { hook }) => {
                let updates = read_hook_stdin().and_then(|input| parse_pre_receive(&input))?;
                Ok(Box::new(
                    GitPushSource::new(&hook.repo, updates, PushRemote::AllRefs)
                        .extract_containers(extract_containers),
                ))
            }
            Some(ScanTarget::Ci { repo }) => {
                let target_str = format!("ci://{}", repo.display());
                registry.resolve(Some(&target_str), &defaults)
            }
            None => registry.resolve(raw_target.as_deref(), &defaults),
        },
        Some(
            Commands::Rules { .. }
            | Commands::Config { .. }
            | Commands::Models { .. }
            | Commands::Hook { .. }
            | Commands::Mcp { .. }
            | Commands::Redact { .. }
            | Commands::RedactImage { .. }
            | Commands::Clip { .. }
            | Commands::Watch { .. }
            | Commands::Triage { .. }
            | Commands::Completions { .. }
            | Commands::Doctor { .. }
            | Commands::Audit { .. },
        ) => {
            unreachable!()
        }
    }
}
