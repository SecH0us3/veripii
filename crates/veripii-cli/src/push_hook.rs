//! Git hook input (pre-push, pre-receive, pre-commit) and the reporter
//! wrapper that remembers whether the hook should block.

use super::*;

#[derive(Args, Clone)]
pub(crate) struct HookArgs {
    /// Path to the Git repository
    #[arg(long, default_value = ".")]
    pub(crate) repo: PathBuf,
    /// Give up after this many seconds (rejects the push unless --fail-open)
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) timeout: Option<u64>,
    /// Let the push through on errors or timeout (findings still reject it)
    #[arg(long)]
    pub(crate) fail_open: bool,
}

pub(crate) fn hook_args(command: &Option<Commands>) -> Option<HookArgs> {
    match command {
        Some(Commands::Scan {
            target: Some(ScanTarget::PrePush { hook, .. } | ScanTarget::PreReceive { hook }),
            ..
        }) => Some(hook.clone()),
        _ => None,
    }
}

/// What has been decided so far, shared with the hook watchdog and `--fail-open`.
#[derive(Default)]
pub(crate) struct HookState {
    /// A blocking finding was reported.
    pub(crate) blocking: AtomicBool,
    /// Exit code required by findings and policy flags (0 when there is none).
    pub(crate) policy_code: AtomicI32,
}

pub(crate) struct HookReporter<'a> {
    pub(crate) inner: Box<dyn Reporter + 'a>,
    pub(crate) state: Arc<HookState>,
    pub(crate) opts: ReporterOptions,
}

impl Reporter for HookReporter<'_> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if finding.inline_allowed != Some(true)
            && matches!(finding.verdict, Verdict::Block | Verdict::HardBlock)
        {
            self.state.blocking.store(true, Ordering::SeqCst);
        }
        self.inner.write_finding(finding)
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        let mut code = summary.exit_code(self.opts.warn_exit_code, self.opts.fail_on_inline_allow);
        if code != 1 && self.opts.fail_on_skipped && summary.skipped > 0 {
            code = 2;
        }
        self.state.policy_code.store(code, Ordering::SeqCst);
        self.inner.finish(summary)
    }
}

/// Runs a Git hook scan with its deadline and `--fail-open` rules.
pub(crate) fn run_hook(
    cli: Cli,
    hook: HookArgs,
    reporter_registry: &DefaultReporterRegistry,
    staged_reports: &mut Vec<StagedReport>,
) -> i32 {
    // Hook output reaches terminals and server logs of other people.
    if cli.global.unsafe_unredacted {
        eprintln!("error: --unsafe-unredacted is not allowed in Git hooks");
        return 2;
    }
    let state = Arc::new(HookState::default());
    let fail_open = hook.fail_open;
    if let Some(seconds) = hook.timeout {
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(seconds));
            let code = if state.blocking.load(Ordering::SeqCst) {
                1
            } else if fail_open {
                0
            } else {
                2
            };
            if code == 0 {
                eprintln!(
                    "WARNING: veripii timed out after {seconds}s; --fail-open lets this push through UNCHECKED"
                );
            } else {
                eprintln!("veripii timed out after {seconds}s; push rejected");
            }
            std::process::exit(code);
        });
    }
    let code = run_scan_with_reports(cli, reporter_registry, staged_reports, Some(&state));
    if code != 2 || !fail_open {
        return code;
    }
    let policy = state.policy_code.load(Ordering::SeqCst);
    if policy != 0 {
        return policy;
    }
    if state.blocking.load(Ordering::SeqCst) {
        return 1;
    }
    eprintln!("WARNING: veripii failed; --fail-open lets this push through UNCHECKED");
    0
}

pub(crate) fn track_hook<'a>(
    inner: Box<dyn Reporter + 'a>,
    hook_state: Option<&Arc<HookState>>,
    opts: &ReporterOptions,
) -> Box<dyn Reporter + 'a> {
    match hook_state {
        Some(state) => Box::new(HookReporter {
            inner,
            state: Arc::clone(state),
            opts: opts.clone(),
        }),
        None => inner,
    }
}

pub(crate) fn read_hook_stdin() -> Result<String, veripii_core::SourceError> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(veripii_core::SourceError::Config(
            "this command is a Git hook and reads the list of refs from stdin".to_string(),
        ));
    }
    let mut input = String::new();
    stdin.lock().read_to_string(&mut input)?;
    Ok(input)
}

/// The pre-commit framework consumes Git's stdin and describes one ref in the environment.
pub(crate) fn pre_commit_updates<F: Fn(&str) -> Option<String>>(
    env: F,
    remote_arg: Option<&str>,
) -> Result<(Vec<PushUpdate>, String), veripii_core::SourceError> {
    let get = |key: &str| env(key).filter(|value| !value.is_empty());
    let remote_name = get("PRE_COMMIT_REMOTE_NAME");
    let remote = remote_arg
        .map(str::to_string)
        .or_else(|| remote_name.clone())
        .unwrap_or_default();
    if remote_name.is_none() && get("PRE_COMMIT").is_none() {
        // Plain Git hook with nothing to push.
        return Ok((Vec::new(), remote));
    }
    let Some(new_rev) = get("PRE_COMMIT_TO_REF").or_else(|| get("PRE_COMMIT_LOCAL_BRANCH")) else {
        return Err(veripii_core::SourceError::Config(
            "running under pre-commit, but it did not say what is being pushed".to_string(),
        ));
    };
    Ok((
        vec![PushUpdate {
            new_rev,
            old_oid: get("PRE_COMMIT_FROM_REF"),
        }],
        remote,
    ))
}
