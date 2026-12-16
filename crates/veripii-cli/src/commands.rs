//! `rules`, `config` and `models` commands.

use super::*;

pub(crate) fn resolve_effective_config_path(
    explicit_config: Option<&std::path::Path>,
) -> Option<PathBuf> {
    let default_path = std::path::Path::new("veripii.toml");
    explicit_config
        .map(Path::to_path_buf)
        .or_else(|| default_path.exists().then(|| default_path.to_path_buf()))
}

pub(crate) fn resolve_config_relative_path(
    config_path: Option<&std::path::Path>,
    raw_path: &str,
) -> PathBuf {
    let p = Path::new(raw_path);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    if let Some(cfg_path) = config_path
        && let Some(parent) = cfg_path.parent()
        && !parent.as_os_str().is_empty()
    {
        return parent.join(p);
    }
    p.to_path_buf()
}

pub(crate) fn load_effective_rules(
    explicit_config: Option<&std::path::Path>,
) -> Result<
    (
        VeripiiConfig,
        veripii_core::DefaultCategoryRegistry,
        Vec<veripii_core::Rule>,
    ),
    String,
> {
    let resolved = resolve_effective_config_path(explicit_config);
    load_effective_rules_exact(resolved.as_deref())
}

pub(crate) fn load_effective_rules_exact(
    config_path: Option<&std::path::Path>,
) -> Result<
    (
        VeripiiConfig,
        veripii_core::DefaultCategoryRegistry,
        Vec<veripii_core::Rule>,
    ),
    String,
> {
    let (mut cats, mut rules) = veripii_rules::load_default_rules_and_categories();
    let cfg = match config_path {
        Some(path) => VeripiiConfig::from_file(path).map_err(|e| e.to_string())?,
        None => VeripiiConfig::default(),
    };
    let validators = veripii_validators::default_validators();
    let known: std::collections::HashSet<&str> = validators.keys().map(String::as_str).collect();
    veripii_rules::config::validate_config_and_apply(&cfg, &mut cats, &mut rules, Some(&known))
        .map_err(|e| e.to_string())?;
    Ok((cfg, cats, rules))
}

pub(crate) fn run_config_check(explicit_config: Option<&std::path::Path>) -> i32 {
    let resolved_cfg = resolve_effective_config_path(explicit_config);
    let (cfg, _cats, rules) = match load_effective_rules_exact(resolved_cfg.as_deref()) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            return 2;
        }
    };
    if let Some(ref baseline_str) = cfg.scan.baseline {
        let baseline_path = resolve_config_relative_path(resolved_cfg.as_deref(), baseline_str);
        if let Err(err) = veripii_core::BaselineFile::load(&baseline_path) {
            eprintln!("FAIL: baseline '{}' error: {err}", baseline_path.display());
            return 2;
        }
    }
    let validators = veripii_validators::default_validators();
    match veripii_rules::verify_all_rules(&rules, &validators) {
        Ok(count) => {
            println!(
                "OK: {} rules verified ({} test cases passed)",
                rules.len(),
                count
            );
            0
        }
        Err(errors) => {
            for err in errors {
                eprintln!("FAIL: {err}");
            }
            2
        }
    }
}

pub(crate) fn run_config_init(output: Option<&Path>, force: bool, to_stdout: bool) -> i32 {
    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("FAIL: cannot determine current directory: {e}");
            return 2;
        }
    };
    let rendered = render_init_config(&cwd);
    if to_stdout {
        print!("{rendered}");
        return 0;
    }

    let dest = output.unwrap_or_else(|| Path::new("veripii.toml"));
    match write_config_atomic(dest, &rendered, force) {
        Ok(()) => {
            println!("OK: wrote {}", dest.display());
            0
        }
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            2
        }
    }
}

pub(crate) fn render_init_config(cwd: &Path) -> String {
    let mut ecosystems: Vec<&'static str> = Vec::new();
    let mut excludes: Vec<&'static str> = Vec::new();
    let mut push_exclude = |pat: &'static str| {
        if !excludes.contains(&pat) {
            excludes.push(pat);
        }
    };

    if cwd.join("Cargo.toml").is_file() {
        ecosystems.push("Rust");
        push_exclude("target/**");
    }
    if cwd.join("package.json").is_file() {
        ecosystems.push("Node.js");
        push_exclude("node_modules/**");
        push_exclude("dist/**");
        push_exclude("build/**");
    }
    if cwd.join("pyproject.toml").is_file()
        || cwd.join("requirements.txt").is_file()
        || cwd.join("setup.py").is_file()
    {
        ecosystems.push("Python");
        push_exclude(".venv/**");
        push_exclude("venv/**");
        push_exclude("__pycache__/**");
        push_exclude("dist/**");
    }
    if cwd.join("go.mod").is_file() {
        ecosystems.push("Go");
        push_exclude("vendor/**");
    }
    if cwd.join("pom.xml").is_file()
        || cwd.join("build.gradle").is_file()
        || cwd.join("build.gradle.kts").is_file()
    {
        ecosystems.push("JVM");
        push_exclude("target/**");
        push_exclude("build/**");
        push_exclude(".gradle/**");
    }

    let mut out = String::new();
    out.push_str("# veripii configuration — validate anytime with `veripii config check`\n");
    if !ecosystems.is_empty() {
        out.push_str("# Detected project markers: ");
        out.push_str(&ecosystems.join(", "));
        out.push('\n');
    }
    out.push('\n');
    out.push_str("[scan]\n");
    if excludes.is_empty() {
        out.push_str("# exclude_paths = [\"**/testdata/**\", \"**/fixtures/**\"]\n");
    } else {
        out.push_str("exclude_paths = [\n");
        for pat in &excludes {
            out.push_str(&format!("  \"{pat}\",\n"));
        }
        out.push_str("]\n");
    }
    out.push_str(
        "\
# ai_enabled = true
# ai_model = \"/path/to/ner-model-bundle\"
# warn_exit_code = false
# fail_on_inline_allow = false
# baseline = \".veripii-baseline.json\"
# ocr = true
# scan_filenames = true
# name_email_line = \"warn\" # \"block\", \"warn\", or \"off\"

# [allowlist]
# synthetic_values = [\"example@example.com\"]

# [[scan.path_ignores]]
# paths = [\"**/*.lock\"]
# rules = [\"contact.email\", \"contact.person_name\"]
# reason = \"Dependency lockfiles\"

# [[rules]]
# id = \"custom.internal_id\"
# category = \"national_id\"
# description = \"Internal identifier\"
# pattern = \"INT-[0-9]{8}\"
# base_verdict = \"context_required\"
# context_keywords = [\"internal\", \"employee\"]
# positive = [\"internal INT-12345678\"]
# negative = [\"INT-1234\"]
",
    );
    out
}

fn write_config_atomic(dest: &Path, content: &str, force: bool) -> Result<(), String> {
    let policy = if force {
        crate::fs_atomic::OverwritePolicy::Force
    } else {
        crate::fs_atomic::OverwritePolicy::RefuseExisting
    };
    crate::fs_atomic::write_bytes(dest, content.as_bytes(), policy).map_err(|err| match err {
        crate::fs_atomic::AtomicWriteError::AlreadyExists(path) => format!(
            "'{}' already exists (use --force to overwrite)",
            path.display()
        ),
        other => other.to_string(),
    })
}

pub(crate) fn run_rules_list(explicit_config: Option<&std::path::Path>) -> i32 {
    use std::io::Write as _;

    let (_cfg, cats, rules) = match load_effective_rules(explicit_config) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            return 2;
        }
    };

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let write_all = || -> std::io::Result<()> {
        writeln!(out, "Categories:")?;
        for c in cats.all() {
            writeln!(out, "  {:<14} {}", c.id.as_str(), c.display_name)?;
        }
        writeln!(out, "\nShort aliases (--only):")?;
        writeln!(
            out,
            "  Regions (--only/--exclude): us, eu, uk, br, cis/ru, ca, in"
        )?;
        writeln!(
            out,
            "  Aliases: email, phone, name, full_name/person_name, imei, imsi, mac, ip, gps/geo, dob, address, security_qa/maiden_name, gdpr_special/health, phi/medical, vin, card/pan, track/track1/track2, iban, swift/bic, cvv, pin/banking_pin, aba, ssn, itin, npi, mbi/medicare, dea, nir, siren/siret, cf, piva, steuer, rvnr, kvnr, pesel, bsn, btw, nino, dni/nie, nuss/naf, personnummer, mrz/passport, ehic, snils, inn, oms/enp, rnokpp, iin, sin, cpf, cns, cnh, pis/pasep/nit, cnpj, titulo, aadhaar, ahv/avs, nhs, dvla, utr, chi, uk_vat, composite, binary"
        )?;
        writeln!(out, "\nRules:")?;
        for r in rules {
            writeln!(out, "  {:<26} [{}] {}", r.id, r.category, r.description)?;
        }
        writeln!(
            out,
            "\nComposite rules (--only/--exclude composite or exact ID):"
        )?;
        for (id, desc) in [
            (
                "composite.multi_pii_line",
                "Escalation when >= 2 distinct non-overlapping uncertain PII rules match on one line",
            ),
            (
                "composite.pii_table_dump",
                "CSV/TSV dump with >= 3 PII header columns and >= 3 data rows",
            ),
            (
                "composite.bulk_emails",
                "> 50 distinct emails in a built-in path-ignored metadata file",
            ),
        ] {
            writeln!(out, "  {:<26} [contact] {}", id, desc)?;
        }
        writeln!(out, "\nBinary detectors (--only binary or binary.<kind>):")?;
        for (id, desc) in [
            ("binary.sqlite_db", "SQLite 3 database (magic bytes)"),
            ("binary.pg_dump", "PostgreSQL custom dump (magic bytes)"),
            ("binary.parquet", "Apache Parquet file (magic bytes)"),
            ("binary.excel", "Excel OOXML spreadsheet (.xlsx)"),
            (
                "binary.archive",
                "Archive / compressed dump (.zip/.tar/.gz/.7z/.rar/.bak/.dump)",
            ),
            (
                "binary.database_backup",
                "Binary database/backup file (.sqlite/.db/.dump/.bak/.rdb/.ldb/.pkl/.arrow/.h5/.hprof/.mdmp, core dumps)",
            ),
        ] {
            writeln!(out, "  {:<26} [binary_dump] {}", id, desc)?;
        }
        Ok(())
    };

    if let Err(e) = write_all()
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("output error: {e}");
        return 2;
    }
    0
}

pub(crate) fn resolve_explicit_ai_model(
    cli_model: Option<&Path>,
    cfg_model: Option<&str>,
    resolved_cfg_path: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    if let Some(p) = cli_model {
        return Ok(Some(p.to_path_buf()));
    }
    if let Some(raw) = std::env::var_os("VERIPII_AI_MODEL") {
        let s = raw.to_string_lossy();
        if s.trim().is_empty() {
            return Err("VERIPII_AI_MODEL must not be empty or whitespace".to_string());
        }
        return Ok(Some(PathBuf::from(raw)));
    }
    Ok(cfg_model.map(|raw| resolve_config_relative_path(resolved_cfg_path, raw)))
}

pub(crate) fn run_models_cmd(
    action: ModelsAction,
    ai_model: Option<&Path>,
    explicit_config: Option<&Path>,
) -> i32 {
    match action {
        ModelsAction::Info => run_models_info(ai_model, explicit_config),
        ModelsAction::Verify { file, sha256 } => match verify_file_sha256(&file, &sha256) {
            Ok(actual) => {
                println!("OK: {} sha256={actual}", file.display());
                0
            }
            Err(e) => {
                eprintln!("FAIL: {e}");
                2
            }
        },
        ModelsAction::Pack {
            binary,
            weights,
            output,
        } => run_models_pack(&binary, &weights, &output),
    }
}

#[cfg(feature = "ml")]
fn format_bundle_rules(manifest: &veripii_ai::ModelManifest) -> String {
    if manifest.rule_labels.is_empty() && manifest.category_labels.is_empty() {
        return "none".to_string();
    }
    let mut parts: Vec<String> = manifest.rule_labels.keys().cloned().collect();
    for cat in manifest.category_labels.keys() {
        parts.push(format!("category:{cat}"));
    }
    parts.join(", ")
}

fn run_models_info(ai_model: Option<&Path>, explicit_config: Option<&Path>) -> i32 {
    let resolved_cfg_path = resolve_effective_config_path(explicit_config);
    let cfg_ai_model = match resolved_cfg_path.as_deref() {
        Some(path) => match load_effective_rules_exact(Some(path)) {
            Ok((cfg, _, _)) => cfg.scan.ai_model,
            Err(msg) => {
                eprintln!("FAIL: config error: {msg}");
                return 2;
            }
        },
        None => None,
    };

    let external_path = match resolve_explicit_ai_model(
        ai_model,
        cfg_ai_model.as_deref(),
        resolved_cfg_path.as_deref(),
    ) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            return 2;
        }
    };

    if let Some(ref path) = external_path {
        #[cfg(feature = "ml")]
        {
            let bundle = match veripii_ai::LoadedModelBundle::load_from_path(path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!(
                        "FAIL: failed to load model bundle '{}': {e}",
                        path.display()
                    );
                    return 2;
                }
            };
            let rules_str = format_bundle_rules(&bundle.manifest);
            let ner = match veripii_ai::OnnxNerVerifier::from_bundle(bundle) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "FAIL: failed to initialize ONNX NER model '{}': {e}",
                        path.display()
                    );
                    return 2;
                }
            };
            println!("model_id: {}", ner.model_id());
            println!("sha256:   {}", ner.bundle_sha256());
            println!("payload:  external ({})", path.display());
            println!("rules:    {rules_str}");
            return 0;
        }
        #[cfg(not(feature = "ml"))]
        {
            eprintln!(
                "FAIL: cannot inspect external model '{}': binary was built without the 'ml' feature",
                path.display()
            );
            return 2;
        }
    }

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FAIL: failed to locate current executable: {e}");
            return 2;
        }
    };
    match read_appended_payload(&exe) {
        Ok(Some(bytes)) => {
            #[cfg(feature = "ml")]
            {
                let payload_len = bytes.len();
                let bundle = match veripii_ai::LoadedModelBundle::load_from_archive_bytes(&bytes) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("FAIL: failed to load appended model bundle: {e}");
                        return 2;
                    }
                };
                let rules_str = format_bundle_rules(&bundle.manifest);
                let ner = match veripii_ai::OnnxNerVerifier::from_bundle(bundle) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("FAIL: failed to initialize appended ONNX NER model: {e}");
                        return 2;
                    }
                };
                println!("model_id: {}", ner.model_id());
                println!("sha256:   {}", ner.bundle_sha256());
                println!("payload:  appended ({payload_len} bytes, onnx-ner)");
                println!("rules:    {rules_str}");
                0
            }
            #[cfg(not(feature = "ml"))]
            {
                let _ = bytes;
                eprintln!(
                    "FAIL: binary contains an appended ONNX payload, but was built without the 'ml' feature"
                );
                2
            }
        }
        Ok(None) => {
            let verifier = EmbeddedDecisionVerifier::default();
            println!("model_id: {}", verifier.id());
            println!("sha256:   {}", verifier.model_sha256());
            println!("payload:  builtin-weights");
            0
        }
        Err(e) => {
            eprintln!("FAIL: failed to read appended payload: {e}");
            2
        }
    }
}

#[cfg(feature = "ml")]
fn canonical_target_path(path: &Path) -> Option<PathBuf> {
    if let Ok(p) = std::fs::canonicalize(path) {
        return Some(p);
    }
    let name = path.file_name()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::canonicalize(parent).ok().map(|p| p.join(name))
}

#[cfg(all(
    feature = "ml",
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(feature = "ml", unix, target_os = "linux"))]
const UNIX_O_NONBLOCK: i32 = 0o4000;

#[cfg(feature = "ml")]
fn open_regular_file_nonblocking(path: &Path) -> Result<std::fs::File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NONBLOCK);
    }
    opts.open(path)
        .map_err(|e| format!("failed to open model bundle: {e}"))
}

#[cfg(feature = "ml")]
fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let pre_meta =
        std::fs::metadata(path).map_err(|e| format!("failed to inspect model bundle: {e}"))?;
    if !pre_meta.file_type().is_file() {
        return Err(format!(
            "model bundle '{}' must be a regular file or directory",
            path.display()
        ));
    }
    let file = open_regular_file_nonblocking(path)?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to inspect model bundle: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "model bundle '{}' must be a regular file or directory",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "model bundle size ({} bytes) exceeds maximum payload size ({max_bytes} bytes)",
            meta.len()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read model bundle: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "model bundle size exceeds maximum payload size ({max_bytes} bytes)"
        ));
    }
    Ok(buf)
}

pub(crate) fn run_models_pack(binary: &Path, weights: &Path, output: &Path) -> i32 {
    #[cfg(not(feature = "ml"))]
    {
        let _ = (binary, weights, output);
        eprintln!("FAIL: `veripii models pack` requires veripii built with the 'ml' feature");
        2
    }
    #[cfg(feature = "ml")]
    {
        let canon_bin = match std::fs::canonicalize(binary) {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "FAIL: failed to inspect input binary '{}': {e}",
                    binary.display()
                );
                return 2;
            }
        };
        let canon_weights = match std::fs::canonicalize(weights) {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "FAIL: failed to inspect model bundle '{}': {e}",
                    weights.display()
                );
                return 2;
            }
        };
        let canon_out = canonical_target_path(output);
        if let Some(ref out_p) = canon_out {
            if *out_p == canon_bin {
                eprintln!("FAIL: --output must not be the same file as --binary");
                return 2;
            }
            if *out_p == canon_weights {
                eprintln!("FAIL: --output must not overwrite --weights");
                return 2;
            }
            if weights.is_dir()
                && let Some(canon_manifest) = canonical_target_path(&weights.join("manifest.json"))
                && *out_p == canon_manifest
            {
                eprintln!("FAIL: --output must not overwrite bundle manifest.json");
                return 2;
            }
        }
        if !weights.is_dir() {
            let weights_meta = match std::fs::metadata(weights) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!(
                        "FAIL: failed to inspect model bundle '{}': {e}",
                        weights.display()
                    );
                    return 2;
                }
            };
            if !weights_meta.file_type().is_file() {
                eprintln!(
                    "FAIL: model bundle '{}' must be a regular file or directory",
                    weights.display()
                );
                return 2;
            }
        }
        match read_appended_payload(binary) {
            Ok(None) => {}
            Ok(Some(_)) => {
                eprintln!(
                    "FAIL: input binary '{}' already contains an appended model payload",
                    binary.display()
                );
                return 2;
            }
            Err(e) => {
                eprintln!(
                    "FAIL: failed to inspect input binary '{}' trailer: {e}",
                    binary.display()
                );
                return 2;
            }
        }

        let archive_bytes = if weights.is_dir() {
            match veripii_ai::pack_dir_to_tar(weights) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("FAIL: failed to pack model directory: {e}");
                    return 2;
                }
            }
        } else {
            match read_bounded_regular_file(weights, veripii_ai::MAX_PAYLOAD_BYTES) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("FAIL: {msg}");
                    return 2;
                }
            }
        };

        if archive_bytes.len() as u64 > veripii_ai::MAX_PAYLOAD_BYTES {
            eprintln!(
                "FAIL: model payload size ({} bytes) exceeds maximum payload size ({} bytes)",
                archive_bytes.len(),
                veripii_ai::MAX_PAYLOAD_BYTES
            );
            return 2;
        }

        let bundle = match veripii_ai::LoadedModelBundle::load_from_archive_bytes(&archive_bytes) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("FAIL: invalid ONNX NER model bundle: {e}");
                return 2;
            }
        };
        if weights.is_dir()
            && let Some(ref out_p) = canon_out
        {
            for rel in [&bundle.manifest.model_file, &bundle.manifest.tokenizer_file] {
                if let Some(canon_entry) = canonical_target_path(&weights.join(rel))
                    && *out_p == canon_entry
                {
                    eprintln!("FAIL: --output must not overwrite bundle file '{rel}'");
                    return 2;
                }
            }
        }
        let ner = match veripii_ai::OnnxNerVerifier::from_bundle(bundle) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("FAIL: failed to validate ONNX NER model: {e}");
                return 2;
            }
        };
        let model_id = ner.model_id().to_string();

        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            eprintln!("FAIL: failed to create output directory: {e}");
            return 2;
        }
        let mut tmp = match tempfile::Builder::new()
            .prefix(".veripii-pack-")
            .tempfile_in(parent)
        {
            Ok(t) => t,
            Err(e) => {
                eprintln!("FAIL: failed to create temporary file: {e}");
                return 2;
            }
        };
        let mut src = match std::fs::File::open(binary) {
            Ok(f) => f,
            Err(e) => {
                eprintln!(
                    "FAIL: failed to open input binary '{}': {e}",
                    binary.display()
                );
                return 2;
            }
        };
        if let Err(e) = std::io::copy(&mut src, tmp.as_file_mut()) {
            eprintln!("FAIL: failed to copy binary: {e}");
            return 2;
        }
        if let Err(e) = tmp.as_file_mut().flush() {
            eprintln!("FAIL: failed to flush temporary binary: {e}");
            return 2;
        }
        if let Err(e) = veripii_ai::patch_pack_state_slot(tmp.path()) {
            eprintln!("FAIL: failed to mark binary as packed: {e}");
            return 2;
        }
        #[cfg(target_os = "macos")]
        {
            if let Ok(status) = std::process::Command::new("codesign")
                .args(["--force", "--sign", "-"])
                .arg(tmp.path())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                && !status.success()
            {
                eprintln!("FAIL: failed to re-sign packed macOS binary");
                return 2;
            }
        }
        let digest = match veripii_ai::append_framed_payload(tmp.path(), &archive_bytes) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("FAIL: failed to append payload: {e}");
                return 2;
            }
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) =
                std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))
            {
                eprintln!("FAIL: failed to set permissions: {e}");
                return 2;
            }
        }

        if let Err(e) = tmp.persist(output) {
            eprintln!("FAIL: failed to write output binary: {}", e.error);
            return 2;
        }

        println!(
            "OK: packed {} (model_id={model_id}, {} bytes payload, sha256={digest})",
            output.display(),
            archive_bytes.len()
        );
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn models_pack_rejects_weights_over_max_payload_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("veripii");
        let weights = dir.path().join("weights.bin");
        let output = dir.path().join("veripii-packed");
        std::fs::write(&binary, b"ELF_BINARY_STUB").unwrap();
        let file = std::fs::File::create(&weights).unwrap();
        file.set_len(veripii_ai::MAX_PAYLOAD_BYTES + 1).unwrap();

        let code = run_models_pack(&binary, &weights, &output);
        assert_eq!(code, 2);
        assert!(!output.exists());
    }

    #[cfg(feature = "ml")]
    #[test]
    fn read_bounded_regular_file_rejects_oversized_and_non_regular() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("payload.tar");
        std::fs::write(&file, b"1234567890").unwrap();
        assert_eq!(read_bounded_regular_file(&file, 10).unwrap().len(), 10);
        assert!(read_bounded_regular_file(&file, 9).is_err());
        assert!(read_bounded_regular_file(dir.path(), 1024).is_err());
    }

    #[test]
    fn render_init_config_detects_markers_and_parses_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();

        let toml_text = render_init_config(dir.path());
        assert!(toml_text.contains("Rust, Node.js"));
        assert!(toml_text.contains("\"target/**\""));
        assert!(toml_text.contains("\"node_modules/**\""));

        let cfg = VeripiiConfig::from_toml_str(&toml_text).expect("generated TOML must parse");
        assert!(cfg.scan.exclude_paths.contains(&"target/**".to_string()));
        assert!(
            cfg.scan
                .exclude_paths
                .contains(&"node_modules/**".to_string())
        );
    }

    #[test]
    fn render_init_config_detects_python_requirements_and_setup_py() {
        for marker in ["requirements.txt", "setup.py"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(marker), "").unwrap();

            let toml_text = render_init_config(dir.path());
            assert!(
                toml_text.contains("Python"),
                "expected Python marker for {marker}: {toml_text}"
            );
            let cfg = VeripiiConfig::from_toml_str(&toml_text).expect("generated TOML must parse");
            assert!(cfg.scan.exclude_paths.contains(&".venv/**".to_string()));
            assert!(
                cfg.scan
                    .exclude_paths
                    .contains(&"__pycache__/**".to_string())
            );
        }
    }

    #[test]
    fn write_config_atomic_rejects_existing_dir_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("veripii.toml");
        write_config_atomic(&target, "[scan]\n", false).unwrap();

        // Refuses overwrite without --force
        assert!(write_config_atomic(&target, "[scan]\n", false).is_err());
        // Allows overwrite with --force
        write_config_atomic(&target, "[scan]\nocr = false\n", true).unwrap();
        assert!(
            std::fs::read_to_string(&target)
                .unwrap()
                .contains("ocr = false")
        );

        // Rejects directory
        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        assert!(write_config_atomic(&subdir, "[scan]\n", true).is_err());

        // Rejects symlink
        #[cfg(unix)]
        {
            let link = dir.path().join("link.toml");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(write_config_atomic(&link, "[scan]\n", true).is_err());
        }
    }
}
