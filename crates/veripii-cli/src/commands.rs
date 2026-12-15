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

pub(crate) fn run_models_cmd(action: ModelsAction) -> i32 {
    match action {
        ModelsAction::Info => {
            let verifier = EmbeddedDecisionVerifier::default();
            let exe_status = std::env::current_exe()
                .ok()
                .and_then(|p| read_appended_payload(&p).ok())
                .flatten()
                .map(|b| format!("appended ({} bytes)", b.len()))
                .unwrap_or_else(|| "builtin-weights".to_string());
            println!("model_id: {}", verifier.id());
            println!("sha256:   {}", verifier.model_sha256());
            println!("payload:  {exe_status}");
            0
        }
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

pub(crate) fn run_models_pack(binary: &PathBuf, weights: &PathBuf, output: &PathBuf) -> i32 {
    let weights_len = match std::fs::metadata(weights) {
        Ok(meta) => meta.len(),
        Err(e) => {
            eprintln!("FAIL: failed to read weights: {e}");
            return 2;
        }
    };
    if weights_len > veripii_ai::MAX_PAYLOAD_BYTES {
        eprintln!(
            "FAIL: weights size ({weights_len} bytes) exceeds maximum payload size ({} bytes)",
            veripii_ai::MAX_PAYLOAD_BYTES
        );
        return 2;
    }
    if let Err(e) = std::fs::copy(binary, output) {
        eprintln!("FAIL: failed to copy binary: {e}");
        return 2;
    }
    let weights_bytes = match std::fs::read(weights) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("FAIL: failed to read weights: {e}");
            return 2;
        }
    };
    let digest = match append_model_payload(output, &weights_bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("FAIL: failed to append payload: {e}");
            return 2;
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(output, std::fs::Permissions::from_mode(0o755)) {
            eprintln!("FAIL: failed to set permissions: {e}");
            return 2;
        }
    }

    println!(
        "OK: packed {} ({} bytes payload, sha256={digest})",
        output.display(),
        weights_bytes.len()
    );
    0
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
}
