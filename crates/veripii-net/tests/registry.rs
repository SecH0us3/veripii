//! `scan image <reference>` against a registry in this process: no real
//! network, synthetic layers, a synthetic test card.

#[path = "support/mock.rs"]
mod mock;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use mock::{Login, Registry, TOKEN, tar_of};
use veripii_core::{ScanUnit, Source};
use veripii_net::{EnvFn, ImageTarget, NetImageSource};

// Split so the self-scan does not report the test card.
const PAN: &str = concat!("45320151", "12830366");

/// Made at run time: CodeQL reports a password written in the source,
/// even in a test.
fn runtime_secret() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{:x}{nanos:x}", std::process::id())
}

/// The password of the mock registry, the same for the whole test run.
fn password() -> &'static str {
    static PASSWORD: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    PASSWORD.get_or_init(|| Box::leak(runtime_secret().into_boxed_str()))
}

fn env(pairs: Vec<(String, String)>) -> EnvFn {
    Arc::new(move |key| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()))
}

fn no_env() -> EnvFn {
    env(Vec::new())
}

/// A docker config.json with a login for `host`.
fn docker_config(host: &str, user: &str, password: &str) -> (tempfile::TempDir, EnvFn) {
    let dir = tempfile::tempdir().unwrap();
    let auth = STANDARD.encode(format!("{user}:{password}"));
    std::fs::write(
        dir.path().join("config.json"),
        format!(r#"{{"auths": {{"{host}": {{"auth": "{auth}"}}}}}}"#),
    )
    .unwrap();
    let env = env(vec![(
        "DOCKER_CONFIG".to_string(),
        dir.path().to_str().unwrap().to_string(),
    )]);
    (dir, env)
}

/// (address, text) of every text unit and skipped entry, or the error.
fn scan(source: &NetImageSource) -> Result<Vec<(String, String)>, String> {
    let units = source.stream().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for unit in units {
        match &unit.map_err(|e| e.to_string())? {
            ScanUnit::Text {
                location, content, ..
            } => out.push((
                location.path.display().to_string(),
                String::from_utf8_lossy(content).into_owned(),
            )),
            ScanUnit::Skipped { location, reason } => out.push((
                location.path.display().to_string(),
                format!("skipped {reason}"),
            )),
            _ => {}
        }
    }
    Ok(out)
}

fn app_layers() -> Vec<Vec<u8>> {
    let card = format!("card {PAN}\n");
    vec![
        tar_of(&[
            ("app/secret.txt", card.as_bytes()),
            ("app/readme.txt", b"hello\n"),
        ]),
        tar_of(&[("app/.wh.secret.txt", b"")]),
    ]
}

fn source(reference: String) -> NetImageSource {
    NetImageSource::new(ImageTarget::Registry(reference)).with_env(no_env())
}

fn paths(units: &[(String, String)]) -> Vec<&str> {
    units.iter().map(|(path, _)| path.as_str()).collect()
}

#[test]
fn a_card_deleted_by_a_later_layer_is_found() {
    let registry = Registry::start(Login::Open, false);
    let image = registry.put_image("1.0", "amd64", &app_layers());
    let units = scan(&source(format!("{}/test/app:1.0", registry.host))).unwrap();
    let top = format!("{}/test/app@{}", registry.host, image.manifest_digest);
    let layer = &mock::digest_of(&image.layers[0])[7..19];
    let deleted = format!("{top}!/{layer}/app/secret.txt (deleted)");
    let found = units.iter().find(|(path, _)| *path == deleted);
    assert!(
        found.is_some_and(|(_, text)| text.contains(PAN)),
        "{:?}",
        paths(&units)
    );
    assert!(
        units
            .iter()
            .any(|(path, text)| *path == format!("{top}!/config (env)")
                && text.contains("MODE=test")),
        "{:?}",
        paths(&units)
    );
}

#[test]
fn anonymous_token_and_no_token_sent_to_another_host() {
    let registry = Registry::start(Login::AnonymousToken, true);
    registry.put_image("1.0", "amd64", &app_layers());
    let units = scan(&source(format!("{}/test/app:1.0", registry.host))).unwrap();
    assert!(units.iter().any(|(_, text)| text.contains(PAN)));
    let seen = registry.seen();
    let cdn: Vec<_> = seen.iter().filter(|s| s.server == "cdn").collect();
    assert!(!cdn.is_empty(), "blobs were not redirected: {seen:?}");
    assert!(
        cdn.iter().all(|s| s.authorization.is_none()),
        "the token reached another host: {cdn:?}"
    );
    // The token request carries no credentials: none are configured.
    let token = seen.iter().find(|s| s.path.starts_with("/token")).unwrap();
    assert!(token.authorization.is_none());
    assert!(
        token.path.contains("scope=repository%3Atest%2Fapp%3Apull"),
        "{}",
        token.path
    );
    assert!(
        seen.iter()
            .any(|s| s.authorization.as_deref() == Some(&format!("Bearer {TOKEN}")))
    );
}

#[test]
fn a_private_image_needs_the_login_from_docker_config() {
    let registry = Registry::start(Login::Token("ci-user", password()), true);
    registry.put_image("1.0", "amd64", &app_layers());
    let reference = format!("{}/test/app:1.0", registry.host);

    let error = scan(&source(reference.clone())).unwrap_err();
    assert!(error.contains("no credentials found"), "{error}");

    let wrong_password = runtime_secret();
    assert_ne!(wrong_password, password());
    let (_dir, wrong) = docker_config(&registry.host, "ci-user", &wrong_password);
    let error = scan(&source(reference.clone()).with_env(wrong)).unwrap_err();
    assert!(error.contains("docker config.json"), "{error}");
    assert!(!error.contains(&wrong_password), "{error}");

    let (_dir, env) = docker_config(&registry.host, "ci-user", password());
    let units = scan(&source(reference).with_env(env)).unwrap();
    assert!(units.iter().any(|(_, text)| text.contains(PAN)));
    // The password goes to the token service only, never to the CDN.
    for seen in registry.seen() {
        if let Some(value) = &seen.authorization
            && value.starts_with("Basic ")
        {
            assert!(seen.path.starts_with("/token"), "{seen:?}");
        }
        if seen.server == "cdn" {
            assert!(seen.authorization.is_none(), "{seen:?}");
        }
    }
}

#[test]
fn basic_login_on_the_registry() {
    let registry = Registry::start(Login::Basic("ci-user", password()), false);
    registry.put_image("1.0", "amd64", &app_layers());
    let reference = format!("{}/test/app:1.0", registry.host);
    let error = scan(&source(reference.clone())).unwrap_err();
    assert!(error.contains("user name and password"), "{error}");
    let (_dir, env) = docker_config(&format!("http://{}", registry.host), "ci-user", password());
    let units = scan(&source(reference).with_env(env)).unwrap();
    assert!(units.iter().any(|(_, text)| text.contains(PAN)));
}

#[test]
fn one_platform_is_downloaded_from_an_index() {
    let registry = Registry::start(Login::Open, false);
    let amd = registry.store_image("amd64", &[tar_of(&[("amd.txt", b"amd64\n")])]);
    let arm = registry.store_image("arm64", &[tar_of(&[("arm.txt", b"arm64\n")])]);
    registry.put_index("multi", &[("amd64", &amd), ("arm64", &arm)]);
    let reference = format!("{}/test/app:multi", registry.host);

    let units = scan(&source(reference.clone()).with_platform(Some("linux/arm64".into()))).unwrap();
    assert!(
        units.iter().any(|(path, _)| path.ends_with("/arm.txt")),
        "{units:?}"
    );
    let top = format!("{}/test/app@{}", registry.host, arm.manifest_digest);
    assert!(
        units.iter().all(|(path, _)| path.starts_with(&top)),
        "{units:?}"
    );
    let amd_layer = mock::digest_of(&amd.layers[0]);
    assert!(
        !registry.seen().iter().any(|s| s.path.contains(&amd_layer)),
        "the other platform was downloaded"
    );

    // The first platform by default; the attestation is not a platform.
    let units = scan(&source(reference.clone())).unwrap();
    assert!(
        units.iter().any(|(path, _)| path.ends_with("/amd.txt")),
        "{units:?}"
    );

    let error = scan(&source(reference).with_platform(Some("linux/s390x".into()))).unwrap_err();
    assert!(error.contains("linux/amd64, linux/arm64"), "{error}");
}

#[test]
fn a_blob_that_does_not_match_its_digest_stops_the_scan() {
    let registry = Registry::start(Login::Open, true);
    let image = registry.put_image("1.0", "amd64", &app_layers());
    let digest = mock::digest_of(&image.layers[1]);
    let mut other = image.layers[1].clone();
    other[20] ^= 1;
    registry.tamper(&digest, other);
    let error = scan(&source(format!("{}/test/app:1.0", registry.host))).unwrap_err();
    assert!(error.contains("does not match its digest"), "{error}");

    let mut longer = image.layers[1].clone();
    longer.extend_from_slice(&[0; 100]);
    registry.tamper(&digest, longer);
    let error = scan(&source(format!("{}/test/app:1.0", registry.host))).unwrap_err();
    assert!(error.contains("larger than its manifest"), "{error}");
}

#[test]
fn a_manifest_by_digest_is_checked() {
    let registry = Registry::start(Login::Open, false);
    let image = registry.put_image("1.0", "amd64", &app_layers());
    let units = scan(&source(format!(
        "{}/test/app@{}",
        registry.host, image.manifest_digest
    )))
    .unwrap();
    assert!(units.iter().any(|(_, text)| text.contains(PAN)));

    let other = registry.store_image("amd64", &[tar_of(&[("x.txt", b"x\n")])]);
    let forged = format!("sha256:{}", "1".repeat(64));
    let bytes = registry.manifest(&other.manifest_digest);
    registry.put_manifest(&forged, mock::OCI_MANIFEST, bytes);
    let error = scan(&source(format!("{}/test/app@{forged}", registry.host))).unwrap_err();
    assert!(error.contains("does not match its digest"), "{error}");

    let error = scan(&source(format!("{}/test/missing:1", registry.host))).unwrap_err();
    assert!(error.contains("not found"), "{error}");
}

#[test]
fn layers_of_a_base_image_reference_are_not_downloaded() {
    let registry = Registry::start(Login::Open, false);
    let base_tar = tar_of(&[("etc/base.txt", b"base\n")]);
    let base = registry.put_image("1", "amd64", std::slice::from_ref(&base_tar));
    let card = format!("card {PAN}\n");
    let app = registry.put_image(
        "2",
        "amd64",
        &[base_tar, tar_of(&[("app/data.txt", card.as_bytes())])],
    );
    assert_eq!(base.layers[0], app.layers[0]);
    let image = source(format!("{}/test/app:2", registry.host))
        .with_base_images(vec![format!("{}/test/app:1", registry.host)]);
    let units = scan(&image).unwrap();
    assert!(units.iter().any(|(_, text)| text.contains(PAN)));
    // The report says how many layers the base accounts for.
    let mut summary = veripii_core::ScanSummary::default();
    image.summarize(&mut summary);
    assert_eq!(
        summary.base_image,
        Some(veripii_core::BaseImageSummary {
            layers: 2,
            skipped_layers: 1
        })
    );
    assert!(
        !units.iter().any(|(path, _)| path.contains("base.txt")),
        "{units:?}"
    );
    let base_layer = mock::digest_of(&base.layers[0]);
    assert!(
        !registry
            .seen()
            .iter()
            .any(|s| s.path.ends_with(&format!("/blobs/{base_layer}"))),
        "the base layer was downloaded"
    );
}

#[test]
fn a_saved_image_with_a_base_image_reference() {
    let registry = Registry::start(Login::Open, false);
    let base_tar = tar_of(&[("etc/base.txt", b"base\n")]);
    registry.put_image("1", "amd64", std::slice::from_ref(&base_tar));
    // The same kind of image, saved as an OCI layout folder.
    let app = registry.store_image("amd64", &[base_tar, tar_of(&[("app/a.txt", b"a\n")])]);
    let dir = tempfile::tempdir().unwrap();
    let blobs = dir.path().join("blobs/sha256");
    std::fs::create_dir_all(&blobs).unwrap();
    let manifest = registry.manifest(&app.manifest_digest);
    for blob in app.layers.iter().chain([&app.config, &manifest]) {
        std::fs::write(blobs.join(&mock::digest_of(blob)[7..]), blob).unwrap();
    }
    let index = serde_json::json!({"schemaVersion": 2, "manifests": [{
        "mediaType": mock::OCI_MANIFEST,
        "digest": app.manifest_digest, "size": manifest.len()}]});
    std::fs::write(dir.path().join("index.json"), index.to_string()).unwrap();

    let file =
        || NetImageSource::new(ImageTarget::File(dir.path().to_path_buf())).with_env(no_env());
    let units =
        scan(&file().with_base_images(vec![format!("{}/test/app:1", registry.host)])).unwrap();
    assert!(
        units.iter().any(|(path, _)| path.ends_with("/app/a.txt")),
        "{units:?}"
    );
    assert!(
        !units.iter().any(|(path, _)| path.contains("base.txt")),
        "{units:?}"
    );

    let error = scan(&file().with_base_images(vec!["Not A Reference".to_string()])).unwrap_err();
    assert!(
        error.contains("neither a file nor an image reference"),
        "{error}"
    );
}

#[test]
fn only_the_scanned_platform_of_a_base_index_is_read() {
    let registry = Registry::start(Login::Open, false);
    let shared = tar_of(&[("etc/base.txt", b"base\n")]);
    let base_amd = registry.store_image("amd64", std::slice::from_ref(&shared));
    let base_arm = registry.store_image("arm64", &[tar_of(&[("etc/arm.txt", b"arm\n")])]);
    registry.put_index("base", &[("amd64", &base_amd), ("arm64", &base_arm)]);
    registry.put_image("app", "amd64", &[shared, tar_of(&[("app/a.txt", b"a\n")])]);
    let units = scan(
        &source(format!("{}/test/app:app", registry.host))
            .with_base_images(vec![format!("{}/test/app:base", registry.host)]),
    )
    .unwrap();
    assert!(
        units.iter().any(|(path, _)| path.ends_with("/app/a.txt")),
        "{units:?}"
    );
    assert!(
        !units.iter().any(|(path, _)| path.contains("base.txt")),
        "{units:?}"
    );
    let seen = registry.seen();
    let other = format!("/manifests/{}", base_arm.manifest_digest);
    assert!(
        !seen.iter().any(|s| s.path.ends_with(&other)),
        "the base's other platform was read: {seen:?}"
    );
}

#[test]
fn file_names_are_not_taken_for_references() {
    let error = scan(&source("app.tar".to_string())).unwrap_err();
    assert!(error.contains("use --input app.tar"), "{error}");
    let registry = Registry::start(Login::Open, false);
    let image = registry.put_image("1.0", "amd64", &app_layers());
    let error = scan(
        &source(format!("{}/test/app:1.0", registry.host))
            .with_base_images(vec!["missing-base.tar".to_string()]),
    )
    .unwrap_err();
    assert!(
        error.contains("'missing-base.tar' does not exist"),
        "{error}"
    );
    // No layer was downloaded for a scan that could not start.
    let seen = registry.seen();
    for layer in &image.layers {
        let digest = mock::digest_of(layer);
        assert!(!seen.iter().any(|s| s.path.contains(&digest)), "{seen:?}");
    }
}
