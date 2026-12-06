//! Container images read from a file: every layer, files deleted or
//! replaced by a later layer, and the image settings.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use veripii_core::{BaseImageSummary, ScanSummary, ScanUnit, Source};
use veripii_sources::ImageSource;

/// A synthetic card: 4, fourteen digits of `n`, Luhn check digit.
fn card(n: u64) -> String {
    let digits = format!("4{n:014}");
    let total: u32 = digits
        .chars()
        .rev()
        .enumerate()
        .map(|(i, c)| {
            let v = c.to_digit(10).unwrap();
            if i % 2 == 0 {
                let d = v * 2;
                if d > 9 { d - 9 } else { d }
            } else {
                v
            }
        })
        .sum();
    format!("{digits}{}", (10 - total % 10) % 10)
}

enum Item<'a> {
    File(&'a str, Vec<u8>),
    Dir(&'a str),
    Link(&'a str, &'a str),
}

fn tar_of(items: &[Item]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for item in items {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        match item {
            Item::File(path, data) => {
                header.set_size(data.len() as u64);
                header.set_entry_type(tar::EntryType::Regular);
                builder.append_data(&mut header, path, &data[..]).unwrap();
            }
            Item::Dir(path) => {
                header.set_size(0);
                header.set_entry_type(tar::EntryType::Directory);
                builder.append_data(&mut header, path, &[][..]).unwrap();
            }
            Item::Link(path, target) => {
                header.set_size(0);
                header.set_entry_type(tar::EntryType::Symlink);
                builder.append_link(&mut header, path, target).unwrap();
            }
        }
    }
    builder.into_inner().unwrap()
}

fn file<'a>(path: &'a str, text: &str) -> Item<'a> {
    Item::File(path, text.as_bytes().to_vec())
}

fn sha(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn zstd(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}

#[derive(Clone, Copy, PartialEq)]
enum Form {
    OciTar,
    OciDir,
    /// `docker save` before Docker 25: `<id>/layer.tar` and `manifest.json`.
    Legacy,
}

/// The image settings with `diff_ids` filled in from the layers.
fn config(settings: Value, unpacked: &[Vec<u8>]) -> Value {
    let mut config = json!({
        "architecture": "amd64",
        "os": "linux",
        "config": settings,
        "rootfs": {"type": "layers",
                   "diff_ids": unpacked.iter().map(|l| format!("sha256:{}", sha(l))).collect::<Vec<_>>()},
        "history": [],
    });
    if let Some(arch) = config["config"].get("architecture").cloned() {
        config["architecture"] = arch;
        config["config"]
            .as_object_mut()
            .unwrap()
            .remove("architecture");
    }
    if let Some(history) = config["config"].get("history").cloned() {
        config["history"] = history;
        config["config"].as_object_mut().unwrap().remove("history");
    }
    config
}

/// Writes an image made of `unpacked` layers, compressed by `pack`, in
/// `form`; returns its path.
fn image(
    dir: &Path,
    name: &str,
    form: Form,
    unpacked: &[Vec<u8>],
    pack: fn(&[u8]) -> Vec<u8>,
    settings: Value,
) -> PathBuf {
    let layers: Vec<Vec<u8>> = unpacked.iter().map(|l| pack(l)).collect();
    let config = serde_json::to_vec(&config(settings, unpacked)).unwrap();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    match form {
        Form::OciTar | Form::OciDir => {
            let manifest = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                           "digest": format!("sha256:{}", sha(&config)), "size": config.len()},
                "layers": layers.iter().map(|l| json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": format!("sha256:{}", sha(l)), "size": l.len()})).collect::<Vec<_>>(),
            }))
            .unwrap();
            for blob in layers.iter().chain([&config, &manifest]) {
                files.push((format!("blobs/sha256/{}", sha(blob)), blob.clone()));
            }
            let index = json!({
                "schemaVersion": 2,
                "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                               "digest": format!("sha256:{}", sha(&manifest)),
                               "size": manifest.len()}],
            });
            files.push((
                "oci-layout".into(),
                br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec(),
            ));
            // Docker writes the index last, after the layers.
            files.push(("index.json".into(), serde_json::to_vec(&index).unwrap()));
        }
        Form::Legacy => {
            let mut paths = Vec::new();
            for (i, layer) in layers.iter().enumerate() {
                let path = format!("{i:064x}/layer.tar");
                files.push((path.clone(), layer.clone()));
                paths.push(path);
            }
            let config_name = format!("{}.json", sha(&config));
            files.push((config_name.clone(), config.clone()));
            let manifest = json!([{"Config": config_name, "RepoTags": ["app:1"], "Layers": paths}]);
            files.push((
                "manifest.json".into(),
                serde_json::to_vec(&manifest).unwrap(),
            ));
        }
    }
    let path = dir.join(name);
    if form == Form::OciDir {
        for (name, data) in &files {
            let target = path.join(name);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(target, data).unwrap();
        }
    } else {
        let items: Vec<Item> = files
            .iter()
            .map(|(n, d)| Item::File(n.as_str(), d.clone()))
            .collect();
        std::fs::write(&path, tar_of(&items)).unwrap();
    }
    path
}

fn scan(source: &ImageSource) -> Vec<ScanUnit> {
    source
        .stream()
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn units(path: &Path) -> Vec<ScanUnit> {
    scan(&ImageSource::new(path.to_path_buf()))
}

fn texts(units: &[ScanUnit]) -> Vec<(String, String)> {
    units
        .iter()
        .filter_map(|u| match u {
            ScanUnit::Text {
                location, content, ..
            } => Some((
                location.path.display().to_string(),
                String::from_utf8_lossy(content).into_owned(),
            )),
            _ => None,
        })
        .collect()
}

fn skipped(units: &[ScanUnit]) -> Vec<(String, String)> {
    units
        .iter()
        .filter_map(|u| match u {
            ScanUnit::Skipped { location, reason } => {
                Some((location.path.display().to_string(), reason.clone()))
            }
            _ => None,
        })
        .collect()
}

/// Addresses of text that holds `value`, without the image file's folder.
fn holding(units: &[ScanUnit], value: &str) -> Vec<String> {
    texts(units)
        .into_iter()
        .filter(|(_, text)| text.contains(value))
        .map(|(address, _)| match address.split_once("!/") {
            Some((file, inside)) => {
                let name = Path::new(file).file_name().unwrap().to_string_lossy();
                format!("{name}!/{inside}")
            }
            None => address,
        })
        .collect()
}

fn short(layer: &[u8]) -> String {
    sha(layer)[..12].to_string()
}

#[test]
fn deleted_and_replaced_files_are_found_in_every_form() {
    let one = tar_of(&[
        Item::Dir("etc/"),
        file("etc/app.conf", &format!("card={}\n", card(1))),
        file("etc/keep.conf", &format!("card={}\n", card(2))),
        file("etc/old.txt", &format!("v1 {}\n", card(3))),
        Item::Dir("data/"),
        file("data/a.csv", &format!("name,card\nAnn,{}\n", card(4))),
    ]);
    let two = tar_of(&[
        file("etc/.wh.app.conf", ""),
        file("etc/old.txt", "v2 clean\n"),
        file("data/.wh..wh..opq", ""),
        file("data/b.txt", "new\n"),
    ]);
    let unpacked = [one.clone(), two.clone()];
    for (form, pack) in [
        (
            Form::OciTar,
            (|d: &[u8]| d.to_vec()) as fn(&[u8]) -> Vec<u8>,
        ),
        (Form::OciTar, gzip),
        (Form::OciTar, zstd),
        (Form::OciDir, gzip),
        (Form::Legacy, |d: &[u8]| d.to_vec()),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = image(dir.path(), "app.tar", form, &unpacked, pack, json!({}));
        let found = units(&path);
        let packed_one = pack(&one);
        // The address names the layer by its digest (by its content for the
        // legacy form, which has none).
        let layer = if form == Form::Legacy {
            short(&one)
        } else {
            short(&packed_one)
        };
        assert_eq!(
            holding(&found, &card(1)),
            [format!("app.tar!/{layer}/etc/app.conf (deleted)")]
        );
        assert_eq!(
            holding(&found, &card(2)),
            [format!("app.tar!/{layer}/etc/keep.conf")]
        );
        assert_eq!(
            holding(&found, &card(3)),
            [format!("app.tar!/{layer}/etc/old.txt (replaced)")]
        );
        assert_eq!(
            holding(&found, &card(4)),
            [format!("app.tar!/{layer}/data/a.csv (deleted)")]
        );
        // Whiteouts and directories are not files to read.
        assert!(texts(&found).iter().all(|(a, _)| !a.contains(".wh.")));
        assert!(skipped(&found).is_empty(), "{:?}", skipped(&found));
    }
}

#[test]
fn a_file_under_a_deleted_or_replaced_folder_is_deleted() {
    let one = tar_of(&[
        Item::Dir("srv/"),
        file("srv/x/secret.txt", &format!("{}\n", card(5))),
        file("opt/y/z.txt", &format!("{}\n", card(6))),
    ]);
    let two = tar_of(&[file("srv/.wh.x", ""), Item::Link("opt/y", "/tmp")]);
    let dir = tempfile::tempdir().unwrap();
    let path = image(
        dir.path(),
        "app.tar",
        Form::OciTar,
        &[one.clone(), two],
        |d| d.to_vec(),
        json!({}),
    );
    let found = units(&path);
    let layer = short(&one);
    assert_eq!(
        holding(&found, &card(5)),
        [format!("app.tar!/{layer}/srv/x/secret.txt (deleted)")]
    );
    assert_eq!(
        holding(&found, &card(6)),
        [format!("app.tar!/{layer}/opt/y/z.txt (deleted)")]
    );
}

#[test]
fn image_settings_are_read() {
    let layer = tar_of(&[file("a.txt", "x\n")]);
    let settings = json!({
        "Env": ["PATH=/usr/bin", format!("PAYMENT_CARD={}", card(7))],
        "Labels": {"owner.card": card(8)},
        "Entrypoint": ["/bin/app", format!("--card={}", card(9))],
        "Cmd": ["serve"],
        "history": [{"created_by": format!("RUN echo {} > /dev/null", card(10))},
                    {"created_by": "CMD [\"serve\"]", "empty_layer": true}],
    });
    let dir = tempfile::tempdir().unwrap();
    let path = image(
        dir.path(),
        "app.tar",
        Form::OciTar,
        &[layer],
        |d| d.to_vec(),
        settings,
    );
    let found = units(&path);
    assert_eq!(holding(&found, &card(7)), ["app.tar!/config (env)"]);
    assert_eq!(holding(&found, &card(8)), ["app.tar!/config (labels)"]);
    assert_eq!(holding(&found, &card(9)), ["app.tar!/config (entrypoint)"]);
    assert_eq!(holding(&found, &card(10)), ["app.tar!/config (history)"]);
}

#[test]
fn documents_in_a_layer_are_opened_and_binaries_are_not_flagged() {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file("inner.txt", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(card(11).as_bytes()).unwrap();
    let archive = zip.finish().unwrap().into_inner();
    let layer = tar_of(&[
        Item::File("app/bundle.zip", archive),
        Item::File(
            "lib/apk/db/scripts.tar.gz",
            gzip(&tar_of(&[file("s.sh", "echo\n")])),
        ),
        Item::File(
            "usr/bin/tool",
            b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".repeat(64),
        ),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let path = image(
        dir.path(),
        "app.tar",
        Form::OciTar,
        std::slice::from_ref(&layer),
        |d| d.to_vec(),
        json!({}),
    );
    let found = units(&path);
    let short = short(&layer);
    assert_eq!(
        holding(&found, &card(11)),
        [format!("app.tar!/{short}/app/bundle.zip!/inner.txt")]
    );
    // Archives and databases are normal in an image: they are opened, but
    // the binary.* rules for data files in a repository do not apply.
    assert!(
        !found
            .iter()
            .any(|u| matches!(u, ScanUnit::BinaryArtifact { .. }))
    );
    assert_eq!(
        skipped(&found),
        [(
            format!("{}!/{short}/usr/bin/tool", path.display()),
            "binary".to_string()
        )]
    );
}

#[test]
fn damaged_parts_are_skipped_and_the_rest_is_read() {
    let good = tar_of(&[file("ok.txt", &format!("{}\n", card(12)))]);
    let other = tar_of(&[file("b.txt", "b\n")]);
    let dir = tempfile::tempdir().unwrap();
    let path = image(
        dir.path(),
        "app.tar",
        Form::OciDir,
        &[good.clone(), other.clone()],
        |d| d.to_vec(),
        json!({}),
    );
    // The second layer no longer matches its digest.
    let blob = path.join("blobs/sha256").join(sha(&other));
    let mut changed = std::fs::read(&blob).unwrap();
    let at = changed.len() / 3;
    changed[at] ^= 0xff;
    std::fs::write(&blob, changed).unwrap();
    let found = units(&path);
    assert_eq!(holding(&found, &card(12)).len(), 1);
    assert_eq!(
        skipped(&found),
        [(
            format!("{}!/{}", path.display(), short(&other)),
            "corrupt".to_string()
        )]
    );

    let big = tar_of(&[Item::File("big.log", b"line\n".repeat(2_200_000))]);
    let dir = tempfile::tempdir().unwrap();
    let path = image(
        dir.path(),
        "app.tar",
        Form::OciTar,
        std::slice::from_ref(&big),
        gzip,
        json!({}),
    );
    assert_eq!(
        skipped(&units(&path)),
        [(
            format!("{}!/{}/big.log", path.display(), short(&gzip(&big))),
            "limit_size".to_string()
        )]
    );
}

#[test]
fn layers_of_the_base_image_are_left_out() {
    let base = tar_of(&[file("etc/base.txt", &format!("{}\n", card(13)))]);
    let ours = tar_of(&[
        file("app/main.txt", &format!("{}\n", card(14))),
        file("etc/.wh.base.txt", ""),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let base_path = image(
        dir.path(),
        "base.tar",
        Form::OciTar,
        std::slice::from_ref(&base),
        gzip,
        json!({}),
    );
    let path = image(
        dir.path(),
        "app.tar",
        Form::OciTar,
        &[base, ours],
        gzip,
        json!({}),
    );
    let found = scan(&ImageSource::new(path.clone()).with_base_images(vec![base_path]));
    assert!(holding(&found, &card(13)).is_empty());
    assert_eq!(holding(&found, &card(14)).len(), 1);
    // Without it, the base file is found as deleted.
    assert_eq!(holding(&units(&path), &card(13)).len(), 1);
}

/// What the source adds to the summary after a scan.
fn base_summary(source: &ImageSource) -> Option<BaseImageSummary> {
    let mut summary = ScanSummary::default();
    source.summarize(&mut summary);
    summary.base_image
}

#[test]
fn the_summary_counts_the_layers_left_out_for_the_base_image() {
    let base = [
        tar_of(&[file("etc/os.txt", "base one\n")]),
        tar_of(&[file("etc/tools.txt", "base two\n")]),
    ];
    let ours = tar_of(&[file("app/main.txt", "ours\n")]);
    let dir = tempfile::tempdir().unwrap();
    let base_path = image(dir.path(), "base.tar", Form::OciTar, &base, gzip, json!({}));
    let path = image(
        dir.path(),
        "app.tar",
        Form::Legacy,
        &[base[0].clone(), base[1].clone(), ours],
        |l| l.to_vec(),
        json!({}),
    );
    let source = ImageSource::new(path).with_base_images(vec![base_path]);
    scan(&source);
    assert_eq!(
        base_summary(&source),
        Some(BaseImageSummary {
            layers: 3,
            skipped_layers: 2
        })
    );
}

#[test]
fn a_base_image_that_matches_no_layer_is_reported_as_zero() {
    let other = tar_of(&[file("etc/other.txt", "another base\n")]);
    let ours = tar_of(&[file("app/main.txt", "ours\n")]);
    let dir = tempfile::tempdir().unwrap();
    let base_path = image(
        dir.path(),
        "base.tar",
        Form::OciTar,
        &[other],
        gzip,
        json!({}),
    );
    let path = image(
        dir.path(),
        "app.tar",
        Form::OciTar,
        &[ours],
        gzip,
        json!({}),
    );
    let source = ImageSource::new(path).with_base_images(vec![base_path]);
    scan(&source);
    assert_eq!(
        base_summary(&source),
        Some(BaseImageSummary {
            layers: 1,
            skipped_layers: 0
        })
    );
}

#[test]
fn without_a_base_image_the_summary_says_nothing_about_it() {
    let ours = tar_of(&[file("app/main.txt", "ours\n")]);
    let dir = tempfile::tempdir().unwrap();
    let path = image(
        dir.path(),
        "app.tar",
        Form::OciTar,
        &[ours],
        gzip,
        json!({}),
    );
    let source = ImageSource::new(path);
    assert_eq!(base_summary(&source), None, "before the scan");
    scan(&source);
    assert_eq!(base_summary(&source), None);
}

#[test]
fn one_platform_of_several_is_read() {
    let amd = tar_of(&[file("amd.txt", &format!("{}\n", card(15)))]);
    let arm = tar_of(&[file("arm.txt", &format!("{}\n", card(16)))]);
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("multi");
    let mut manifests = Vec::new();
    for (layer, arch) in [(&amd, "amd64"), (&arm, "arm64")] {
        let mut config = config(json!({}), std::slice::from_ref(layer));
        config["architecture"] = json!(arch);
        let config = serde_json::to_vec(&config).unwrap();
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "config": {"digest": format!("sha256:{}", sha(&config)), "size": config.len()},
            "layers": [{"digest": format!("sha256:{}", sha(layer)), "size": layer.len()}],
        }))
        .unwrap();
        for blob in [layer.as_slice(), &config, &manifest] {
            let target = root.join("blobs/sha256").join(sha(blob));
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(target, blob).unwrap();
        }
        manifests.push(json!({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{}", sha(&manifest)), "size": manifest.len(),
            "platform": {"os": "linux", "architecture": arch},
        }));
    }
    std::fs::write(
        root.join("index.json"),
        serde_json::to_vec(&json!({"schemaVersion": 2, "manifests": manifests})).unwrap(),
    )
    .unwrap();
    let first = units(&root);
    assert_eq!(holding(&first, &card(15)).len(), 1);
    assert!(holding(&first, &card(16)).is_empty());
    let arm_only = scan(&ImageSource::new(root.clone()).with_platform(Some("linux/arm64".into())));
    assert_eq!(holding(&arm_only, &card(16)).len(), 1);
    assert!(holding(&arm_only, &card(15)).is_empty());
    let missing = ImageSource::new(root).with_platform(Some("linux/s390x".into()));
    let error = match missing.stream() {
        Err(e) => e.to_string(),
        Ok(_) => panic!("an unknown platform must fail"),
    };
    assert!(
        error.contains("linux/amd64") && error.contains("linux/arm64"),
        "{error}"
    );
}

#[test]
fn a_file_that_is_not_an_image_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.tar");
    std::fs::write(&path, tar_of(&[file("a.txt", "a\n")])).unwrap();
    assert!(ImageSource::new(path).stream().is_err());
}

#[test]
fn zstd_layers_of_several_frames_are_read() {
    let layer = tar_of(&[
        file("a.txt", &format!("{}\n", card(17))),
        file("b.txt", &"padding\n".repeat(4000)),
        file("c.txt", &format!("{}\n", card(18))),
    ]);
    // `zstd:chunked`: frames for parts of the tar, and skippable frames.
    let pack = |data: &[u8]| {
        let (one, two) = data.split_at(data.len() / 2);
        let mut out = zstd(one);
        out.extend_from_slice(&0x184D_2A5Bu32.to_le_bytes());
        out.extend_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(b"notes");
        out.extend_from_slice(&zstd(two));
        out.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    };
    let dir = tempfile::tempdir().unwrap();
    let path = image(
        dir.path(),
        "app.tar",
        Form::OciTar,
        &[layer],
        pack,
        json!({}),
    );
    let found = units(&path);
    assert_eq!(holding(&found, &card(17)).len(), 1);
    assert_eq!(holding(&found, &card(18)).len(), 1);
    assert!(skipped(&found).is_empty(), "{:?}", skipped(&found));
}

/// `docker save` before Docker 25 links a layer that is saved twice.
#[test]
fn linked_layers_of_old_archives_are_read_and_checked() {
    let layer = tar_of(&[file("a.txt", &format!("{}\n", card(19)))]);
    let settings = serde_json::to_vec(&config(json!({}), &[layer.clone(), layer.clone()])).unwrap();
    let manifest = json!([{"Config": "config.json", "RepoTags": ["app:1"],
                           "Layers": ["one/layer.tar", "two/layer.tar"]}]);
    let mut builder = tar::Builder::new(Vec::new());
    let mut add = |name: &str, data: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(data.len() as u64);
        builder.append_data(&mut header, name, data).unwrap();
    };
    add("one/layer.tar", &layer);
    add("config.json", &settings);
    add("manifest.json", &serde_json::to_vec(&manifest).unwrap());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    builder
        .append_link(&mut header, "two/layer.tar", "../one/layer.tar")
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.tar");
    std::fs::write(&path, builder.into_inner().unwrap()).unwrap();
    let found = units(&path);
    assert!(skipped(&found).is_empty(), "{:?}", skipped(&found));
    // The same file in both layers: the first copy is replaced.
    let short = short(&layer);
    assert_eq!(
        holding(&found, &card(19)),
        [
            format!("app.tar!/{short}/a.txt (replaced)"),
            format!("app.tar!/{short}/a.txt")
        ]
    );

    // A layer that does not match its diff_id is skipped.
    let dir = tempfile::tempdir().unwrap();
    let mut changed = layer.clone();
    changed[600] ^= 0xff;
    let settings = serde_json::to_vec(&config(json!({}), std::slice::from_ref(&layer))).unwrap();
    let manifest = json!([{"Config": "config.json", "Layers": ["one/layer.tar"]}]);
    let path = dir.path().join("app.tar");
    std::fs::write(
        &path,
        tar_of(&[
            Item::File("one/layer.tar", changed),
            Item::File("config.json", settings),
            Item::File("manifest.json", serde_json::to_vec(&manifest).unwrap()),
        ]),
    )
    .unwrap();
    assert_eq!(
        skipped(&units(&path)),
        [(
            format!("{}!/{short}", path.display()),
            "corrupt".to_string()
        )]
    );
}

#[test]
fn a_base_image_for_another_platform_still_counts() {
    let base = tar_of(&[file("etc/base.txt", &format!("{}\n", card(20)))]);
    let dir = tempfile::tempdir().unwrap();
    // The base was saved for arm64 only; the image is read as amd64.
    let base_path = image(
        dir.path(),
        "base.tar",
        Form::OciTar,
        std::slice::from_ref(&base),
        gzip,
        json!({"architecture": "arm64"}),
    );
    let path = image(
        dir.path(),
        "app.tar",
        Form::OciTar,
        &[base],
        gzip,
        json!({}),
    );
    let source = ImageSource::new(path)
        .with_base_images(vec![base_path])
        .with_platform(Some("linux/amd64".into()));
    assert!(holding(&scan(&source), &card(20)).is_empty());
}
