//! zstd, xz and bzip2 files, and e-mail: `.eml`, `.mbox` and Outlook `.msg`.

use std::io::{Cursor, Write};
use std::path::PathBuf;

use veripii_core::ScanUnit;
use veripii_sources::StdinSource;

// Split so the self-scan does not report the test card.
const PAN: &str = concat!("45320151", "12830366");

fn units(name: &str, bytes: &[u8]) -> Vec<ScanUnit> {
    StdinSource::from_reader(bytes, PathBuf::from(name)).unwrap()
}

/// (address, content) of every text unit.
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

fn text_at(units: &[ScanUnit], address: &str) -> String {
    let all = texts(units);
    all.iter()
        .find(|(a, _)| a == address)
        .unwrap_or_else(|| panic!("no unit at {address}: {all:?}"))
        .1
        .clone()
}

fn reasons(units: &[ScanUnit]) -> Vec<String> {
    units
        .iter()
        .filter_map(|u| match u {
            ScanUnit::Skipped { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect()
}

fn tar_of(name: &str, data: &[u8]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_ustar();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, name, data).unwrap();
    builder.into_inner().unwrap()
}

fn zstd(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}

fn xz(data: &[u8]) -> Vec<u8> {
    let options = lzma_rust2::XzOptions::with_preset(6);
    let mut writer = lzma_rust2::XzWriter::new(Vec::new(), options).unwrap();
    writer.write_all(data).unwrap();
    writer.finish().unwrap()
}

fn bzip2(data: &[u8]) -> Vec<u8> {
    let mut writer = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
    writer.write_all(data).unwrap();
    writer.finish().unwrap()
}

#[test]
fn zstd_xz_and_bzip2_files_are_opened() {
    let csv = format!("name,card\nAnna,{PAN}\n");
    let tar = tar_of("dir/people.csv", csv.as_bytes());
    for (extension, pack) in [
        ("zst", zstd as fn(&[u8]) -> Vec<u8>),
        ("xz", xz),
        ("bz2", bzip2),
    ] {
        let file = format!("people.csv.{extension}");
        let found = text_at(
            &units(&file, &pack(csv.as_bytes())),
            &format!("{file}!/people.csv"),
        );
        assert_eq!(found, csv, "{extension}");
        let archive = format!("backup.tar.{extension}");
        let found = text_at(
            &units(&archive, &pack(&tar)),
            &format!("{archive}!/dir/people.csv"),
        );
        assert_eq!(found, csv, "{extension}");
        // The format comes from the content, not the name.
        let found = text_at(&units("blob", &pack(csv.as_bytes())), "blob!/content");
        assert_eq!(found, csv, "{extension}");
    }
}

#[test]
fn compression_bombs_and_damaged_files_are_skipped() {
    let air = vec![b'a'; 64 * 1024 * 1024];
    for (name, packed) in [
        ("bomb.zst", zstd(&air)),
        ("bomb.xz", xz(&air)),
        ("bomb.bz2", bzip2(&air)),
    ] {
        assert_eq!(reasons(&units(name, &packed)), ["limit_ratio"], "{name}");
    }
    let text: Vec<u8> = (0..20_000)
        .flat_map(|i: u32| i.to_string().into_bytes())
        .collect();
    for (name, packed) in [
        ("cut.zst", zstd(&text)),
        ("cut.xz", xz(&text)),
        ("cut.bz2", bzip2(&text)),
    ] {
        let cut = &packed[..packed.len() / 2];
        assert_eq!(reasons(&units(name, cut)), ["corrupt"], "{name}");
    }
}

const EML: &str = "From: Anna Example <anna@example.org>\r
To: Bob Example <bob@example.org>\r
Subject: Card for the order\r
MIME-Version: 1.0\r
Content-Type: multipart/mixed; boundary=\"b1\"\r
\r
--b1\r
Content-Type: text/plain; charset=utf-8\r
Content-Transfer-Encoding: quoted-printable\r
\r
Please charge card PAN_HERE=\r
 today.\r
--b1\r
Content-Type: text/csv; name=\"people.csv\"\r
Content-Disposition: attachment; filename=\"people.csv\"\r
Content-Transfer-Encoding: base64\r
\r
CSV_HERE\r
--b1--\r
";

fn eml() -> String {
    use base64::Engine;
    let csv = format!("name,card\nAnna,{PAN}\n");
    let encoded = base64::engine::general_purpose::STANDARD.encode(csv);
    EML.replace("PAN_HERE", PAN).replace("CSV_HERE", &encoded)
}

#[test]
fn an_email_gives_its_subject_body_and_attachments_but_not_its_addresses() {
    let found = units("order.eml", eml().as_bytes());
    let body = text_at(&found, "order.eml!/body");
    assert!(body.starts_with("Subject: Card for the order\n"), "{body}");
    assert!(body.contains(&format!("card {PAN} today.")), "{body}");
    assert!(!body.contains("anna@example.org"), "{body}");
    assert_eq!(
        text_at(&found, "order.eml!/people.csv"),
        format!("name,card\nAnna,{PAN}\n")
    );
}

#[test]
fn a_mailbox_is_read_message_by_message() {
    let one = eml();
    let two = "From: c@example.org\nSubject: second\n\nNothing here.\n";
    let mbox = format!(
        "From anna@example.org Mon Jan  1 00:00:00 2024\n{}\nFrom c@example.org Tue Jan  2 00:00:00 2024\n{two}",
        one.replace("\r\n", "\n")
    );
    // Found by its first lines too, as Thunderbird names mailboxes `Inbox`.
    for name in ["mail.mbox", "Inbox"] {
        let found = units(name, mbox.as_bytes());
        assert!(text_at(&found, &format!("{name}!/message-1/body")).contains(PAN));
        assert!(text_at(&found, &format!("{name}!/message-1/people.csv")).contains(PAN));
        assert_eq!(
            text_at(&found, &format!("{name}!/message-2/body")),
            "Subject: second\n\nNothing here.\n"
        );
    }
}

#[test]
fn an_attached_message_is_opened() {
    let inner = eml();
    let outer = format!(
        "From: x@example.org\r\nSubject: Fwd\r\nContent-Type: multipart/mixed; boundary=\"o\"\r\n\r\n--o\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n--o\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"order.eml\"\r\n\r\n{inner}\r\n--o--\r\n"
    );
    let found = units("fwd.eml", outer.as_bytes());
    assert!(text_at(&found, "fwd.eml!/body").contains("See attached."));
    assert!(text_at(&found, "fwd.eml!/order.eml/body").contains(PAN));
    assert!(text_at(&found, "fwd.eml!/order.eml/people.csv").contains(PAN));
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn put(file: &mut cfb::CompoundFile<Cursor<Vec<u8>>>, path: &str, data: &[u8]) {
    file.create_stream(path).unwrap().write_all(data).unwrap();
}

/// An Outlook message with a subject, a body, a recipient and two
/// attachments: a file and a message.
fn msg() -> Vec<u8> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    put(&mut file, "/__substg1.0_0037001F", &utf16("Payroll"));
    put(
        &mut file,
        "/__substg1.0_1000001F",
        &utf16(&format!("Card {PAN} attached.\r\n")),
    );
    file.create_storage("/__recip_version1.0_#00000000")
        .unwrap();
    put(
        &mut file,
        "/__recip_version1.0_#00000000/__substg1.0_39FE001F",
        &utf16("bob@example.org"),
    );
    let a = "/__attach_version1.0_#00000000";
    file.create_storage(a).unwrap();
    put(
        &mut file,
        &format!("{a}/__substg1.0_3707001F"),
        &utf16("people.csv"),
    );
    put(
        &mut file,
        &format!("{a}/__substg1.0_37010102"),
        format!("name,card\nAnna,{PAN}\n").as_bytes(),
    );
    let b = "/__attach_version1.0_#00000001";
    file.create_storage(b).unwrap();
    put(
        &mut file,
        &format!("{b}/__substg1.0_3001001F"),
        &utf16("Old thread"),
    );
    let nested = format!("{b}/__substg1.0_3701000D");
    file.create_storage(&nested).unwrap();
    put(
        &mut file,
        &format!("{nested}/__substg1.0_0037001E"),
        b"Re: payroll\0",
    );
    put(
        &mut file,
        &format!("{nested}/__substg1.0_10130102"),
        format!("<html><body><p>Old card <b>{PAN}</b></p></body></html>").as_bytes(),
    );
    file.flush().unwrap();
    file.into_inner().into_inner()
}

#[test]
fn an_outlook_message_gives_its_text_and_attachments() {
    let found = units("payroll.msg", &msg());
    let body = text_at(&found, "payroll.msg!/body");
    assert!(body.starts_with("Subject: Payroll\n"), "{body}");
    assert!(body.contains(&format!("Card {PAN} attached.")), "{body}");
    assert!(
        !texts(&found)
            .iter()
            .any(|(_, t)| t.contains("bob@example.org"))
    );
    assert_eq!(
        text_at(&found, "payroll.msg!/people.csv"),
        format!("name,card\nAnna,{PAN}\n")
    );
    let old = text_at(&found, "payroll.msg!/Old thread/body");
    assert!(old.starts_with("Subject: Re: payroll\n"), "{old}");
    assert!(old.contains(&format!("Old card {PAN}")), "{old}");
    // Inside an archive too.
    let zipped = {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file("mail/payroll.msg", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(&msg()).unwrap();
        writer.finish().unwrap().into_inner()
    };
    let found = units("mail.zip", &zipped);
    assert!(text_at(&found, "mail.zip!/mail/payroll.msg!/body").contains(PAN));
}

#[test]
fn other_compound_files_and_plain_text_are_left_alone() {
    // An old `.doc` is still not read.
    assert!(texts(&units("letter.doc", &msg())).is_empty());
    // Text that only starts like a mailbox stays text.
    let prose = "From the start it worked.\nNotes: none\n";
    assert_eq!(
        text_at(&units("notes.txt", prose.as_bytes()), "notes.txt"),
        prose
    );
}
