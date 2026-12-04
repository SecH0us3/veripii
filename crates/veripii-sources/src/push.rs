//! Parsing of the ref lists that Git passes to `pre-push` and `pre-receive` hooks.

use veripii_core::SourceError;

/// One ref that is about to change on the receiving side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushUpdate {
    /// Revision whose new commits must be scanned.
    pub new_rev: String,
    /// Previous value of the ref on the receiving side, when known.
    pub old_oid: Option<String>,
}

fn is_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_zero(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

// Never echo the offending line: ref names may contain personal data.
fn bad_line(number: usize) -> SourceError {
    SourceError::Config(format!("malformed hook input on line {number}"))
}

fn update(new: &str, old: &str, number: usize) -> Result<Option<PushUpdate>, SourceError> {
    if !is_oid(new) || !is_oid(old) {
        return Err(bad_line(number));
    }
    // An all-zero new value deletes the ref: nothing is sent.
    Ok((!is_zero(new)).then(|| PushUpdate {
        new_rev: new.to_string(),
        old_oid: (!is_zero(old)).then(|| old.to_string()),
    }))
}

/// `<local ref> <local oid> <remote ref> <remote oid>` per line.
pub fn parse_pre_push(input: &str) -> Result<Vec<PushUpdate>, SourceError> {
    let mut updates = Vec::new();
    for (idx, line) in input.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        // The local ref is the user's refspec and may contain spaces: split from the right.
        let mut parts = line.trim_end().rsplitn(4, ' ');
        let (Some(remote_oid), Some(_), Some(local_oid), Some(_)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad_line(idx + 1));
        };
        updates.extend(update(local_oid, remote_oid, idx + 1)?);
    }
    Ok(updates)
}

/// `<old oid> <new oid> <ref>` per line.
pub fn parse_pre_receive(input: &str) -> Result<Vec<PushUpdate>, SourceError> {
    let mut updates = Vec::new();
    let mut lines = 0usize;
    for (idx, line) in input.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        lines += 1;
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [old, new, _] = parts[..] else {
            return Err(bad_line(idx + 1));
        };
        updates.extend(update(new, old, idx + 1)?);
    }
    if lines == 0 {
        return Err(SourceError::Config(
            "pre-receive got no refs on stdin".to_string(),
        ));
    }
    Ok(updates)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";
    const Z: &str = "0000000000000000000000000000000000000000";

    #[test]
    fn pre_push_handles_new_update_delete_and_spaces_in_refspec() {
        let input = format!(
            "refs/heads/a {A} refs/heads/a {Z}\nmain@{{1 day ago}} {B} refs/heads/b {A}\n(delete) {Z} refs/heads/c {A}\n"
        );
        let got = parse_pre_push(&input).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].old_oid, None);
        assert_eq!(got[1].new_rev, B);
        assert_eq!(got[1].old_oid.as_deref(), Some(A));
        assert!(parse_pre_push("").unwrap().is_empty());
    }

    #[test]
    fn pre_receive_reads_old_then_new() {
        let got = parse_pre_receive(&format!("{A} {B} refs/heads/a\n")).unwrap();
        assert_eq!(got[0].new_rev, B);
        assert_eq!(got[0].old_oid.as_deref(), Some(A));
        assert!(
            parse_pre_receive(&format!("{A} {Z} refs/heads/a\n"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn malformed_input_is_an_error() {
        for bad in [
            "x",
            "a b c",
            "r --all r 0000000000000000000000000000000000000000",
        ] {
            assert!(parse_pre_push(bad).is_err(), "{bad}");
            assert!(parse_pre_receive(bad).is_err(), "{bad}");
        }
        assert!(parse_pre_receive("").is_err());
    }
}
