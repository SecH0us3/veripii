//! "Ignore in veripii.toml": builds a portable `exclude_paths` glob and adds it
//! to a config without disturbing the rest of the file.

use std::path::Path;

use toml_edit::{Array, DocumentMut, Item, Table, value};

/// `**/<path relative to the scanned target>`, so the same entry also works in
/// other checkouts and similar projects.
pub(crate) fn exclude_pattern(scanned_target: &str, finding_path: &str) -> Result<String, String> {
    if finding_path.is_empty() || finding_path.starts_with('<') {
        return Err("This finding has no file path to ignore.".to_string());
    }
    let (disk, inner) = match finding_path.split_once("!/") {
        Some((disk, inner)) => (disk, Some(inner)),
        None => (finding_path, None),
    };
    let disk = Path::new(disk);
    let relative = match disk.strip_prefix(scanned_target) {
        // The target is the file itself.
        Ok(rest) if rest.as_os_str().is_empty() => disk.file_name().map(Path::new).unwrap_or(disk),
        Ok(rest) => rest,
        Err(_) if disk.is_absolute() => {
            return Err(format!("{} is outside the scanned target.", disk.display()));
        }
        Err(_) => disk,
    };
    let mut path = relative.to_string_lossy().into_owned();
    if cfg!(windows) {
        path = path.replace('\\', "/");
    } else if path.contains('\\') {
        return Err("A file name with a backslash cannot be written as a glob.".to_string());
    }
    let mut path = path.trim_start_matches("./").to_string();
    if let Some(inner) = inner {
        path = format!("{path}!/{inner}");
    }
    Ok(format!("**/{}", globset::escape(&path)))
}

/// Returns the new file text, or `None` when the pattern is already listed.
pub(crate) fn add_exclude(config: &str, pattern: &str) -> Result<Option<String>, String> {
    let mut doc: DocumentMut = config
        .parse()
        .map_err(|e| format!("veripii.toml is not valid TOML, not changed: {e}"))?;
    let scan = doc
        .entry("scan")
        .or_insert(Item::Table(Table::new()))
        .as_table_like_mut()
        .ok_or("`scan` in veripii.toml is not a table")?;
    let list = scan
        .entry("exclude_paths")
        .or_insert(value(Array::new()))
        .as_array_mut()
        .ok_or("`scan.exclude_paths` in veripii.toml is not an array")?;
    if list.iter().any(|v| v.as_str() == Some(pattern)) {
        return Ok(None);
    }
    list.push(pattern);
    Ok(Some(doc.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use globset::Glob;

    fn matches(pattern: &str, path: &str) -> bool {
        Glob::new(pattern).unwrap().compile_matcher().is_match(path)
    }

    #[test]
    fn pattern_is_relative_escaped_and_works_across_projects() {
        let p = exclude_pattern("/work/a", "/work/a/app/[id]/{x.csv").unwrap();
        assert!(matches(&p, "/work/a/app/[id]/{x.csv"));
        assert!(matches(&p, "/work/b/app/[id]/{x.csv"));
        assert!(matches(&p, "app/[id]/{x.csv"));
        assert!(!matches(&p, "/work/a/app/i/{x.csv"));

        let file = exclude_pattern("/work/a/dump.sql", "/work/a/dump.sql").unwrap();
        assert_eq!(file, "**/dump.sql");

        let entry = exclude_pattern("/work/a", "/work/a/x.zip!/in/f.csv").unwrap();
        assert!(matches(&entry, "/other/x.zip!/in/f.csv"));

        assert_eq!(
            exclude_pattern("/work/a", "src/f.txt").unwrap(),
            "**/src/f.txt"
        );
        assert!(exclude_pattern("/work/a", "<commit-message>").is_err());
        assert!(exclude_pattern("/work/a", "/elsewhere/f.txt").is_err());
    }

    #[test]
    fn edits_the_real_key_and_leaves_comments_alone() {
        let before = "# exclude_paths = [\"old\"]\n[scan]\nai_enabled = false\n";
        let after = add_exclude(before, "**/a.csv").unwrap().unwrap();
        assert!(after.starts_with("# exclude_paths = [\"old\"]\n"));
        let doc: DocumentMut = after.parse().unwrap();
        assert_eq!(doc["scan"]["exclude_paths"][0].as_str(), Some("**/a.csv"));
        assert_eq!(add_exclude(&after, "**/a.csv").unwrap(), None);
        assert!(add_exclude("", "**/a").unwrap().unwrap().contains("[scan]"));
        assert!(add_exclude("[scan", "**/a").is_err());
    }
}
