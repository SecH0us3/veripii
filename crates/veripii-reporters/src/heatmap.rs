//! The chart at the end of the `human` report: findings by category, and a
//! file by category heatmap. It holds counts, rule ids and paths only, never
//! matched values.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::Path;

use veripii_core::{Finding, ScanSummary, Verdict};

use crate::display_relative_path;

/// Default width for non-TTY terminals.
pub(crate) const WIDTH: usize = 80;
const BAR: usize = 46;
const CELL: usize = 8;
const MAX_FILES: usize = 12;
/// Category columns; the last one becomes `other` when there are more.
const MAX_COLUMNS: usize = 5;

const VERDICTS: [&str; 3] = ["HARD_BLOCK", "BLOCK", "WARN"];
const VERDICT_GLYPHS: [char; 3] = ['█', '▓', '░'];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Palette {
    Plain,
    Ansi256,
    TrueColor,
}

impl Palette {
    pub(crate) fn detect(use_color: bool) -> Self {
        let colorterm = std::env::var("COLORTERM").unwrap_or_default();
        match use_color {
            false => Self::Plain,
            true if colorterm == "truecolor" || colorterm == "24bit" => Self::TrueColor,
            true => Self::Ansi256,
        }
    }

    /// `heat` is 0 (coolest) to 3 (hottest).
    fn code(self, heat: usize, background: bool) -> Option<String> {
        const RGB: [(u8, u8, u8); 4] =
            [(253, 224, 71), (251, 146, 60), (220, 38, 38), (136, 19, 55)];
        const XTERM: [u8; 4] = [221, 208, 160, 89];
        let layer = if background { 48 } else { 38 };
        match self {
            Self::Plain => None,
            Self::Ansi256 => Some(format!("{layer};5;{}", XTERM[heat])),
            Self::TrueColor => {
                let (r, g, b) = RGB[heat];
                Some(format!("{layer};2;{r};{g};{b}"))
            }
        }
    }

    fn paint(self, heat: usize, text: &str) -> String {
        match self.code(heat, false) {
            Some(code) => format!("\x1b[{code}m{text}\x1b[0m"),
            None => text.to_string(),
        }
    }

    fn fill(self, heat: usize, text: &str) -> String {
        match self.code(heat, true) {
            // Dark text on yellow and orange, white on the reds.
            Some(code) => {
                let ink = if heat < 2 { 30 } else { 97 };
                format!("\x1b[1;{ink};{code}m{text}\x1b[0m")
            }
            None => text.to_string(),
        }
    }

    fn bold(self, text: &str) -> String {
        match self {
            Self::Plain => text.to_string(),
            _ => format!("\x1b[1m{text}\x1b[0m"),
        }
    }

    fn dim(self, text: &str) -> String {
        match self {
            Self::Plain => text.to_string(),
            _ => format!("\x1b[2m{text}\x1b[0m"),
        }
    }
}

#[derive(Default)]
pub(crate) struct Heatmap {
    /// Learned from every finding, so that findings counted but not listed
    /// (`--max-findings-per-file`) can be placed in their category.
    rule_categories: HashMap<String, String>,
    /// Category to findings by verdict, in `VERDICTS` order.
    categories: BTreeMap<String, [usize; 3]>,
    rules: BTreeMap<String, BTreeMap<String, usize>>,
    files: BTreeMap<String, BTreeMap<String, usize>>,
}

fn severity(verdict: Verdict) -> Option<usize> {
    match verdict {
        Verdict::HardBlock => Some(0),
        Verdict::Block => Some(1),
        Verdict::Warn => Some(2),
        Verdict::SuppressedByAi | Verdict::Ignored => None,
    }
}

impl Heatmap {
    pub(crate) fn learn(&mut self, finding: &Finding) {
        if !self.rule_categories.contains_key(&finding.rule_id) {
            self.rule_categories.insert(
                finding.rule_id.clone(),
                finding.category.as_str().to_string(),
            );
        }
    }

    fn add(&mut self, path: &str, rule: &str, category: &str, verdict: Verdict, count: usize) {
        if count == 0 {
            return;
        }
        let Some(idx) = severity(verdict) else {
            return;
        };
        self.categories.entry(category.to_string()).or_default()[idx] += count;
        *self
            .rules
            .entry(category.to_string())
            .or_default()
            .entry(rule.to_string())
            .or_default() += count;
        *self
            .files
            .entry(path.to_string())
            .or_default()
            .entry(category.to_string())
            .or_default() += count;
    }

    /// `shown` are the findings the report lists; `displayed` tells which
    /// verdicts it lists, to count the omitted ones the same way.
    pub(crate) fn collect(
        &mut self,
        shown: &[Finding],
        summary: &ScanSummary,
        display_root: Option<&Path>,
        displayed: impl Fn(Verdict) -> bool,
    ) {
        for f in shown {
            let path = display_relative_path(&f.location.path, display_root);
            self.add(&path, &f.rule_id, f.category.as_str(), f.verdict, 1);
        }
        for o in summary.omitted.iter().filter(|o| displayed(o.verdict)) {
            let category = self
                .rule_categories
                .get(&o.rule_id)
                .cloned()
                .unwrap_or_else(|| "other".to_string());
            let path = display_relative_path(Path::new(&o.path), display_root);
            self.add(&path, &o.rule_id, &category, o.verdict, o.count);
        }
    }

    pub(crate) fn render(
        &self,
        out: &mut impl Write,
        palette: Palette,
        width: usize,
    ) -> std::io::Result<()> {
        if self.categories.is_empty() {
            return Ok(());
        }
        let width = width.clamp(80, 220);
        let mut categories: Vec<(&str, [usize; 3])> = self
            .categories
            .iter()
            .map(|(k, v)| (k.as_str(), *v))
            .collect();
        categories.sort_by_key(|(name, v)| (std::cmp::Reverse(v.iter().sum::<usize>()), *name));
        let total: usize = categories.iter().flat_map(|(_, v)| v).sum();

        self.render_categories(out, palette, &categories, total, width)?;
        self.render_files(out, palette, &categories, total, width)?;
        writeln!(out, "{}", palette.dim(&"━".repeat(width)))
    }

    fn render_categories(
        &self,
        out: &mut impl Write,
        palette: Palette,
        categories: &[(&str, [usize; 3])],
        total: usize,
        width: usize,
    ) -> std::io::Result<()> {
        let title = "━━━ PII HEATMAP ";
        let rule = "━".repeat(width.saturating_sub(title.chars().count()));
        writeln!(out, "\n{}", palette.bold(&format!("{title}{rule}")))?;

        let mut legend = format!(
            "  {} in {}  ",
            if total == 1 {
                "1 finding".to_string()
            } else {
                format!("{} findings", compact(total))
            },
            plural(self.files.len(), "file")
        );
        for (idx, name) in VERDICTS.iter().enumerate() {
            let count: usize = categories.iter().map(|(_, v)| v[idx]).sum();
            let heat = 2 - idx;
            let glyph = if palette == Palette::Plain {
                VERDICT_GLYPHS[idx]
            } else {
                '■'
            };
            legend.push_str(&format!(
                " {} {name} {}",
                palette.paint(heat, &glyph.to_string()),
                compact(count)
            ));
        }
        writeln!(out, "{legend}\n")?;

        let largest = categories
            .iter()
            .map(|(_, v)| v.iter().sum::<usize>())
            .max()
            .unwrap_or(1);
        writeln!(out, "  {}", palette.bold("BY CATEGORY"))?;
        for (name, by_verdict) in categories {
            let count: usize = by_verdict.iter().sum();
            let percent = match count * 100 / total {
                0 => "<1%".to_string(),
                p => format!("{p}%"),
            };
            writeln!(
                out,
                "  {:<14} {} {:>7} {percent:>4}",
                clip_end(&clean(name), 14),
                stacked_bar(palette, by_verdict, largest),
                compact(count),
            )?;

            let mut rules: Vec<(&String, &usize)> =
                self.rules.get(*name).into_iter().flatten().collect();
            rules.sort_by_key(|(id, n)| (std::cmp::Reverse(**n), id.as_str()));
            let mut line = String::new();
            for (i, (id, n)) in rules.iter().enumerate() {
                let item = format!("{} {}", clip_end(&clean(id), 40), compact(**n));
                let more = format!(" · +{} more", rules.len() - i);
                if i > 0 && line.chars().count() + item.chars().count() + 3 > 50 {
                    line.push_str(&more);
                    break;
                }
                if i > 0 {
                    line.push_str(" · ");
                }
                line.push_str(&item);
            }
            writeln!(out, "{:17}{}", "", palette.dim(&line))?;
        }
        Ok(())
    }

    fn render_files(
        &self,
        out: &mut impl Write,
        palette: Palette,
        categories: &[(&str, [usize; 3])],
        total: usize,
        width: usize,
    ) -> std::io::Result<()> {
        let named = if categories.len() > MAX_COLUMNS {
            MAX_COLUMNS - 1
        } else {
            categories.len()
        };
        let has_other = categories.len() > named;
        let columns = named + usize::from(has_other);
        let label = width.saturating_sub(2 + CELL * columns + 8).max(20);

        let row_cells = |counts: &BTreeMap<String, usize>| -> Vec<usize> {
            let mut cells: Vec<usize> = categories[..named]
                .iter()
                .map(|(name, _)| counts.get(*name).copied().unwrap_or(0))
                .collect();
            if has_other {
                let listed: usize = cells.iter().sum();
                cells.push(counts.values().sum::<usize>() - listed);
            }
            cells
        };

        let mut files: Vec<(&String, usize, Vec<usize>)> = self
            .files
            .iter()
            .map(|(path, counts)| (path, counts.values().sum(), row_cells(counts)))
            .collect();
        files.sort_by_key(|(path, sum, _)| (std::cmp::Reverse(*sum), path.as_str()));
        let hottest = files
            .iter()
            .flat_map(|(_, _, cells)| cells)
            .copied()
            .max()
            .unwrap_or(1);

        let mut header = format!(
            "  {}{}",
            palette.bold("WHERE"),
            " ".repeat(label.saturating_sub(5))
        );
        for (name, _) in &categories[..named] {
            header.push_str(&format!("{:>7} ", column_title(name)));
        }
        if has_other {
            header.push_str(&format!("{:>7} ", "other"));
        }
        writeln!(out, "\n{header}{:>8}", "total")?;

        for (path, sum, cells) in files.iter().take(MAX_FILES) {
            let mut row = format!("  {:<label$}", clip_start(&clean(path), label - 1));
            for count in cells {
                row.push_str(&heat_cell(palette, *count, hottest));
            }
            writeln!(out, "{row}{:>8}", compact(*sum))?;
        }
        let rest = &files[files.len().min(MAX_FILES)..];
        if !rest.is_empty() {
            let mut row = format!(
                "  {:<label$}",
                format!("+ {}", plural(rest.len(), "more file"))
            );
            for column in 0..columns {
                let count: usize = rest.iter().map(|(_, _, cells)| cells[column]).sum();
                row.push_str(&format!(" {:>6} ", compact(count)));
            }
            let sum: usize = rest.iter().map(|(_, sum, _)| sum).sum();
            writeln!(out, "{}", palette.dim(&format!("{row}{:>8}", compact(sum))))?;
        }

        let mut footer = format!("  {:<label$}", "TOTAL");
        for column in 0..columns {
            let count: usize = files.iter().map(|(_, _, cells)| cells[column]).sum();
            footer.push_str(&format!(" {:>6} ", compact(count)));
        }
        writeln!(
            out,
            "{}",
            palette.bold(&format!("{footer}{:>8}", compact(total)))
        )?;

        let mut scale = String::from("  fewer ");
        for (heat, glyph) in ['░', '▒', '▓', '█'].iter().enumerate() {
            match palette {
                Palette::Plain => scale.push(*glyph),
                _ => scale.push_str(&palette.fill(heat, "  ")),
            }
        }
        writeln!(out, "{scale} more  (log scale)")
    }
}

/// Heat of a cell, 0 to 3, on a log scale: one hot file must not turn every
/// other cell cold.
fn heat(count: usize, hottest: usize) -> usize {
    let ratio = (count as f64).ln_1p() / (hottest.max(1) as f64).ln_1p();
    ((ratio * 4.0).ceil() as usize).clamp(1, 4) - 1
}

fn heat_cell(palette: Palette, count: usize, hottest: usize) -> String {
    if count == 0 {
        return format!(" {}", palette.dim("   ·   "));
    }
    let level = heat(count, hottest);
    match palette {
        Palette::Plain => {
            let glyph = ['░', '▒', '▓', '█'][level];
            format!(" {glyph}{:>5} ", compact(count))
        }
        _ => format!(
            " {}",
            palette.fill(level, &format!("{:>6} ", compact(count)))
        ),
    }
}

/// A bar `BAR` wide at `largest`, split by verdict. Every verdict present
/// gets at least one cell.
fn stacked_bar(palette: Palette, by_verdict: &[usize; 3], largest: usize) -> String {
    let mut bar = String::new();
    let (mut seen, mut used) = (0usize, 0usize);
    for (idx, count) in by_verdict.iter().enumerate() {
        if *count == 0 {
            continue;
        }
        seen += count;
        // Cells kept back for the verdicts still to come.
        let later = by_verdict[idx + 1..].iter().filter(|n| **n > 0).count();
        let end = (seen * BAR)
            .div_ceil(largest)
            .min(BAR - later)
            .max(used + 1);
        let glyph = if palette == Palette::Plain {
            VERDICT_GLYPHS[idx]
        } else {
            '█'
        };
        let part: String = std::iter::repeat_n(glyph, end - used).collect();
        bar.push_str(&palette.paint(2 - idx, &part));
        used = end;
    }
    bar.push_str(&" ".repeat(BAR - used));
    bar
}

fn column_title(category: &str) -> String {
    match category {
        "national_id" => "nat.id".to_string(),
        "binary_dump" => "binary".to_string(),
        other => clip_end(&clean(other), 7),
    }
}

/// Paths and ids come from the scanned data: no control or bidi characters
/// may reach the terminal.
pub(crate) fn clean(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            c if c.is_control() => '?',
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '?',
            c => c,
        })
        .collect()
}

/// Keeps the end of a path, which names the file.
pub(crate) fn clip_start(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len <= width {
        return text.to_string();
    }
    let tail: String = text.chars().skip(len - (width - 1)).collect();
    format!("…{tail}")
}

fn clip_end(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let head: String = text.chars().take(width - 1).collect();
    format!("{head}…")
}

fn compact(n: usize) -> String {
    match n {
        0..10_000 => n.to_string(),
        10_000..1_000_000 => format!("{}k", n / 1_000),
        _ => format!("{:.1}M", n as f64 / 1_000_000.0),
    }
}

fn plural(n: usize, noun: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{n} {noun}{s}")
}

#[cfg(test)]
mod tests {
    use veripii_core::OmittedFindings;

    use super::*;

    fn render(map: &Heatmap, palette: Palette) -> String {
        render_with_width(map, palette, WIDTH)
    }

    fn render_with_width(map: &Heatmap, palette: Palette, width: usize) -> String {
        let mut buf = Vec::new();
        map.render(&mut buf, palette, width).unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn counts_omitted_findings_in_their_category() {
        let mut map = Heatmap::default();
        map.rule_categories
            .insert("contact.email".to_string(), "contact".to_string());
        let mut summary = ScanSummary::default();
        for (verdict, count) in [(Verdict::Warn, 900), (Verdict::Ignored, 5)] {
            summary.record_omitted(
                OmittedFindings {
                    path: "big.csv".to_string(),
                    rule_id: "contact.email".to_string(),
                    verdict,
                    count,
                },
                &veripii_core::CategoryId::CONTACT,
            );
        }
        map.collect(&[], &summary, None, |_| true);
        let text = render(&map, Palette::Plain);
        assert!(text.contains("900 findings in 1 file "), "{text}");
        assert!(text.contains("contact.email 900"), "{text}");
    }

    #[test]
    fn fits_80_columns_and_totals_the_files_not_listed() {
        let mut map = Heatmap::default();
        for file in 0..30 {
            for category in ["pci", "contact", "national_id", "a", "b", "c", "d"] {
                let path = format!("{}/file-{file}.csv", "deep/".repeat(20));
                map.add(&path, "some.rule", category, Verdict::Block, file + 1);
            }
        }
        let text = render(&map, Palette::Plain);
        for line in text.lines() {
            assert!(line.chars().count() <= WIDTH, "{line}");
        }
        assert!(text.contains("+ 18 more files"), "{text}");
        assert!(text.contains("other"), "{text}");
        assert!(!text.contains('\x1b'), "{text}");
    }

    #[test]
    fn control_characters_in_paths_never_reach_the_terminal() {
        let mut map = Heatmap::default();
        map.add("a\x1b[2J\u{202e}.csv", "r", "pci", Verdict::HardBlock, 1);
        let text = render(&map, Palette::Plain);
        assert!(text.contains("a?[2J?.csv"), "{text}");
        assert!(!text.contains('\x1b'), "{text}");
    }

    #[test]
    fn a_small_verdict_keeps_its_cell_and_huge_counts_still_fit() {
        let bar = stacked_bar(Palette::Plain, &[100, 0, 1], 101);
        assert_eq!(bar.chars().filter(|c| *c == '░').count(), 1, "{bar}");
        assert_eq!(bar.chars().count(), BAR, "{bar}");

        let mut map = Heatmap::default();
        let rule = "custom.".repeat(20);
        for verdict in [Verdict::HardBlock, Verdict::Block, Verdict::Warn] {
            map.add("a.csv", &rule, "pci", verdict, 400_000);
        }
        for line in render(&map, Palette::Plain).lines() {
            assert!(line.chars().count() <= WIDTH, "{line}");
        }
    }

    #[test]
    fn nothing_is_drawn_for_a_clean_scan() {
        assert_eq!(render(&Heatmap::default(), Palette::TrueColor), "");
    }

    #[test]
    fn zero_count_entries_are_ignored_without_panicking() {
        let mut map = Heatmap::default();
        map.add("empty.csv", "contact.email", "contact", Verdict::Warn, 0);
        assert_eq!(render(&map, Palette::Plain), "");
    }

    #[test]
    fn wide_terminal_shows_full_file_paths_without_44_char_cap() {
        let mut map = Heatmap::default();
        let long_path =
            "org/platform/services/billing/europe/customers/2026/q1/exports/payments_export_v2.csv";
        map.add(long_path, "pci.card", "pci", Verdict::HardBlock, 3);
        let narrow = render_with_width(&map, Palette::Plain, 80);
        assert!(!narrow.contains(long_path), "{narrow}");
        let wide = render_with_width(&map, Palette::Plain, 160);
        assert!(wide.contains(long_path), "{wide}");
        for line in wide.lines() {
            assert!(line.chars().count() <= 160, "{line}");
        }
    }

    #[test]
    fn collect_strips_display_root_from_omitted_paths() {
        let mut map = Heatmap::default();
        map.rule_categories
            .insert("contact.email".to_string(), "contact".to_string());
        let mut summary = ScanSummary::default();
        summary.record_omitted(
            OmittedFindings {
                path: "/repo/scan_dir/sub/big.csv".to_string(),
                rule_id: "contact.email".to_string(),
                verdict: Verdict::Warn,
                count: 5,
            },
            &veripii_core::CategoryId::CONTACT,
        );
        map.collect(
            &[],
            &summary,
            Some(std::path::Path::new("/repo/scan_dir")),
            |_| true,
        );
        let text = render(&map, Palette::Plain);
        assert!(text.contains("sub/big.csv"), "{text}");
        assert!(!text.contains("/repo/scan_dir/"), "{text}");
    }
}
