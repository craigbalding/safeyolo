//! Shared output mechanics. Each command owns the meaning of its human view.

use crate::Error;
use serde_json::Value;

pub use crate::write_json as json;

static JSON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

pub fn set_json_requested(selected: bool) {
    JSON.set(selected).expect("output mode already selected");
}

/// Output format is explicit and independent of terminal detection. Arguments
/// after `--` belong to the launched program, not to the operator CLI.
pub fn json_requested() -> bool {
    if let Some(selected) = JSON.get() {
        return *selected;
    }
    std::env::args_os()
        .skip(1)
        .take_while(|arg| arg != "--")
        .any(|arg| arg == "--json")
}

pub fn without_json(args: &[String]) -> Vec<String> {
    // The operator entry point has already consumed exactly its output flags.
    if JSON.get().is_some() {
        return args.to_vec();
    }
    let mut passthrough = false;
    args.iter()
        .filter(|arg| {
            if arg.as_str() == "--" {
                passthrough = true;
            }
            passthrough || arg.as_str() != "--json"
        })
        .cloned()
        .collect()
}

pub fn text(value: &Value) -> String {
    let text = match value {
        Value::Null => "unavailable".to_owned(),
        Value::String(text) => text.clone(),
        Value::Bool(value) => if *value { "yes" } else { "no" }.to_owned(),
        Value::Number(value) => value.to_string(),
        _ => return "details available with --json".to_owned(),
    };
    safeyolo_audit_log::sanitize_with_limit(&text, usize::MAX)
}

/// A home prefix is presentation only; keep paths outside that home absolute.
pub fn path(path: &std::path::Path) -> String {
    let display = std::env::var_os("HOME")
        .and_then(|home| {
            path.strip_prefix(home).ok().map(|relative| {
                if relative.as_os_str().is_empty() {
                    "~".into()
                } else {
                    format!("~/{}", relative.display())
                }
            })
        })
        .unwrap_or_else(|| path.display().to_string());
    safeyolo_audit_log::sanitize_with_limit(&display, usize::MAX)
}

pub fn timeline_time(value: &Value) -> String {
    value
        .as_i64()
        .and_then(|at| {
            time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(at) * 1_000_000).ok()
        })
        .and_then(|at| {
            at.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "unknown".into())
}

pub fn format_unix_seconds(value: &Value) -> Option<String> {
    let seconds = value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))
        .or_else(|| value.as_f64().map(|v| v as i64))?;
    let dt = time::OffsetDateTime::from_unix_timestamp(seconds).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    ))
}

pub fn format_unix_millis(value: &Value) -> Option<String> {
    let millis = value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))?;
    format_unix_seconds(&serde_json::json!(millis.div_euclid(1_000)))
}

pub fn terminal_columns() -> usize {
    let mut size = std::mem::MaybeUninit::<libc::winsize>::zeroed();
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()) } == 0 {
        usize::from(unsafe { size.assume_init() }.ws_col).max(1)
    } else {
        100
    }
}

fn wrap_cell(cell: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    if cell.is_empty() {
        return vec![String::new()];
    }
    if cell.chars().count() <= width {
        return vec![cell.to_owned()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut current_len = 0usize;
    for word in cell.split(' ') {
        let word_len = word.chars().count();
        if current_len == 0 {
            if word_len <= width {
                current.push_str(word);
                current_len = word_len;
            } else {
                let chars: Vec<char> = word.chars().collect();
                for chunk in chars.chunks(width) {
                    if chunk.len() == width {
                        lines.push(chunk.iter().collect());
                    } else {
                        current = chunk.iter().collect();
                        current_len = chunk.len();
                    }
                }
            }
        } else if current_len + 1 + word_len <= width {
            current.push(' ');
            current.push_str(word);
            current_len += 1 + word_len;
        } else {
            lines.push(std::mem::take(&mut current));
            current_len = 0;
            if word_len <= width {
                current.push_str(word);
                current_len = word_len;
            } else {
                let chars: Vec<char> = word.chars().collect();
                for chunk in chars.chunks(width) {
                    if chunk.len() == width {
                        lines.push(chunk.iter().collect());
                    } else {
                        current = chunk.iter().collect();
                        current_len = chunk.len();
                    }
                }
            }
        }
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}

/// Terminal-width-aware table formatter shared by `safeyolo-operator-output` and pure CLI renderers.
pub fn render_table(headers: &[&str], rows: &[Vec<String>], columns: usize) -> String {
    let mut widths: Vec<_> = headers
        .iter()
        .enumerate()
        .map(|(i, header)| {
            rows.iter()
                .filter_map(|row| row.get(i))
                .map(|cell| cell.chars().count())
                .max()
                .unwrap_or(0)
                .max(header.chars().count())
        })
        .collect();
    while widths.iter().sum::<usize>() + widths.len().saturating_sub(1) * 2 > columns {
        let Some((index, _)) = widths
            .iter()
            .enumerate()
            .filter(|(index, width)| **width > headers[*index].chars().count().max(1))
            .max_by_key(|(_, width)| **width)
        else {
            break;
        };
        widths[index] -= 1;
    }
    let mut output = String::new();
    let mut print_row = |row: &[String]| {
        let cells = row
            .iter()
            .enumerate()
            .map(|(index, cell)| wrap_cell(cell, widths[index]))
            .collect::<Vec<_>>();
        for line in 0..cells.iter().map(Vec::len).max().unwrap_or(0) {
            let last = cells
                .iter()
                .rposition(|cell| cell.get(line).is_some_and(|text| !text.is_empty()))
                .unwrap_or(0);
            for (index, cell) in cells.iter().enumerate().take(last + 1) {
                if index > 0 {
                    output.push_str("  ");
                }
                let text = cell.get(line).map(String::as_str).unwrap_or("");
                output.push_str(text);
                output.push_str(&" ".repeat(if index == last {
                    0
                } else {
                    widths[index].saturating_sub(text.chars().count())
                }));
            }
            output.push('\n');
        }
    };
    print_row(
        &headers
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>(),
    );
    for row in rows {
        print_row(row);
    }
    output
}

/// Escape control and bidi spoofing codepoints visibly while wrapping each line inside a `| ` fence.
pub fn fence_untrusted(raw: &str, indent: usize, columns: usize) -> String {
    let prefix = format!("{}| ", " ".repeat(indent));
    let max_width = columns.saturating_sub(prefix.chars().count()).max(20);
    let mut out = String::new();
    for line in raw.split('\n') {
        let mut escaped = String::with_capacity(line.len());
        for ch in line.chars() {
            let code = ch as u32;
            if ch.is_control()
                || matches!(
                    code,
                    0x2028 | 0x2029 | 0x202a..=0x202e | 0x2066..=0x2069 | 0x061c | 0x200e | 0x200f
                )
            {
                use std::fmt::Write;
                let _ = write!(escaped, "\\u{code:04x}");
            } else {
                escaped.push(ch);
            }
        }
        let chars: Vec<char> = escaped.chars().collect();
        if chars.is_empty() {
            out.push_str(&prefix);
            out.push('\n');
            continue;
        }
        let mut start = 0;
        while start < chars.len() {
            let end = (start + max_width).min(chars.len());
            let split = if end < chars.len() {
                chars[start..end]
                    .iter()
                    .rposition(|c| *c == ' ')
                    .filter(|&pos| pos > 0)
                    .map(|pos| start + pos)
                    .unwrap_or(end)
            } else {
                end
            };
            out.push_str(&prefix);
            let segment: String = chars[start..split].iter().collect();
            out.push_str(segment.trim_end());
            out.push('\n');
            start = if split < chars.len() && chars[split] == ' ' {
                split + 1
            } else {
                split
            };
        }
    }
    out
}

/// The operator executable supplies its human views. Runtime command adapters
/// keep their structured records without depending on the concrete renderer.
pub struct Renderer {
    pub field: fn(&str, &Value),
    pub evidence: fn(&Value, usize),
    pub table: fn(&[&str], &[Vec<String>]),
    pub rows: fn(&[Value], &[(&str, &str)]),
    pub policy: fn(&Value, &Value) -> Result<(), Error>,
    pub coord: fn(&Value) -> Result<(), Error>,
    pub work_timeline: fn(&Value) -> Result<(), Error>,
    pub decision_tier1: fn(&crate::decision_record::DecisionRecord),
    pub decision_tier2: fn(&crate::decision_record::DecisionRecord),
    pub render_decision_tier1: fn(&crate::decision_record::DecisionRecord) -> String,
    pub render_decision_tier2: fn(&crate::decision_record::DecisionRecord) -> String,
}

static RENDERER: std::sync::OnceLock<Renderer> = std::sync::OnceLock::new();

pub fn set_renderer(renderer: Renderer) {
    assert!(
        RENDERER.set(renderer).is_ok(),
        "operator renderer already selected"
    );
}

fn renderer() -> &'static Renderer {
    RENDERER
        .get()
        .expect("operator executable must select its renderer")
}

pub fn field(label: &str, value: &Value) {
    (renderer().field)(label, value);
}

pub fn evidence(value: &Value, indent: usize) {
    (renderer().evidence)(value, indent);
}

pub fn table(headers: &[&str], rows: &[Vec<String>]) {
    (renderer().table)(headers, rows);
}

pub fn rows(items: &[Value], columns: &[(&str, &str)]) {
    (renderer().rows)(items, columns);
}

pub fn policy(value: &Value, defaults: &Value) -> Result<(), Error> {
    if json_requested() {
        json(value)
    } else {
        (renderer().policy)(value, defaults)
    }
}

pub fn coord(value: &Value) -> Result<(), Error> {
    if json_requested() {
        json(value)
    } else {
        (renderer().coord)(value)
    }
}

pub fn work_timeline(value: &Value) -> Result<(), Error> {
    (renderer().work_timeline)(value)
}

pub fn decision_tier1(record: &crate::decision_record::DecisionRecord) {
    (renderer().decision_tier1)(record);
}

pub fn decision_tier2(record: &crate::decision_record::DecisionRecord) {
    (renderer().decision_tier2)(record);
}

pub fn render_decision_tier1(record: &crate::decision_record::DecisionRecord) -> String {
    (renderer().render_decision_tier1)(record)
}

pub fn render_decision_tier2(record: &crate::decision_record::DecisionRecord) -> String {
    (renderer().render_decision_tier2)(record)
}
