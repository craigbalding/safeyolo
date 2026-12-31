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
