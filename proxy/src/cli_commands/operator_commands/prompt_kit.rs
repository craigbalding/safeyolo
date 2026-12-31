//! Shared interactive prompt helpers for operator configuration flows.
//!
//! Pure parsing and formatting helpers are separated from terminal I/O so
//! every selection mode can be unit-tested deterministically.

use std::collections::BTreeSet;

use serde_json::Value;

use safeyolo_proxy::{
    Error,
    operator_views::{safe, text},
};

pub(super) const ALL_LIFECYCLE: [&str; 5] = [
    "start_sandbox",
    "start_harness",
    "restart_harness",
    "stop_sandbox",
    "restart_sandbox",
];

pub(super) const LIFECYCLE_OPTIONS: [(&str, &str); 5] = [
    ("start_sandbox", "start the saved VM"),
    ("start_harness", "start the saved coding agent"),
    ("restart_harness", "restart the coding agent"),
    ("stop_sandbox", "stop the VM"),
    ("restart_sandbox", "restart the saved VM"),
];

pub(super) const NOTIFICATION_OPTIONS: [(&str, &str); 12] = [
    ("launch_failed", "launch attempt failed"),
    (
        "sandbox_availability",
        "host-observed VM availability changed",
    ),
    (
        "control_availability",
        "guest control became available/unavailable",
    ),
    ("sandbox_recovered", "VM returned"),
    ("command_exit", "coding command exited"),
    ("command_restart", "coding command restarted"),
    ("command_failed", "coding command failed"),
    ("supervisor_exit", "supervisor exited"),
    ("supervisor_restart", "supervisor restarted"),
    (
        "needs_operator",
        "target-authored signal summaries in selected rooms",
    ),
    (
        "observation_health",
        "owner observation/notification health changed",
    ),
    (
        "guest_incident",
        "host retained a guest kernel or progress incident",
    ),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AccessPreset {
    ViewOnly,
    RestartOnly,
    FullVmControl,
    Custom,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum AgentSelection {
    Agents(Vec<Value>),
    Remote,
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedAgentInput {
    Indices(Vec<usize>),
    Remote,
    NextPage,
    PrevPage,
    Cancel,
}

pub(super) fn split_tokens(input: &str) -> Vec<String> {
    input
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(super) fn format_two_column_grid(items: &[String], start_index: usize) -> Vec<String> {
    if items.is_empty() {
        return Vec::new();
    }
    let rows = items.len().div_ceil(2);
    let mut lines = Vec::with_capacity(rows);
    for row in 0..rows {
        let left_idx = row;
        let left = format!(
            "  {:>2}  {}",
            start_index + left_idx + 1,
            safe(&items[left_idx])
        );
        let right_idx = row + rows;
        if right_idx < items.len() {
            let right = format!(
                "{:>2}  {}",
                start_index + right_idx + 1,
                safe(&items[right_idx])
            );
            let padded = if left.chars().count() < 34 {
                format!("{left:<34}")
            } else {
                format!("{left}  ")
            };
            lines.push(format!("{padded}{right}"));
        } else {
            lines.push(left);
        }
    }
    lines
}

fn parse_agent_input(
    input: &str,
    names: &[String],
    multiple: bool,
    allow_remote: bool,
    paginated: bool,
    defaults: &[String],
) -> Result<ParsedAgentInput, String> {
    let trimmed = input.trim();
    if trimmed.eq_ignore_ascii_case("q") {
        return Ok(ParsedAgentInput::Cancel);
    }
    if allow_remote && trimmed.eq_ignore_ascii_case("r") {
        return Ok(ParsedAgentInput::Remote);
    }
    if paginated && trimmed.eq_ignore_ascii_case("n") {
        return Ok(ParsedAgentInput::NextPage);
    }
    if paginated && trimmed.eq_ignore_ascii_case("p") {
        return Ok(ParsedAgentInput::PrevPage);
    }

    let from_default = trimmed.is_empty();
    let tokens = if from_default {
        if defaults.is_empty() {
            return Err("Enter a displayed number or agent name, or q to cancel.".into());
        }
        defaults.to_vec()
    } else if multiple && trimmed.eq_ignore_ascii_case("all") {
        if names.is_empty() {
            return Err(
                "No local agents available; choose r for a remote host or q to cancel.".into(),
            );
        }
        return Ok(ParsedAgentInput::Indices((0..names.len()).collect()));
    } else {
        split_tokens(trimmed)
    };

    if tokens.is_empty() {
        return Err("Enter a displayed number or agent name, or q to cancel.".into());
    }
    if !multiple && tokens.len() > 1 {
        return Err("Select a single agent, or q to cancel.".into());
    }

    let mut out = Vec::with_capacity(tokens.len());
    let mut seen = BTreeSet::new();
    for token in &tokens {
        let found = if from_default {
            names.iter().position(|n| n == token).or_else(|| {
                token
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .filter(|&idx| idx < names.len())
            })
        } else {
            token
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .filter(|&idx| idx < names.len())
                .or_else(|| names.iter().position(|n| n == token))
        };
        let Some(idx) = found else {
            return Err(format!(
                "Unknown agent \"{token}\". Select a listed number or name."
            ));
        };
        if seen.insert(idx) {
            out.push(idx);
        }
    }
    Ok(ParsedAgentInput::Indices(out))
}

pub(super) fn pick_agents(
    heading: &str,
    choices: &[Value],
    multiple: bool,
    allow_remote: bool,
    defaults: &[String],
) -> Result<AgentSelection, Error> {
    if choices.is_empty() && !allow_remote {
        return Err(format!(
            "{heading}: no configured identities available; configure agents on this instance first"
        )
        .into());
    }
    let names: Vec<String> = choices
        .iter()
        .map(|c| text(&c["name"]).to_owned())
        .collect();
    let page_size = 16usize;
    let total_pages = names.len().max(1).div_ceil(page_size);
    let paginated = total_pages > 1;
    let mut page = 0usize;

    loop {
        let start = page * page_size;
        let end = (start + page_size).min(names.len());
        println!("\n{heading}:");
        for line in format_two_column_grid(&names[start..end], start) {
            println!("{line}");
        }
        if paginated {
            println!("  (page {}/{}; n=next, p=previous)", page + 1, total_pages);
        }
        if allow_remote {
            println!("   r  Different host or identity file");
        }
        let mut hints = Vec::new();
        if !defaults.is_empty() {
            hints.push(defaults.join(","));
        } else if multiple {
            hints.push("numbers, names, or all".into());
        } else {
            hints.push("number or name".into());
        }
        if allow_remote {
            hints.push("r=remote".into());
        }
        hints.push("q=cancel".into());
        let prompt = format!("{heading} [{}]: ", hints.join("; "));
        let Some(answer) = safeyolo_proxy::terminal_input::prompt(&prompt)? else {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        };
        match parse_agent_input(&answer, &names, multiple, allow_remote, paginated, defaults) {
            Ok(ParsedAgentInput::Cancel) => {
                return Err(safeyolo_proxy::terminal_input::Cancelled.into());
            }
            Ok(ParsedAgentInput::Remote) => return Ok(AgentSelection::Remote),
            Ok(ParsedAgentInput::NextPage) => {
                page = (page + 1) % total_pages;
            }
            Ok(ParsedAgentInput::PrevPage) => {
                page = (page + total_pages - 1) % total_pages;
            }
            Ok(ParsedAgentInput::Indices(indices)) => {
                let selected: Vec<Value> = indices.iter().map(|&i| choices[i].clone()).collect();
                let selected_names: Vec<&str> =
                    indices.iter().map(|&i| names[i].as_str()).collect();
                println!("  -> {}", safe(&selected_names.join(", ")));
                return Ok(AgentSelection::Agents(selected));
            }
            Err(msg) => println!("{msg}"),
        }
    }
}

pub(super) fn parse_flag_selection(
    input: &str,
    options: &[(&str, &str)],
    current: &[String],
) -> Result<Option<Vec<String>>, String> {
    let trimmed = input.trim();
    if trimmed.eq_ignore_ascii_case("q") {
        return Ok(None);
    }
    if trimmed.is_empty() {
        return Ok(Some(current.to_vec()));
    }
    if trimmed.eq_ignore_ascii_case("none") {
        return Ok(Some(Vec::new()));
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(Some(
            options.iter().map(|(name, _)| (*name).to_owned()).collect(),
        ));
    }
    let tokens = split_tokens(trimmed);
    let mut out = Vec::with_capacity(tokens.len());
    let mut seen = BTreeSet::new();
    for token in tokens {
        let resolved = token
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|idx| options.get(idx))
            .map(|(name, _)| *name)
            .or_else(|| {
                options
                    .iter()
                    .find(|(name, _)| *name == token)
                    .map(|(name, _)| *name)
            });
        let Some(name) = resolved else {
            return Err(format!(
                "Unknown option \"{token}\". Select numbers, names, all, or none."
            ));
        };
        if seen.insert(name) {
            out.push(name.to_owned());
        }
    }
    Ok(Some(out))
}

pub(super) fn pick_named_flags(
    heading: &str,
    options: &[(&str, &str)],
    current: &[String],
) -> Result<Vec<String>, Error> {
    println!("\n{heading}:");
    let max_name = options.iter().map(|(n, _)| n.len()).max().unwrap_or(0);
    for (idx, (name, desc)) in options.iter().enumerate() {
        println!("  {:>2}  {name:<max_name$}  {desc}", idx + 1);
    }
    let default_hint = if current.is_empty() {
        "none".to_owned()
    } else if current.len() == options.len() {
        "all".to_owned()
    } else {
        current.join(",")
    };
    loop {
        let prompt = format!("{heading} (numbers, names, all, or none) [{default_hint}]: ");
        let Some(answer) = safeyolo_proxy::terminal_input::prompt(&prompt)? else {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        };
        match parse_flag_selection(&answer, options, current) {
            Ok(None) => return Err(safeyolo_proxy::terminal_input::Cancelled.into()),
            Ok(Some(selected)) => {
                let echo = if selected.is_empty() {
                    "none".to_owned()
                } else {
                    selected.join(", ")
                };
                println!("  -> {}", safe(&echo));
                return Ok(selected);
            }
            Err(msg) => println!("{msg}"),
        }
    }
}

pub(super) fn infer_preset(
    guest_admin: bool,
    lifecycle: &[String],
    guest_logs: &[String],
    notifications: &[String],
    has_factory_directions: bool,
) -> AccessPreset {
    if !guest_logs.is_empty() || !notifications.is_empty() || has_factory_directions {
        return AccessPreset::Custom;
    }
    let has_all_lifecycle = ALL_LIFECYCLE
        .iter()
        .all(|a| lifecycle.iter().any(|item| item == a));
    if guest_admin && has_all_lifecycle {
        AccessPreset::FullVmControl
    } else if !guest_admin && has_all_lifecycle {
        AccessPreset::RestartOnly
    } else if !guest_admin && lifecycle.is_empty() {
        AccessPreset::ViewOnly
    } else {
        AccessPreset::Custom
    }
}

pub(super) fn parse_preset_token(token: &str) -> Option<AccessPreset> {
    match token.trim().to_ascii_lowercase().as_str() {
        "1" | "view" | "view-only" | "view_only" | "inspect" => Some(AccessPreset::ViewOnly),
        "2" | "restart" | "restart-only" | "restart_only" | "lifecycle" => {
            Some(AccessPreset::RestartOnly)
        }
        "3" | "full" | "full-vm" | "full_vm" | "admin" | "guest-admin" | "guest_admin" => {
            Some(AccessPreset::FullVmControl)
        }
        "4" | "custom" => Some(AccessPreset::Custom),
        _ => None,
    }
}

pub(super) fn pick_access_preset(default: AccessPreset) -> Result<AccessPreset, Error> {
    let default_num = match default {
        AccessPreset::ViewOnly => "1",
        AccessPreset::RestartOnly => "2",
        AccessPreset::FullVmControl => "3",
        AccessPreset::Custom => "4",
    };
    println!("\nAccess level:");
    println!("  1  View only        status and runtime health (read-only)");
    println!("  2  Restart only     start, stop, and restart the VM and coding agent");
    println!("  3  Full VM control  any command, sudo, files, mounts, and active tokens");
    println!("  4  Custom...        choose lifecycle actions, log paths, and notices");
    loop {
        let prompt = format!("Access level [{default_num}]: ");
        let Some(answer) = safeyolo_proxy::terminal_input::prompt(&prompt)? else {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        };
        let trimmed = answer.trim();
        if trimmed.eq_ignore_ascii_case("q") {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        }
        let chosen = if trimmed.is_empty() {
            Some(default)
        } else {
            parse_preset_token(trimmed)
        };
        if let Some(preset) = chosen {
            let label = match preset {
                AccessPreset::ViewOnly => "View only",
                AccessPreset::RestartOnly => "Restart only",
                AccessPreset::FullVmControl => "Full VM control",
                AccessPreset::Custom => "Custom",
            };
            println!("  -> {label}");
            return Ok(preset);
        }
        println!("Choose 1, 2, 3, 4, or q to cancel.");
    }
}

pub(super) fn parse_expiry_at(
    input: &str,
    now: time::OffsetDateTime,
) -> Result<Option<String>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("never")
        || trimmed.eq_ignore_ascii_case("standing")
    {
        return Ok(None);
    }
    let parsed = if let Some((number, suffix)) =
        trimmed.split_at_checked(trimmed.len().saturating_sub(1))
    {
        let unit = match suffix.to_ascii_lowercase().as_str() {
            "m" => Some(60i64),
            "h" => Some(3600),
            "d" => Some(86400),
            "w" => Some(7 * 86400),
            _ => None,
        };
        number
            .parse::<i64>()
            .ok()
            .filter(|n| *n > 0)
            .zip(unit)
            .and_then(|(n, u)| n.checked_mul(u))
            .and_then(|seconds| now.checked_add(time::Duration::seconds(seconds)))
            .or_else(|| {
                time::OffsetDateTime::parse(trimmed, &time::format_description::well_known::Rfc3339)
                    .ok()
            })
    } else {
        None
    };

    if let Some(expiry) = parsed.filter(|expiry| *expiry > now) {
        let formatted = expiry
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| "Could not format expiry timestamp.".to_owned())?;
        Ok(Some(formatted))
    } else {
        Err(
            "Enter never, a positive duration (e.g. 30m, 2h, 7d), or a future RFC 3339 timestamp."
                .into(),
        )
    }
}

pub(super) fn parse_expiry(input: &str) -> Result<Option<String>, String> {
    parse_expiry_at(input, time::OffsetDateTime::now_utc())
}

pub(super) fn prompt_expiry(label: &str, current: Option<&str>) -> Result<Value, Error> {
    let default = current.unwrap_or("never");
    loop {
        let prompt = format!("{label} (e.g. 2h, 7d, RFC 3339, or never) [{default}]: ");
        let Some(answer) = safeyolo_proxy::terminal_input::prompt(&prompt)? else {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        };
        let trimmed = answer.trim();
        if trimmed.eq_ignore_ascii_case("q") {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        }
        let effective = if trimmed.is_empty() { default } else { trimmed };
        match parse_expiry(effective) {
            Ok(None) => {
                println!("  -> never (until revoked)");
                return Ok(Value::Null);
            }
            Ok(Some(ts)) => {
                println!("  -> {ts}");
                return Ok(Value::String(ts));
            }
            Err(msg) => println!("{msg}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_input_accepts_numbers_names_all_remote_and_defaults() {
        let names: Vec<String> = ["agy", "codey", "dron", "laya"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            parse_agent_input("2", &names, false, true, false, &[]).unwrap(),
            ParsedAgentInput::Indices(vec![1])
        );
        assert_eq!(
            parse_agent_input("codey", &names, false, true, false, &[]).unwrap(),
            ParsedAgentInput::Indices(vec![1])
        );
        assert_eq!(
            parse_agent_input("r", &names, false, true, false, &[]).unwrap(),
            ParsedAgentInput::Remote
        );
        assert_eq!(
            parse_agent_input("1, 3 laya", &names, true, false, false, &[]).unwrap(),
            ParsedAgentInput::Indices(vec![0, 2, 3])
        );
        assert_eq!(
            parse_agent_input("all", &names, true, false, false, &[]).unwrap(),
            ParsedAgentInput::Indices(vec![0, 1, 2, 3])
        );
        assert_eq!(
            parse_agent_input("", &names, true, false, false, &["dron".into()]).unwrap(),
            ParsedAgentInput::Indices(vec![2])
        );
        assert!(parse_agent_input("1,2", &names, false, false, false, &[]).is_err());
        assert!(parse_agent_input("99", &names, false, false, false, &[]).is_err());
    }

    #[test]
    fn flag_selection_accepts_numbers_names_all_none_and_deduplicates() {
        let all = parse_flag_selection("all", &LIFECYCLE_OPTIONS, &[])
            .unwrap()
            .unwrap();
        assert_eq!(all.len(), 5);
        assert_eq!(
            parse_flag_selection("1, 4, start_sandbox", &LIFECYCLE_OPTIONS, &[])
                .unwrap()
                .unwrap(),
            vec!["start_sandbox".to_owned(), "stop_sandbox".to_owned()]
        );
        assert_eq!(
            parse_flag_selection("none", &LIFECYCLE_OPTIONS, &["stop_sandbox".into()])
                .unwrap()
                .unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_flag_selection("", &LIFECYCLE_OPTIONS, &["stop_sandbox".into()])
                .unwrap()
                .unwrap(),
            vec!["stop_sandbox".to_owned()]
        );
        assert!(parse_flag_selection("bogus", &LIFECYCLE_OPTIONS, &[]).is_err());
    }

    #[test]
    fn expiry_parser_handles_never_standing_durations_and_timestamps() {
        let now = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        assert_eq!(parse_expiry_at("never", now).unwrap(), None);
        assert_eq!(parse_expiry_at("standing", now).unwrap(), None);
        assert_eq!(parse_expiry_at("", now).unwrap(), None);
        let two_hours = parse_expiry_at("2h", now).unwrap().unwrap();
        assert!(two_hours.ends_with('Z'));
        let seven_days = parse_expiry_at("7d", now).unwrap().unwrap();
        assert!(seven_days.ends_with('Z'));
        assert!(parse_expiry_at("2020-01-01T00:00:00Z", now).is_err());
        assert!(parse_expiry_at("0h", now).is_err());
        assert!(parse_expiry_at("-5m", now).is_err());
    }

    #[test]
    fn two_column_grid_stays_within_80_columns() {
        let names: Vec<String> = [
            "agy", "codey", "dag-lab", "dron", "ffg", "iwa", "laya", "qwen",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let grid = format_two_column_grid(&names, 0);
        assert_eq!(grid.len(), 4);
        assert!(grid.iter().all(|line| line.chars().count() <= 80));
        assert!(grid[0].contains("1  agy") && grid[0].contains("5  ffg"));
    }

    #[test]
    fn empty_agent_list_rejects_all_and_factory_directions_infers_custom_preset() {
        assert!(parse_agent_input("all", &[], true, true, false, &[]).is_err());
        assert_eq!(
            infer_preset(false, &[], &[], &[], false),
            AccessPreset::ViewOnly
        );
        assert_eq!(
            infer_preset(false, &[], &[], &[], true),
            AccessPreset::Custom
        );
    }
}
