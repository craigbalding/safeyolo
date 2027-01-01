//! Inline approval review over the existing canonical snapshot and resolver.
use super::*;
use crate::coord_operator::signals::{WatchUpdate, approval_snapshot, follow};
use rustyline::{DefaultEditor, ExternalPrinter, error::ReadlineError};
use safeyolo_proxy::{
    calendar_time::{
        CalendarPreset, ParsedTime, PresetKind, WorkHours, format_local_echo, format_rfc3339_utc,
        local_now, parse_duration_seconds, parse_natural_time, presets_for,
    },
    decision_record::{
        DecisionEvidence, DecisionRecord, DecisionStatus, DecisionSubject, MODEL_VERSION,
        PrincipalRef,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    io::Write as _,
    sync::{Arc, Mutex},
};
use time::OffsetDateTime;

mod expiry;

#[derive(Clone)]
struct PresentedApproval {
    number: usize,
    view: Value,
    presented_at: OffsetDateTime,
}

#[derive(Default)]
struct PendingRequests {
    agent: Option<String>,
    numbered: BTreeMap<usize, Value>,
    next_number: usize,
    deferred: BTreeSet<usize>,
    current: bool,
    // Freeze the displayed request and preset clock while its input is being read.
    // Subscriber updates may update inventory, but never the meaning of an entered key.
    presented: Option<PresentedApproval>,
    listed: bool,
    waiting_count: usize,
}

fn message(state: &str, fields: &[(&str, &str)]) -> String {
    safeyolo_proxy::cli_spec::template("watch", state, fields)
}

#[derive(Clone, Debug)]
enum ApprovalMode {
    RiskyRoute {
        presets: Vec<CalendarPreset>,
        active_work: Vec<safeyolo_proxy::coord_rooms::work::ActiveWorkItem>,
    },
    TimedOrAlways {
        presets: Vec<CalendarPreset>,
        base_option: Option<String>,
        credentials: Vec<String>,
        active_work: Vec<safeyolo_proxy::coord_rooms::work::ActiveWorkItem>,
        has_bind_only: bool,
    },
    Fixed {
        option_id: Option<String>,
        label: String,
    },
    ReadOnly,
}

fn active_work_items(view: &Value) -> Vec<safeyolo_proxy::coord_rooms::work::ActiveWorkItem> {
    view.get("active_work")
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .unwrap_or_default()
}

fn available_options(view: &Value) -> Vec<&Value> {
    view["options"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|option| option["status"] == "available")
        .collect()
}

fn approval_mode(view: &Value, now_local: OffsetDateTime) -> ApprovalMode {
    let record_status = extract_decision_record(view).status;
    if !matches!(
        record_status,
        DecisionStatus::Pending | DecisionStatus::Challenged
    ) {
        return ApprovalMode::ReadOnly;
    }
    let kind = view["action"]["kind"].as_str().unwrap_or("");
    let available = available_options(view);
    let active_work = active_work_items(view);

    if kind == "gateway_route" {
        let has_once = available.iter().any(|opt| opt["id"] == "once");
        let has_remembered = available.iter().any(|opt| opt["id"] == "remembered");
        if has_once && has_remembered {
            return ApprovalMode::RiskyRoute {
                presets: presets_for(now_local, true, WorkHours::default()),
                active_work,
            };
        }
        if has_remembered {
            return ApprovalMode::TimedOrAlways {
                presets: presets_for(now_local, false, WorkHours::default()),
                base_option: Some("remembered".into()),
                credentials: Vec::new(),
                active_work,
                has_bind_only: false,
            };
        }
        if has_once {
            return ApprovalMode::Fixed {
                option_id: Some("once".into()),
                label: "Once".into(),
            };
        }
    }

    if matches!(
        kind,
        "network_allow" | "credential_allow" | "contract_binding" | "service_authorize"
    ) {
        let has_bind_only =
            kind == "contract_binding" && available.iter().any(|opt| opt["id"] == "bind_only");
        let credentials: Vec<String> = available
            .iter()
            .filter_map(|opt| opt["id"].as_str())
            .filter(|id| id.starts_with("credential:") || id.starts_with("bind_credential:"))
            .map(str::to_owned)
            .collect();
        let base_option = if !credentials.is_empty() {
            (credentials.len() == 1).then(|| credentials[0].clone())
        } else {
            available
                .iter()
                .filter_map(|opt| opt["id"].as_str())
                .find(|id| !matches!(*id, "run" | "delegated_once" | "bind_only"))
                .map(str::to_owned)
        };
        if base_option.is_some() || !credentials.is_empty() {
            return ApprovalMode::TimedOrAlways {
                presets: presets_for(now_local, false, WorkHours::default()),
                base_option,
                credentials,
                active_work,
                has_bind_only,
            };
        }
    }

    // Fixed-lifetime approvals (host_operation, operator_action, diagnostic_disclosure,
    // coord_access, coord_collaboration, signal_response, policy_change, policy_snapshot).
    let option_id = available
        .iter()
        .filter_map(|opt| opt["id"].as_str())
        .find(|id| !matches!(*id, "run" | "delegated_once"))
        .or_else(|| available.first().and_then(|opt| opt["id"].as_str()))
        .map(str::to_owned);
    let label = match view["action"]["parameters"]["ttl_seconds"].as_u64() {
        Some(secs) if secs >= 3600 && secs % 3600 == 0 => format!("Approve ({}h)", secs / 3600),
        Some(secs) if secs >= 60 && secs % 60 == 0 => format!("Approve ({}m)", secs / 60),
        _ => "Approve".into(),
    };
    ApprovalMode::Fixed { option_id, label }
}

pub(super) fn extract_decision_record(view: &Value) -> DecisionRecord {
    if let Some(record_val) = view.get("decision_record")
        && let Ok(record) = serde_json::from_value::<DecisionRecord>(record_val.clone())
    {
        return record;
    }
    // Fallback for synthetic views without a server-projected decision_record.
    let agent = view["agent"].as_str().unwrap_or("agent");
    let target = view["approval"]["target"].as_str().unwrap_or("target");
    let effect = view["effect"]
        .as_str()
        .or_else(|| view["summary"].as_str())
        .unwrap_or("Approve requested access");
    let status = match view["status"].as_str().unwrap_or("pending") {
        "pending" => DecisionStatus::Pending,
        "challenged" => DecisionStatus::Challenged,
        "approved" => DecisionStatus::Approved,
        "rejected" => DecisionStatus::Rejected,
        "expired" => DecisionStatus::Expired {
            ended_at: view["expires_at"]
                .as_str()
                .unwrap_or("unknown time")
                .to_owned(),
        },
        "superseded" => DecisionStatus::Superseded,
        other => DecisionStatus::Stale {
            reason: other.replace('_', " "),
        },
    };
    DecisionRecord {
        decision_id: view["approval_id"].as_str().unwrap_or("approval").into(),
        model_version: MODEL_VERSION.into(),
        evaluated_at_rfc3339: String::new(),
        status,
        title: view["action"]["kind"]
            .as_str()
            .unwrap_or("Access request")
            .replace('_', " "),
        subject: DecisionSubject::SingleGrant {
            actor: PrincipalRef::local(
                agent,
                view["action"]["agent_id"].as_str().unwrap_or(""),
                "",
            ),
            target_label: target.to_owned(),
            target_principal: None,
            credential: None,
            duration: String::new(),
        },
        allows: vec![effect.to_owned()],
        replaces: None,
        consequences: Vec::new(),
        conflicts: Vec::new(),
        gaps: Vec::new(),
        analysis_complete: true,
        options: Vec::new(),
        untrusted_context: None,
        acknowledgment: Value::Null,
        evidence: DecisionEvidence {
            before_summary: "Not currently granted".into(),
            after_summary: effect.to_owned(),
            ..DecisionEvidence::default()
        },
    }
}

/// Render a read-only Tier-1 `DecisionRecord` card (used by `approvals show`).
pub(super) fn render_readonly_card(view: &Value) -> String {
    let mut record = extract_decision_record(view);
    record.options.clear();
    safeyolo_proxy::operator_output::render_decision_tier1(&record)
}

fn work_action_label(
    active_work: &[safeyolo_proxy::coord_rooms::work::ActiveWorkItem],
) -> Option<String> {
    match active_work {
        [] => None,
        [single] => Some(format!("[w] For work {}", safe(&single.short_label))),
        many => Some(format!("[w] For work... ({} active)", many.len())),
    }
}

fn render_interactive_card(
    view: &Value,
    number: Option<usize>,
    now_local: OffsetDateTime,
) -> String {
    let mut record = extract_decision_record(view);
    if let Some(num) = number {
        record.title = format!("Approval #{num} — {}", record.title);
    }
    record.options.clear();
    let mut output = safeyolo_proxy::operator_output::render_decision_tier1(&record);

    let mode = approval_mode(view, now_local);
    output.push('\n');
    match &mode {
        ApprovalMode::RiskyRoute {
            presets,
            active_work,
        } => {
            let line1 = presets
                .iter()
                .map(|p| format!("[{}] {}", p.key, p.label))
                .collect::<Vec<_>>()
                .join("   ");
            writeln!(output, "  {line1}").unwrap();
            if let Some(work_label) = work_action_label(active_work) {
                writeln!(output, "  {work_label}   [t] Other...").unwrap();
                writeln!(output, "  [r] Reject   [d] Details   [l] Later   [q] Quit").unwrap();
            } else {
                writeln!(
                    output,
                    "  [t] Other...   [r] Reject   [d] Details   [l] Later   [q] Quit"
                )
                .unwrap();
            }
        }
        ApprovalMode::TimedOrAlways {
            presets,
            active_work,
            has_bind_only,
            ..
        } => {
            let line1 = presets
                .iter()
                .map(|p| format!("[{}] {}", p.key, p.label))
                .collect::<Vec<_>>()
                .join("   ");
            writeln!(output, "  {line1}").unwrap();
            let mut extra = Vec::new();
            if let Some(work_label) = work_action_label(active_work) {
                extra.push(work_label);
            }
            if *has_bind_only {
                extra.push("[b] Bind only".into());
            }
            extra.push("[t] Other...".into());
            if extra.len() > 1 {
                writeln!(output, "  {}", extra.join("   ")).unwrap();
                writeln!(output, "  [r] Reject   [d] Details   [l] Later   [q] Quit").unwrap();
            } else {
                writeln!(
                    output,
                    "  [t] Other...   [r] Reject   [d] Details   [l] Later   [q] Quit"
                )
                .unwrap();
            }
        }
        ApprovalMode::Fixed { label, .. } => {
            writeln!(
                output,
                "  [a] {label}   [r] Reject   [d] Details   [l] Later   [q] Quit"
            )
            .unwrap();
        }
        ApprovalMode::ReadOnly => {
            writeln!(output, "  [d] Details   [l] Later   [q] Quit").unwrap();
        }
    }
    output.push_str(&message("choice_prompt", &[]));
    output
}

fn queue_item_label(view: &Value) -> String {
    let record = extract_decision_record(view);
    match &record.subject {
        DecisionSubject::SingleGrant { target_label, .. } => {
            format!("{} -> {}", safe(&record.title), safe(target_label))
        }
        DecisionSubject::MultiParticipant { room, .. } => {
            format!("{} -> {}", safe(&record.title), safe(room))
        }
        DecisionSubject::DiagnosticDisclosure { .. } => safe(&record.title),
        DecisionSubject::PolicyDiff { .. } => safe(&record.title),
    }
}

fn invalid_message(mode: &ApprovalMode) -> String {
    let choices = match mode {
        ApprovalMode::RiskyRoute { active_work, .. } => {
            if active_work.is_empty() {
                "1, 2, 3, a, t (or a duration like 2h/1d), r, d, l or q"
            } else {
                "1, 2, 3, a, w, t (or a duration like 2h/1d), r, d, l or q"
            }
        }
        ApprovalMode::TimedOrAlways {
            active_work,
            has_bind_only,
            ..
        } => match (!active_work.is_empty(), *has_bind_only) {
            (false, false) => "1, 2, 3, a, t (or a duration like 2h/1d), r, d, l or q",
            (true, false) => "1, 2, 3, a, w, t (or a duration like 2h/1d), r, d, l or q",
            (false, true) => "1, 2, 3, a, b, t (or a duration like 2h/1d), r, d, l or q",
            (true, true) => "1, 2, 3, a, w, b, t (or a duration like 2h/1d), r, d, l or q",
        },
        ApprovalMode::Fixed { .. } => "a, r, d, l or q",
        ApprovalMode::ReadOnly => "d, l or q",
    };
    message("invalid", &[("choices", choices)])
}

fn needs_policy_hydration(view: &Value) -> Option<String> {
    if view["action"]["kind"] == "policy_change" && view.get("assessment").is_none() {
        view["approval_id"].as_str().map(str::to_owned)
    } else {
        None
    }
}

impl PendingRequests {
    fn replace(&mut self, mut current: BTreeMap<String, Value>, fresh: bool) {
        if let Some(agent) = &self.agent {
            current.retain(|_, view| view["agent"] == *agent);
        }
        let presented_number = self.presented.as_ref().map(|p| p.number);
        self.numbered.retain(|number, previous| {
            if let Some(mut value) = current.remove(text(&previous["approval_id"])) {
                if value["action"]["kind"] == "policy_change"
                    && value.get("assessment").is_none()
                    && previous.get("assessment").is_some()
                    && value["authority_digest"] == previous["authority_digest"]
                {
                    if previous["status"] != "pending" {
                        // Never resurrect a hydrated stale/resolved policy_change back to pending.
                        return true;
                    }
                    if presented_number == Some(*number) {
                        value["assessment"] = previous["assessment"].clone();
                        if let Some(record) = previous.get("decision_record") {
                            value["decision_record"] = record.clone();
                        }
                        if let Some(state) = previous.get("observed_policy_state") {
                            value["observed_policy_state"] = state.clone();
                        }
                    }
                }
                *previous = value;
                true
            } else {
                self.deferred.remove(number);
                false
            }
        });
        for value in current.into_values() {
            self.next_number += 1;
            self.numbered.insert(self.next_number, value);
        }
        self.current = fresh;
    }

    fn single_unhydrated_policy_change(&self) -> Option<(usize, String)> {
        if self.presented.is_some() || self.listed || !self.current {
            return None;
        }
        let ready = self
            .numbered
            .iter()
            .filter(|(number, view)| !self.deferred.contains(number) && view["status"] == "pending")
            .collect::<Vec<_>>();
        if let [(number, view)] = ready.as_slice() {
            needs_policy_hydration(view).map(|id| (**number, id))
        } else {
            None
        }
    }

    fn draw(&mut self) -> String {
        let ready = self
            .numbered
            .iter()
            .filter(|(number, view)| !self.deferred.contains(number) && view["status"] == "pending")
            .collect::<Vec<_>>();
        if self.presented.is_some() || self.listed {
            let count =
                ready
                    .len()
                    .saturating_sub(usize::from(self.presented.as_ref().is_some_and(
                        |selected| ready.iter().any(|(number, _)| **number == selected.number),
                    )));
            if count > self.waiting_count {
                let additional = count - self.waiting_count;
                self.waiting_count = count;
                return format!(
                    "{}\n",
                    message("new_arrival", &[("count", &additional.to_string())])
                );
            }
            return String::new();
        }
        if !self.current {
            return String::new();
        }
        self.waiting_count = ready.len().saturating_sub(usize::from(ready.len() == 1));
        if let [(number, view)] = ready.as_slice() {
            let presented_at = local_now();
            self.presented = Some(PresentedApproval {
                number: **number,
                view: (*view).clone(),
                presented_at,
            });
            return render_interactive_card(view, Some(**number), presented_at);
        }
        if ready.len() > 1 {
            self.listed = true;
            let mut output = format!("{}\n", message("list", &[]));
            let width = self
                .numbered
                .values()
                .map(|view| text(&view["agent"]).chars().count())
                .max()
                .unwrap_or(0);
            for (number, view) in ready {
                let agent = safe(text(&view["agent"]));
                writeln!(
                    output,
                    "  {number}  {agent:<width$}  {}",
                    queue_item_label(view)
                )
                .unwrap();
            }
            output.push_str(&message("review_prompt", &[]));
            return output;
        }
        String::new()
    }
}

fn line(editor: &mut DefaultEditor, prompt: &str) -> Result<Option<String>, Error> {
    match editor.readline(prompt) {
        Ok(answer) => Ok(Some(answer.trim().to_ascii_lowercase())),
        Err(ReadlineError::Eof) => Ok(None),
        Err(ReadlineError::Interrupted) => {
            Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into())
        }
        Err(error) => Err(error.into()),
    }
}

fn pick_credential(
    credentials: &[String],
    editor: &mut DefaultEditor,
) -> Result<Option<String>, Error> {
    println!("Select credential to bind:");
    fn strip_cred(opt: &str) -> &str {
        opt.strip_prefix("credential:")
            .or_else(|| opt.strip_prefix("bind_credential:"))
            .unwrap_or(opt)
    }
    for (idx, opt) in credentials.iter().enumerate() {
        let name = strip_cred(opt);
        println!("  {}  {}", idx + 1, safe(name));
    }
    loop {
        let Some(answer) = line(editor, "Credential [number, or Enter to cancel]: ")? else {
            return Ok(None);
        };
        if answer.is_empty() || answer == "q" {
            return Ok(None);
        }
        if let Ok(index) = answer.parse::<usize>()
            && let Some(selected) = index.checked_sub(1).and_then(|i| credentials.get(i))
        {
            return Ok(Some(selected.clone()));
        }
        if let Some(selected) = credentials
            .iter()
            .find(|c| strip_cred(c).eq_ignore_ascii_case(&answer))
        {
            return Ok(Some(selected.clone()));
        }
        println!("Enter a displayed credential number or name, or press Enter to cancel.");
    }
}

fn prompt_custom_expiry(
    editor: &mut DefaultEditor,
    initial_input: Option<&str>,
) -> Result<Option<ParsedTime>, Error> {
    let now_local = local_now();
    let input = match initial_input {
        Some(raw) => raw.to_owned(),
        None => {
            let Some(ans) = line(
                editor,
                "Allow until (e.g. 30m, 2h, 3d, eod, fri 5pm, sunday night, mon 9am, or never): ",
            )?
            else {
                return Ok(None);
            };
            if ans.is_empty() || ans == "q" {
                return Ok(None);
            }
            ans
        }
    };
    let parsed = match parse_natural_time(&input, now_local, WorkHours::default()) {
        Ok(parsed) => parsed,
        Err(err) => {
            println!("{err}");
            return Ok(None);
        }
    };
    let confirm_prompt = match parsed {
        ParsedTime::Never => "Allow permanently (until revoked)? [Y/n]: ".to_owned(),
        ParsedTime::At(target) => format!(
            "Allow until {}? [Y/n]: ",
            format_local_echo(target, now_local)
        ),
    };
    let confirm = line(editor, &confirm_prompt)?;
    if matches!(confirm.as_deref(), Some("" | "y" | "yes")) {
        Ok(Some(parsed))
    } else {
        Ok(None)
    }
}

fn details(
    config: &Path,
    _number: usize,
    view: &Value,
    editor: &mut DefaultEditor,
    handle: &tokio::runtime::Handle,
) -> Result<(), Error> {
    let id = view["approval_id"]
        .as_str()
        .ok_or("approval identity unavailable")?;
    let record = extract_decision_record(view);
    print!(
        "{}",
        safeyolo_proxy::operator_output::render_decision_tier2(&record)
    );
    let toml_diff = if view["action"]["kind"] == "policy_change" {
        safeyolo_proxy::decision_assessment::render_redacted_toml_diff(&view["assessment"])
    } else {
        None
    };
    if let Some(count) = view["request_history"]["equivalent_request_count"].as_u64()
        && count > 1
    {
        println!("  Equivalent requests: {count}");
    }

    let context = handle
        .block_on(approval_context(config, id, None, false))
        .ok();
    let usable = context.as_ref().is_some_and(|value| {
        value["context"]["status"] == "answered"
            || value["context"]["delivery"]
                .as_str()
                .is_some_and(|delivery| delivery != "unavailable")
    });
    match (toml_diff.is_some(), usable) {
        (true, true) => {
            println!("  [t] Redacted TOML diff   [c] Ask the agent for context   [b] Back");
        }
        (true, false) => println!("  [t] Redacted TOML diff   [b] Back"),
        (false, true) => println!("  [c] Ask the agent for context   [b] Back"),
        (false, false) => println!("{}", message("details_choices", &[])),
    }
    loop {
        match line(editor, &message("details_prompt", &[]))?.as_deref() {
            None | Some("" | "b") => return Ok(()),
            Some("t") if toml_diff.is_some() => {
                if let Some(diff) = &toml_diff {
                    println!("\n{diff}");
                }
            }
            Some("c") if usable => match handle.block_on(approval_context(
                config,
                id,
                None,
                context
                    .as_ref()
                    .is_none_or(|value| value["context"]["status"] == "none"),
            )) {
                Ok(value) if value["context"]["status"] == "answered" => show_context(&value)?,
                Ok(_) => println!("{}", message("context_requested", &[])),
                Err(_) => println!("{}", message("context_unavailable", &[])),
            },
            _ => {
                let mut opts = vec!["b"];
                if toml_diff.is_some() {
                    opts.push("t");
                }
                if usable {
                    opts.push("c");
                }
                println!("Choose {}.", opts.join(" or "));
            }
        }
    }
}

fn pick_work_item(
    items: &[safeyolo_proxy::coord_rooms::work::ActiveWorkItem],
    editor: &mut DefaultEditor,
) -> Result<Option<String>, Error> {
    if let [single] = items {
        return Ok(Some(single.work_id.clone()));
    }
    println!("Select active Coord work item:");
    for (idx, item) in items.iter().enumerate() {
        println!(
            "  {}  {} ({})  {}",
            idx + 1,
            safe(&item.short_label),
            safe(&item.state),
            safe(&item.title)
        );
    }
    loop {
        let Some(answer) = line(editor, "Work item [number, or Enter to cancel]: ")? else {
            return Ok(None);
        };
        if answer.is_empty() || answer == "q" {
            return Ok(None);
        }
        if let Ok(index) = answer.parse::<usize>()
            && let Some(selected) = index.checked_sub(1).and_then(|i| items.get(i))
        {
            return Ok(Some(selected.work_id.clone()));
        }
        if let Some(selected) = items.iter().find(|item| {
            item.work_id.eq_ignore_ascii_case(&answer)
                || item.short_label.eq_ignore_ascii_case(&answer)
                || item
                    .short_label
                    .trim_start_matches('#')
                    .eq_ignore_ascii_case(&answer)
        }) {
            return Ok(Some(selected.work_id.clone()));
        }
        println!("Enter a displayed work item number or ID, or press Enter to cancel.");
    }
}

struct PlannedDecision {
    decision: &'static str,
    option: Option<String>,
    expires_at: Option<String>,
    work_id: Option<String>,
}

fn resolve_preset_decision(
    mode: &ApprovalMode,
    preset: &CalendarPreset,
    editor: &mut DefaultEditor,
) -> Result<Option<PlannedDecision>, Error> {
    match mode {
        ApprovalMode::RiskyRoute { .. } => match preset.kind {
            PresetKind::Once => Ok(Some(PlannedDecision {
                decision: "approve",
                option: Some("once".into()),
                expires_at: None,
                work_id: None,
            })),
            PresetKind::Until(target) => Ok(Some(PlannedDecision {
                decision: "approve",
                option: Some("remembered".into()),
                expires_at: Some(format_rfc3339_utc(target).map_err(|e| -> Error { e.into() })?),
                work_id: None,
            })),
            PresetKind::Always => Ok(Some(PlannedDecision {
                decision: "approve",
                option: Some("remembered".into()),
                expires_at: Some("never".into()),
                work_id: None,
            })),
        },
        ApprovalMode::TimedOrAlways {
            base_option,
            credentials,
            ..
        } => {
            let option = if let Some(opt) = base_option {
                Some(opt.clone())
            } else if credentials.len() > 1 {
                match pick_credential(credentials, editor)? {
                    Some(chosen) => Some(chosen),
                    None => return Ok(None),
                }
            } else {
                None
            };
            let expires_at = match preset.kind {
                PresetKind::Until(target) => {
                    Some(format_rfc3339_utc(target).map_err(|e| -> Error { e.into() })?)
                }
                PresetKind::Always => Some("never".into()),
                PresetKind::Once => None,
            };
            Ok(Some(PlannedDecision {
                decision: "approve",
                option,
                expires_at,
                work_id: None,
            }))
        }
        ApprovalMode::Fixed { option_id, .. } => Ok(Some(PlannedDecision {
            decision: "approve",
            option: option_id.clone(),
            expires_at: None,
            work_id: None,
        })),
        ApprovalMode::ReadOnly => Ok(None),
    }
}

fn resolve_work_decision(
    mode: &ApprovalMode,
    editor: &mut DefaultEditor,
) -> Result<Option<PlannedDecision>, Error> {
    match mode {
        ApprovalMode::RiskyRoute { active_work, .. } if !active_work.is_empty() => {
            let Some(work_id) = pick_work_item(active_work, editor)? else {
                return Ok(None);
            };
            Ok(Some(PlannedDecision {
                decision: "approve",
                option: Some("remembered".into()),
                expires_at: None,
                work_id: Some(work_id),
            }))
        }
        ApprovalMode::TimedOrAlways {
            base_option,
            credentials,
            active_work,
            ..
        } if !active_work.is_empty() => {
            let Some(work_id) = pick_work_item(active_work, editor)? else {
                return Ok(None);
            };
            let option = if let Some(opt) = base_option {
                Some(opt.clone())
            } else if credentials.len() > 1 {
                match pick_credential(credentials, editor)? {
                    Some(chosen) => Some(chosen),
                    None => return Ok(None),
                }
            } else {
                None
            };
            Ok(Some(PlannedDecision {
                decision: "approve",
                option,
                expires_at: None,
                work_id: Some(work_id),
            }))
        }
        _ => Ok(None),
    }
}

fn resolve_custom_decision(
    mode: &ApprovalMode,
    parsed: ParsedTime,
    editor: &mut DefaultEditor,
) -> Result<Option<PlannedDecision>, Error> {
    let expires_at = match parsed {
        ParsedTime::Never => Some("never".into()),
        ParsedTime::At(target) => {
            Some(format_rfc3339_utc(target).map_err(|e| -> Error { e.into() })?)
        }
    };
    match mode {
        ApprovalMode::RiskyRoute { .. } => Ok(Some(PlannedDecision {
            decision: "approve",
            option: Some("remembered".into()),
            expires_at,
            work_id: None,
        })),
        ApprovalMode::TimedOrAlways {
            base_option,
            credentials,
            ..
        } => {
            let option = if let Some(opt) = base_option {
                Some(opt.clone())
            } else if credentials.len() > 1 {
                match pick_credential(credentials, editor)? {
                    Some(chosen) => Some(chosen),
                    None => return Ok(None),
                }
            } else {
                None
            };
            Ok(Some(PlannedDecision {
                decision: "approve",
                option,
                expires_at,
                work_id: None,
            }))
        }
        ApprovalMode::Fixed { .. } | ApprovalMode::ReadOnly => Ok(None),
    }
}

fn review(
    config: &Path,
    presented: &PresentedApproval,
    first: Option<String>,
    editor: &mut DefaultEditor,
    handle: &tokio::runtime::Handle,
    requests: &Mutex<PendingRequests>,
) -> Result<bool, Error> {
    let number = presented.number;
    let id = presented.view["approval_id"]
        .as_str()
        .ok_or("approval identity unavailable")?;
    let mut view = presented.view.clone();
    let mut mode = approval_mode(&view, presented.presented_at);
    let mut first = first;
    let mut uncertain = false;
    let mut needs_review = false;
    loop {
        let answer = match first.take() {
            Some(answer) => Some(answer),
            None => line(editor, "")?,
        };
        let Some(answer) = answer else {
            return Ok(false);
        };
        if answer == "q" {
            return Ok(false);
        }
        if answer.is_empty() || answer == "l" {
            requests
                .lock()
                .map_err(|_| "pending view unavailable")?
                .deferred
                .insert(number);
            println!("{}", message("deferred", &[]));
            return Ok(true);
        }
        if uncertain || needs_review {
            if answer == "r" {
                match handle.block_on(approval(config, id, None)) {
                    Ok(current)
                        if matches!(current["status"].as_str(), Some("approved" | "rejected")) =>
                    {
                        return Ok(true);
                    }
                    Ok(current) if current["status"] == "pending" => {
                        if uncertain {
                            println!("{}", message("not_applied", &[]));
                        }
                        uncertain = false;
                        needs_review = false;
                        view = current;
                        let now_local = local_now();
                        mode = approval_mode(&view, now_local);
                        print!(
                            "{}",
                            render_interactive_card(&view, Some(number), now_local)
                        );
                        std::io::stdout().flush()?;
                        continue;
                    }
                    _ => println!(
                        "{}",
                        message(
                            if uncertain {
                                "still_unknown"
                            } else {
                                "current_unavailable"
                            },
                            &[]
                        )
                    ),
                }
            } else {
                println!("{}", message("recovery_invalid", &[]));
            }
            print!("{}", message("choice_prompt", &[]));
            std::io::stdout().flush()?;
            continue;
        }

        if answer == "d" {
            details(config, number, &view, editor, handle)?;
            let now_local = local_now();
            mode = approval_mode(&view, now_local);
            print!(
                "{}",
                render_interactive_card(&view, Some(number), now_local)
            );
            std::io::stdout().flush()?;
            continue;
        }

        let planned: Option<PlannedDecision> =
            if answer == "r" && !matches!(mode, ApprovalMode::ReadOnly) {
                Some(PlannedDecision {
                    decision: "reject",
                    option: None,
                    expires_at: None,
                    work_id: None,
                })
            } else if answer == "b"
                && matches!(
                    &mode,
                    ApprovalMode::TimedOrAlways {
                        has_bind_only: true,
                        ..
                    }
                )
            {
                Some(PlannedDecision {
                    decision: "approve",
                    option: Some("bind_only".into()),
                    expires_at: None,
                    work_id: None,
                })
            } else if answer == "w"
                && match &mode {
                    ApprovalMode::RiskyRoute { active_work, .. }
                    | ApprovalMode::TimedOrAlways { active_work, .. } => !active_work.is_empty(),
                    ApprovalMode::Fixed { .. } | ApprovalMode::ReadOnly => false,
                }
            {
                match resolve_work_decision(&mode, editor)? {
                    Some(plan) => Some(plan),
                    None => {
                        print!("{}", message("choice_prompt", &[]));
                        std::io::stdout().flush()?;
                        continue;
                    }
                }
            } else if answer == "t"
                && matches!(
                    mode,
                    ApprovalMode::RiskyRoute { .. } | ApprovalMode::TimedOrAlways { .. }
                )
            {
                match prompt_custom_expiry(editor, None)?
                    .map(|parsed| resolve_custom_decision(&mode, parsed, editor))
                    .transpose()?
                    .flatten()
                {
                    Some(plan) => Some(plan),
                    None => {
                        print!("{}", message("choice_prompt", &[]));
                        std::io::stdout().flush()?;
                        continue;
                    }
                }
            } else if let Some(preset) = match &mode {
                ApprovalMode::RiskyRoute { presets, .. }
                | ApprovalMode::TimedOrAlways { presets, .. } => {
                    presets.iter().find(|p| p.key == answer).cloned()
                }
                ApprovalMode::Fixed { .. } | ApprovalMode::ReadOnly => None,
            } {
                match resolve_preset_decision(&mode, &preset, editor)? {
                    Some(plan) => Some(plan),
                    None => {
                        print!("{}", message("choice_prompt", &[]));
                        std::io::stdout().flush()?;
                        continue;
                    }
                }
            } else if answer == "a" && matches!(mode, ApprovalMode::Fixed { .. }) {
                let ApprovalMode::Fixed { option_id, .. } = &mode else {
                    unreachable!()
                };
                Some(PlannedDecision {
                    decision: "approve",
                    option: option_id.clone(),
                    expires_at: None,
                    work_id: None,
                })
            } else if matches!(
                mode,
                ApprovalMode::RiskyRoute { .. } | ApprovalMode::TimedOrAlways { .. }
            ) && parse_duration_seconds(&answer).is_some()
            {
                // Direct human duration shorthand (e.g. `30m`, `6h`, `1d`, `7d`) from #2258.
                match prompt_custom_expiry(editor, Some(&answer))?
                    .map(|parsed| resolve_custom_decision(&mode, parsed, editor))
                    .transpose()?
                    .flatten()
                {
                    Some(plan) => Some(plan),
                    None => {
                        print!("{}", message("choice_prompt", &[]));
                        std::io::stdout().flush()?;
                        continue;
                    }
                }
            } else {
                println!("{}", invalid_message(&mode));
                print!("{}", message("choice_prompt", &[]));
                std::io::stdout().flush()?;
                continue;
            };

        let Some(planned) = planned else {
            println!("{}", invalid_message(&mode));
            print!("{}", message("choice_prompt", &[]));
            std::io::stdout().flush()?;
            continue;
        };

        // Read current canonical content and effective option availability
        // before deciding. Subscriber inventory is not decision authority.
        let current = handle.block_on(approval(config, id, None));
        match current {
            Ok(current) if matches!(current["status"].as_str(), Some("approved" | "rejected")) => {
                println!(
                    "{}",
                    message("resolved", &[("number", &number.to_string())])
                );
                return Ok(true);
            }
            Ok(current)
                if current["status"] != "pending"
                    || !same_approval_review(&current, &view)
                    || current["options"] != view["options"]
                    || planned.work_id.as_deref().is_some_and(|wid| {
                        !active_work_items(&current)
                            .iter()
                            .any(|item| item.work_id == wid)
                    }) =>
            {
                needs_review = true;
                println!("{}", message("stale", &[("number", &number.to_string())]));
            }
            Err(_) => {
                needs_review = true;
                println!("{}", message("current_unavailable", &[]));
            }
            Ok(_) => match handle.block_on(resolve_preview_with_lifetime(
                config,
                &view,
                planned.decision,
                None,
                planned.option.as_deref(),
                planned.expires_at.as_deref(),
                planned.work_id.as_deref(),
            )) {
                Ok(outcome) if matches!(outcome["status"].as_str(), Some("stale" | "pending")) => {
                    needs_review = true;
                    println!("{}", message("stale", &[("number", &number.to_string())]));
                }
                Ok(outcome) => {
                    if outcome["result"]["applied"] == false
                        || outcome["result"]["status"] == "failed"
                    {
                        println!("{}", message("inactive", &[]));
                        show_review_fact("Recovery", &outcome["result"]["recovery"]);
                    } else if planned.decision == "reject" && outcome["status"] == "rejected" {
                        println!("{}", message("denied", &[]));
                    }
                    return Ok(true);
                }
                Err(error) if error.downcast_ref::<DecisionUnconfirmed>().is_some() => {
                    uncertain = true;
                    println!(
                        "{}\n{}",
                        message("unknown", &[]),
                        message("still_unknown", &[])
                    );
                }
                Err(_) => {
                    needs_review = true;
                    println!("{}", message("current_unavailable", &[]));
                }
            },
        }
        print!("{}", message("choice_prompt", &[]));
        std::io::stdout().flush()?;
    }
}

pub(crate) async fn run(config: &Path, _no_color: bool, once: bool) -> Result<(), Error> {
    run_scoped(config, None, once).await
}

pub(super) async fn run_scoped(
    config: &Path,
    agent: Option<String>,
    once: bool,
) -> Result<(), Error> {
    let snapshot = loop {
        match approval_snapshot(config).await {
            Ok(snapshot) => break Some(snapshot),
            Err(error) if !once => {
                eprintln!("{}", safe(&error.to_string()));
                break None;
            }
            Err(error) => {
                eprintln!(
                    "{}",
                    message(
                        "unavailable",
                        &[
                            (
                                "instance",
                                &safeyolo_proxy::operator_output::path(
                                    config.parent().unwrap_or(config)
                                )
                            ),
                            ("cause", &safe(&error.to_string()))
                        ]
                    )
                );
                if safeyolo_proxy::terminal_input::choice(
                    &message("unavailable_prompt", &[]),
                    &[
                        safeyolo_proxy::cli_spec::watch_key("refresh"),
                        safeyolo_proxy::cli_spec::watch_key("quit"),
                    ],
                    Some(safeyolo_proxy::cli_spec::watch_key("quit")),
                    "Choose r or q.",
                )?
                .as_deref()
                    != Some(safeyolo_proxy::cli_spec::watch_key("refresh"))
                {
                    return Ok(());
                }
            }
        }
    };
    let config = config.to_owned();
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        host_platform::with_config(config.clone(), || -> Result<(), Error> {
            let mut editor = DefaultEditor::new()?;
            let requests = Arc::new(Mutex::new(PendingRequests {
                agent,
                ..PendingRequests::default()
            }));
            if let Some(snapshot) = snapshot {
                let hydrate_target = {
                    let mut pending = requests.lock().map_err(|_| "pending view unavailable")?;
                    pending.replace(snapshot, true);
                    pending.single_unhydrated_policy_change()
                };
                if let Some((num, id)) = hydrate_target
                    && let Ok(full) = handle.block_on(approval(&config, &id, None))
                {
                    let mut pending = requests.lock().map_err(|_| "pending view unavailable")?;
                    if let Some(slot) = pending.numbered.get_mut(&num)
                        && slot["approval_id"] == full["approval_id"]
                    {
                        *slot = full;
                    }
                }
                let output = {
                    let mut pending = requests.lock().map_err(|_| "pending view unavailable")?;
                    pending.draw()
                };
                if output.is_empty() {
                    println!("{}", message(if once { "empty" } else { "idle" }, &[]));
                }
                print!("{output}");
                std::io::stdout().flush()?;
            }
            let expiry_notices = if !once {
                let printer = editor.create_external_printer()?;
                println!("Type expiry to see and extend expiring access.");
                Some(
                    handle.spawn(expiry::notify(
                        config.clone(),
                        requests
                            .lock()
                            .map_err(|_| "pending view unavailable")?
                            .agent
                            .clone(),
                        printer,
                    )),
                )
            } else {
                None
            };
            let (hydrator, receiver) = if !once {
                let (hydrate_tx, mut hydrate_rx) =
                    tokio::sync::mpsc::unbounded_channel::<(usize, String)>();
                let mut hydrate_printer = editor.create_external_printer()?;
                let hydrate_requests = requests.clone();
                let hydrate_source = config.clone();
                let hydrator = handle.spawn(async move {
                    while let Some((num, id)) = hydrate_rx.recv().await {
                        let fetched = approval(&hydrate_source, &id, None).await.ok();
                        let output = {
                            let Ok(mut pending) = hydrate_requests.lock() else {
                                break;
                            };
                            if let Some(full) = fetched
                                && let Some(slot) = pending.numbered.get_mut(&num)
                                && slot["approval_id"] == full["approval_id"]
                            {
                                *slot = full;
                            }
                            pending.draw()
                        };
                        if !output.is_empty() {
                            let _ = hydrate_printer.print(output);
                        }
                    }
                });
                let mut printer = editor.create_external_printer()?;
                let received = requests.clone();
                let source = config.clone();
                let receiver = handle.spawn(async move {
                    // Approval and stream recovery can follow the same fresh snapshot.
                    let mut empty_announced = false;
                    follow(&source, false, |update| {
                        let output = {
                            let mut pending =
                                received.lock().map_err(|_| "pending view unavailable")?;
                            match update {
                                WatchUpdate::Approvals { current, .. } => {
                                    pending.replace(current, true);
                                    if !pending.numbered.is_empty() {
                                        empty_announced = false;
                                    }
                                    if let Some(target) = pending.single_unhydrated_policy_change()
                                    {
                                        let _ = hydrate_tx.send(target);
                                        String::new()
                                    } else {
                                        pending.draw()
                                    }
                                }
                                WatchUpdate::Display(output) => output,
                                WatchUpdate::StreamUnavailable(notice) => {
                                    pending.current = false;
                                    // A short-lived reconnect can fail after a fresh
                                    // approval snapshot. Invalidate it on every failure,
                                    // but reset the announcement only for a new outage.
                                    if notice.is_some() {
                                        empty_announced = false;
                                    }
                                    notice
                                        .map(|notice| format!("{notice}\n"))
                                        .unwrap_or_default()
                                }
                                WatchUpdate::ApprovalsUnavailable(notice) => {
                                    pending.current = false;
                                    empty_announced = false;
                                    format!("{notice}\nPending requests are unknown.\n")
                                }
                                WatchUpdate::StreamRecovered(notice)
                                | WatchUpdate::ApprovalsRecovered(notice) => {
                                    let mut output = format!("{notice}\n");
                                    if pending.current
                                        && pending.numbered.is_empty()
                                        && !empty_announced
                                    {
                                        empty_announced = true;
                                        writeln!(output, "{}", message("empty", &[]))?;
                                    }
                                    output
                                }
                                WatchUpdate::Notice(notice) => format!("{notice}\n"),
                            }
                        };
                        if !output.is_empty() {
                            printer.print(output)?;
                        }
                        Ok(())
                    })
                    .await
                });
                (Some(hydrator), Some(receiver))
            } else {
                (None, None)
            };
            let result = (|| -> Result<(), Error> {
                loop {
                    if once {
                        let pending = requests.lock().map_err(|_| "pending view unavailable")?;
                        if pending.numbered.iter().all(|(number, view)| {
                            pending.deferred.contains(number) || view["status"] != "pending"
                        }) {
                            break;
                        }
                    }
                    let Some(answer) = line(&mut editor, "")? else {
                        break;
                    };
                    if !once && answer == "expiry" {
                        let agent = requests
                            .lock()
                            .map_err(|_| "pending view unavailable")?
                            .agent
                            .clone();
                        expiry::review(&config, agent.as_deref(), &mut editor, &handle)?;
                        continue;
                    }
                    let selected = {
                        let mut pending =
                            requests.lock().map_err(|_| "pending view unavailable")?;
                        if !pending.current && answer != "q" {
                            eprintln!(
                                "Pending requests are unknown. Wait for refresh or press q to leave."
                            );
                            continue;
                        }
                        if let Some(presented) = pending.presented.clone() {
                            Some((presented, Some(answer.clone())))
                        } else if answer == "l" || answer.is_empty() {
                            let numbers = pending.numbered.keys().copied().collect::<Vec<_>>();
                            pending.deferred.extend(numbers);
                            pending.listed = false;
                            println!("{}", message("deferred", &[]));
                            continue;
                        } else if answer == "q" {
                            None
                        } else if let Ok(number) = answer.parse::<usize>() {
                            if let Some(initial_view) = pending.numbered.get(&number).cloned() {
                                let hydrate_id = if initial_view["action"]["kind"]
                                    == "policy_change"
                                {
                                    initial_view["approval_id"].as_str().map(str::to_owned)
                                } else {
                                    None
                                };
                                drop(pending);
                                let view = if let Some(id) = hydrate_id
                                    && let Ok(full) = handle.block_on(approval(&config, &id, None))
                                {
                                    full
                                } else {
                                    initial_view
                                };
                                let mut pending =
                                    requests.lock().map_err(|_| "pending view unavailable")?;
                                let still_present = pending
                                    .numbered
                                    .get_mut(&number)
                                    .filter(|slot| slot["approval_id"] == view["approval_id"]);
                                let Some(slot) = still_present else {
                                    println!(
                                        "{}",
                                        message("resolved", &[("number", &number.to_string())])
                                    );
                                    continue;
                                };
                                *slot = view.clone();
                                if view["status"] != "pending" {
                                    let status_str =
                                        safe(view["status"].as_str().unwrap_or("unavailable"));
                                    println!(
                                        "Request #{number} is no longer pending ({status_str})."
                                    );
                                    continue;
                                }
                                let presented_at = local_now();
                                let presented = PresentedApproval {
                                    number,
                                    view,
                                    presented_at,
                                };
                                pending.presented = Some(presented.clone());
                                pending.waiting_count = pending.numbered.len().saturating_sub(1);
                                print!(
                                    "{}",
                                    render_interactive_card(
                                        &presented.view,
                                        Some(number),
                                        presented_at
                                    )
                                );
                                let _ = std::io::stdout().flush();
                                Some((presented, None))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };
                    if answer == "q" && selected.is_none() {
                        break;
                    }
                    if let Some((presented, first)) = selected {
                        if !review(
                            &config,
                            &presented,
                            first,
                            &mut editor,
                            &handle,
                            &requests,
                        )? {
                            break;
                        }
                        let snapshot = handle.block_on(approval_snapshot(&config))?;
                        let hydrate_target = {
                            let mut pending =
                                requests.lock().map_err(|_| "pending view unavailable")?;
                            pending.presented = None;
                            pending.listed = false;
                            pending.replace(snapshot, true);
                            pending.single_unhydrated_policy_change()
                        };
                        if let Some((num, id)) = hydrate_target
                            && let Ok(full) = handle.block_on(approval(&config, &id, None))
                        {
                            let mut pending =
                                requests.lock().map_err(|_| "pending view unavailable")?;
                            if let Some(slot) = pending.numbered.get_mut(&num)
                                && slot["approval_id"] == full["approval_id"]
                            {
                                *slot = full;
                            }
                        }
                        let output = {
                            let mut pending =
                                requests.lock().map_err(|_| "pending view unavailable")?;
                            pending.draw()
                        };
                        print!("{output}");
                    } else if once {
                        eprintln!("Choose a displayed request number, l or q.");
                    } else {
                        eprintln!("Choose a displayed request number, expiry, l or q.");
                    }
                    std::io::stdout().flush()?;
                    if once {
                        let pending = requests.lock().map_err(|_| "pending view unavailable")?;
                        if pending.numbered.iter().all(|(number, view)| {
                            pending.deferred.contains(number) || view["status"] != "pending"
                        }) {
                            break;
                        }
                    }
                }
                Ok(())
            })();
            if let Some(notices) = expiry_notices {
                notices.abort();
            }
            if let Some(hydrator) = hydrator {
                hydrator.abort();
            }
            if let Some(receiver) = receiver {
                receiver.abort();
                drop(editor);
                match handle.block_on(receiver) {
                    Ok(result) => result?,
                    Err(error) if error.is_cancelled() => {}
                    Err(error) => return Err(error.into()),
                }
            }
            result
        })
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::{Date, Month, Time, UtcOffset};

    fn monday_morning() -> OffsetDateTime {
        Date::from_calendar_date(2026, Month::December, 28)
            .unwrap()
            .with_time(Time::from_hms(8, 51, 0).unwrap())
            .assume_offset(UtcOffset::UTC)
    }

    #[test]
    fn gateway_route_leads_with_once_and_drops_run_and_duplicate_hotkeys() {
        let view = json!({
            "approval_id": "apr-1",
            "status": "pending",
            "agent": "dron",
            "approval": {"target": "github-git"},
            "action": {"kind": "gateway_route", "service": "github-git", "method": "POST", "path": "/owner/repo.git/git-receive-pack"},
            "options": [
                {"id": "once", "status": "available", "effect": "once"},
                {"id": "session", "status": "available", "effect": "session"},
                {"id": "remembered", "status": "available", "effect": "remembered"},
                {"id": "run", "status": "available", "effect": "run"}
            ]
        });
        let mode = approval_mode(&view, monday_morning());
        let ApprovalMode::RiskyRoute { presets, .. } = mode else {
            panic!("expected RiskyRoute mode");
        };
        let keys: Vec<&str> = presets.iter().map(|p| p.key).collect();
        assert_eq!(keys, vec!["1", "2", "3", "a"]);
        assert_eq!(presets[0].kind, PresetKind::Once);
        assert_eq!(presets[0].label, "Once");
        assert_eq!(presets[1].label, "1 hour (09:51)");
        assert_eq!(presets[2].label, "Today (18:00)");
        assert_eq!(presets[3].kind, PresetKind::Always);
    }

    #[test]
    fn network_and_credential_approvals_use_calendar_presets_without_run() {
        let view = json!({
            "approval_id": "apr-2",
            "status": "pending",
            "agent": "alice",
            "approval": {"target": "example.com"},
            "action": {"kind": "credential_allow", "host": "example.com"},
            "options": [
                {"id": "persistent", "status": "available", "effect": "persistent"},
                {"id": "run", "status": "available", "effect": "run"}
            ]
        });
        let mode = approval_mode(&view, monday_morning());
        let ApprovalMode::TimedOrAlways {
            presets,
            base_option,
            ..
        } = mode
        else {
            panic!("expected TimedOrAlways mode");
        };
        assert_eq!(base_option.as_deref(), Some("persistent"));
        ensure_output_installed();
        let card = render_interactive_card(&view, Some(1), monday_morning());
        assert!(
            !card.to_ascii_lowercase().contains("all agents"),
            "per-agent credential_allow must not display an instance-wide scope warning:\n{card}"
        );
        let labels: Vec<&str> = presets.iter().map(|p| p.label.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "1 hour (09:51)",
                "Today (18:00)",
                "This week (Fri 18:00)",
                "Always"
            ]
        );
    }

    #[test]
    fn fixed_lifetime_approval_uses_single_approve_key() {
        let view = json!({
            "approval_id": "apr-3",
            "status": "pending",
            "agent": "worker",
            "approval": {"target": "buildbox"},
            "action": {"kind": "host_operation", "parameters": {"ttl_seconds": 3600}},
            "options": [{"id": "exact", "status": "available", "effect": "exact"}]
        });
        let mode = approval_mode(&view, monday_morning());
        let ApprovalMode::Fixed { option_id, label } = mode else {
            panic!("expected Fixed mode");
        };
        assert_eq!(option_id.as_deref(), Some("exact"));
        assert_eq!(label, "Approve (1h)");
    }

    #[test]
    fn gateway_route_single_option_variants_never_offer_unavailable_option() {
        let once_only = json!({
            "approval_id": "apr-once-only",
            "status": "pending",
            "agent": "dron",
            "action": {"kind": "gateway_route", "service": "github", "method": "POST", "path": "/x"},
            "options": [{"id": "once", "status": "available", "effect": "Allow once"}]
        });
        assert!(matches!(
            approval_mode(&once_only, monday_morning()),
            ApprovalMode::Fixed { option_id: Some(ref id), .. } if id == "once"
        ));

        let rem_only = json!({
            "approval_id": "apr-rem-only",
            "status": "pending",
            "agent": "dron",
            "action": {"kind": "gateway_route", "service": "github", "method": "POST", "path": "/x"},
            "options": [{"id": "remembered", "status": "available", "effect": "Allow"}]
        });
        assert!(matches!(
            approval_mode(&rem_only, monday_morning()),
            ApprovalMode::TimedOrAlways { base_option: Some(ref id), .. } if id == "remembered"
        ));
    }

    #[test]
    fn replace_never_resurrects_hydrated_stale_policy_change() {
        let mut pending = PendingRequests::default();
        let summary = json!({
            "approval_id": "apr-stale-pc",
            "authority_digest": "dig-1",
            "status": "pending",
            "agent": "worker",
            "action": {"kind": "policy_change", "agent": "worker"},
            "options": [{"id": "apply", "status": "available", "effect": "Apply"}]
        });
        let mut initial = BTreeMap::new();
        initial.insert("apr-stale-pc".into(), summary.clone());
        pending.replace(initial, true);
        assert_eq!(
            pending.single_unhydrated_policy_change(),
            Some((1, "apr-stale-pc".into()))
        );

        // Hydrate slot 1 as stale.
        let hydrated_stale = json!({
            "approval_id": "apr-stale-pc",
            "authority_digest": "dig-1",
            "status": "stale",
            "agent": "worker",
            "action": {"kind": "policy_change", "agent": "worker"},
            "assessment": {"valid": true},
            "options": [{"id": "apply", "status": "stale", "effect": "Apply"}]
        });
        pending.numbered.insert(1, hydrated_stale);
        assert!(pending.draw().is_empty());

        // Subsequent summary snapshot from GET /admin/approvals still says pending.
        let mut refresh = BTreeMap::new();
        refresh.insert("apr-stale-pc".into(), summary);
        pending.replace(refresh, true);
        assert_eq!(pending.numbered[&1]["status"], "stale");
        assert!(pending.single_unhydrated_policy_change().is_none());
        assert!(pending.draw().is_empty());
    }

    fn ensure_output_installed() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            safeyolo_operator_output::install();
        });
    }

    #[test]
    fn watch_card_surfaces_work_option_only_when_agent_has_active_work() {
        ensure_output_installed();
        let base_view = json!({
            "approval_id": "apr-work-1",
            "status": "pending",
            "agent": "alice",
            "approval": {"target": "example.com"},
            "action": {"kind": "network_allow", "host": "example.com", "port": 443, "network_action": "connect"},
            "options": [
                {"id": "persistent", "status": "available", "effect": "Allow"},
                {"id": "run", "status": "available", "effect": "Run"}
            ]
        });
        let without_work = render_interactive_card(&base_view, Some(1), monday_morning());
        assert!(!without_work.contains("[w]"), "{without_work}");
        assert!(
            !invalid_message(&approval_mode(&base_view, monday_morning())).contains(" w,"),
            "invalid choices should omit w when no active work exists"
        );

        let mut single_work = base_view.clone();
        single_work["active_work"] = json!([{
            "work_id": "work-0123456789abcdef0123456789abcdef",
            "room_id": "rm-1",
            "title": "Fix login redirect",
            "external_ref": "https://github.com/craigbalding/safeyolo/issues/42",
            "state": "claimed",
            "claim_generation": 1,
            "short_label": "#42"
        }]);
        let with_one = render_interactive_card(&single_work, Some(1), monday_morning());
        assert!(
            with_one.contains("[w] For work #42"),
            "expected [w] For work #42 in:\n{with_one}"
        );
        assert!(
            !with_one.contains("work-0123456789abcdef0123456789abcdef"),
            "Tier-1 card must not leak raw 32-char work UUID:\n{with_one}"
        );
        assert!(
            invalid_message(&approval_mode(&single_work, monday_morning())).contains("w,"),
            "invalid choices should advertise w when active work exists"
        );

        let mut two_works = single_work.clone();
        two_works["active_work"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "work_id": "work-fedcba9876543210fedcba9876543210",
                "room_id": "rm-1",
                "title": "Write tests",
                "state": "open",
                "claim_generation": 0,
                "short_label": "#fedcba98"
            }));
        let with_two = render_interactive_card(&two_works, Some(1), monday_morning());
        assert!(
            with_two.contains("[w] For work... (2 active)"),
            "expected multi-work picker label in:\n{with_two}"
        );
    }

    #[test]
    fn watch_card_surfaces_bind_only_for_contract_binding_with_credentials() {
        ensure_output_installed();
        let view = json!({
            "approval_id": "apr-bind-1",
            "status": "pending",
            "agent": "alice",
            "approval": {"target": "github"},
            "action": {
                "kind": "contract_binding",
                "service": "github",
                "capability": "publish_candidate"
            },
            "options": [
                {"id": "bind_credential:gh-pat", "status": "available", "effect": "Bind and authorize"},
                {"id": "bind_only", "status": "available", "effect": "Save binding only"}
            ]
        });
        let card = render_interactive_card(&view, Some(1), monday_morning());
        assert!(
            card.contains("[b] Bind only"),
            "expected [b] Bind only action in:\n{card}"
        );
        assert!(
            invalid_message(&approval_mode(&view, monday_morning())).contains("b,"),
            "invalid choices should advertise b when bind_only option exists"
        );
    }

    #[test]
    fn watch_card_treats_expired_decision_record_as_readonly() {
        ensure_output_installed();
        let view = json!({
            "approval_id": "apr-expired-host-1",
            "status": "pending",
            "agent": "alice",
            "action": {"kind": "policy_change", "agent": "alice"},
            "options": [{"id": "apply", "status": "available", "effect": "Adopt policy"}],
            "decision_record": {
                "decision_id": "dig-1",
                "model_version": "safeyolo.decision-record/v1",
                "evaluated_at_rfc3339": "2027-01-01T00:00:00Z",
                "status": {"kind": "expired", "ended_at": "2026-12-31T23:00:00Z"},
                "title": "Policy change",
                "subject": {"kind": "policy_diff", "changed_sections": ["host operations"], "exact_diff_available": false},
                "allows": ["Host binding added — demo-web"],
                "consequences": [],
                "conflicts": [],
                "gaps": [],
                "analysis_complete": false,
                "options": [],
                "acknowledgment": {},
                "evidence": {
                    "before_summary": "before",
                    "after_summary": "after"
                }
            }
        });
        let mode = approval_mode(&view, monday_morning());
        assert!(matches!(mode, ApprovalMode::ReadOnly), "{mode:?}");
        let card = render_interactive_card(&view, Some(1), monday_morning());
        assert!(
            !card.contains("[a]"),
            "expired card must not offer [a]:\n{card}"
        );
        assert!(
            !card.contains("[r]"),
            "expired card must not offer [r]:\n{card}"
        );
        assert!(card.contains("[d] Details"), "{card}");
    }
}
