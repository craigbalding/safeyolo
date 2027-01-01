//! Shared operator display and approval-preview helpers used by both
//! `safeyolo-proxy-runtime` (project/doctor/coord) and `safeyolo-cli-commands`.

use std::{path::Path, time::Duration};

use hyper::Method;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};

use crate::{Error, host_platform, native_client, network_guard};

#[derive(Debug)]
pub struct DecisionUnconfirmed(pub String);
impl std::fmt::Display for DecisionUnconfirmed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl std::error::Error for DecisionUnconfirmed {}

pub fn encoded(value: &str) -> String {
    const URI_COMPONENT: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    utf8_percent_encode(value, URI_COMPONENT).to_string()
}

pub fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("unavailable")
}

pub fn safe(value: &str) -> String {
    network_guard::sanitize_with_limit(value, usize::MAX)
}

pub fn configured_agents() -> Result<Vec<Value>, Error> {
    Ok(crate::host_agents::list()?
        .into_iter()
        .map(|agent| json!({"name":agent.name,"agent_id":agent.id}))
        .collect())
}

pub fn selected_agent(_root: &Path, name: &str) -> Result<Value, Error> {
    configured_agents()?
        .into_iter()
        .find(|agent| agent["name"] == name)
        .ok_or_else(|| format!("agent unavailable: {name}").into())
}

pub async fn admin(_root: &Path, path: &str, method: Method, body: Value) -> Result<Value, Error> {
    native_client::admin(
        &host_platform::config_path(),
        path,
        method,
        body,
        Duration::from_secs(5),
    )
    .await
}

pub async fn approval(root: &Path, id: &str, agent: Option<&str>) -> Result<Value, Error> {
    if !crate::approvals::pending::valid_id(id) {
        return Err("invalid request ID".into());
    }
    let view = admin(
        root,
        &format!("/admin/approvals/{}", encoded(id)),
        Method::GET,
        Value::Null,
    )
    .await?;
    if let Some(name) = agent {
        let current = selected_agent(root, name)?;
        if view["action"]["agent"] != name || view["action"]["agent_id"] != current["agent_id"] {
            return Err("approval does not belong to the selected current agent".into());
        }
    }
    Ok(view)
}

pub fn same_approval_review(current: &Value, reviewed: &Value) -> bool {
    ["approval_id", "request_id", "authority_digest", "action"]
        .iter()
        .all(|field| current[*field] == reviewed[*field])
        && ["diagnostic_selection", "selection_revision"]
            .iter()
            .all(|field| current["result"][*field] == reviewed["result"][*field])
}

pub async fn resolve_preview(
    root: &Path,
    inspected: &Value,
    decision: &str,
    agent: Option<&str>,
    option: Option<&str>,
) -> Result<Value, Error> {
    resolve_preview_with_expiry(root, inspected, decision, agent, option, None).await
}

pub async fn resolve_preview_with_expiry(
    root: &Path,
    inspected: &Value,
    decision: &str,
    agent: Option<&str>,
    option: Option<&str>,
    expires_at: Option<&str>,
) -> Result<Value, Error> {
    resolve_preview_with_lifetime(root, inspected, decision, agent, option, expires_at, None).await
}

#[allow(clippy::too_many_arguments)]
pub async fn resolve_preview_with_lifetime(
    root: &Path,
    inspected: &Value,
    decision: &str,
    agent: Option<&str>,
    option: Option<&str>,
    expires_at: Option<&str>,
    work_id: Option<&str>,
) -> Result<Value, Error> {
    let id = inspected
        .get("approval_id")
        .unwrap_or(&inspected["request_id"])
        .as_str()
        .ok_or("request ID unavailable")?;
    if inspected["status"] == "stale" {
        return Ok(inspected.clone());
    }
    if let Some(name) = agent {
        let current = selected_agent(root, name)?;
        if inspected["action"]["agent"] != name
            || inspected["action"]["agent_id"] != current["agent_id"]
        {
            let mut stale = inspected.clone();
            stale["status"] = json!("stale");
            stale["effect"] = json!(
                "Approval does not belong to the selected current agent. Inspect the pending requests again before deciding."
            );
            return Ok(stale);
        }
    }
    let mut preview = approval(root, id, agent).await?;
    if preview["approval_id"] == inspected["approval_id"] && preview["status"] != "pending" {
        return Ok(preview);
    }
    // The authority digest binds fixed option scopes. Their current availability
    // can change independently; the host resolver checks the selected option.
    if !same_approval_review(&preview, inspected) {
        preview["status"] = json!("stale");
        preview["effect"] = json!(
            "Request identity, scope or options changed. Inspect the pending requests again before deciding."
        );
    }
    if preview["status"] != "pending" {
        return Ok(preview);
    }
    let path = format!("/admin/approvals/{}", encoded(id));
    let mut input = json!({"decision":decision});
    if inspected["action"]["kind"] == "diagnostic_disclosure" {
        input["expected_selection_revision"] = inspected["result"]["selection_revision"].clone();
    }
    if let Some(option) = option {
        input["option"] = json!(option);
    }
    if let Some(expires_at) = expires_at {
        input["expires_at"] = json!(expires_at);
    }
    if let Some(work_id) = work_id {
        input["work_id"] = json!(work_id);
    }
    let result = if inspected["action"]["kind"] == "operator_action" {
        native_client::admin(
            &host_platform::config_path(),
            &path,
            Method::POST,
            input,
            Duration::from_secs(150),
        )
        .await
    } else {
        admin(root, &path, Method::POST, input).await
    };
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            // One canonical read, never a replay of an uncertain mutation.
            match approval(root, id, agent).await {
                Ok(value) if matches!(value["status"].as_str(), Some("approved" | "rejected")) => Ok(value),
                Ok(mut value) if value["status"] == "pending" && !same_approval_review(&value, inspected) => {
                    value["status"] = json!("stale");
                    Ok(value)
                }
                _ => Err(DecisionUnconfirmed(format!("decision not confirmed: {error}; read approvals show before deciding again. Direct policy controls remain available")).into()),
            }
        }
    }
}

// Render canonical decision facts as readable fields, including nested effects,
// alternatives and uncertainty. Requester prose is rendered separately.
pub fn show_evidence_fields(value: &Value, indent: usize) {
    let prefix = " ".repeat(indent);
    match value {
        Value::Object(fields) => {
            let priority = [
                "agents",
                "enables",
                "risk_policy",
                "persistent_effects",
                "execution_authority",
                "status",
                "uncertainty",
                "unverified_prerequisites",
                "unresolved_conditions",
                "limitations",
                "model",
                "direct",
                "rules",
            ];
            let mut ordered = fields.iter().collect::<Vec<_>>();
            ordered.sort_by_key(|(key, _)| {
                priority
                    .iter()
                    .position(|name| *name == key.as_str())
                    .unwrap_or(priority.len())
            });
            for (key, value) in ordered {
                let label = safe(&key.replace('_', " "));
                if value.is_object() || value.is_array() {
                    println!("{prefix}{label}:");
                    show_evidence_fields(value, indent + 2);
                } else {
                    println!(
                        "{prefix}{label}: {}",
                        safe(value.as_str().unwrap_or(&value.to_string()))
                    );
                }
            }
        }
        Value::Array(items) if items.is_empty() => println!("{prefix}None"),
        Value::Array(items) => {
            for value in items {
                println!("{prefix}-");
                show_evidence_fields(value, indent + 2);
            }
        }
        _ => println!(
            "{prefix}{}",
            safe(value.as_str().unwrap_or(&value.to_string()))
        ),
    }
}

/// Render a whole-policy assessment as a concise Tier-1 `DecisionRecord` card.
/// Callers with interactive terminals or `--details`/`--diff` flags use
/// [`present_policy_assessment`] to expand Tier-2 details and the exact redacted TOML diff.
pub fn show_policy_assessment(view: &Value) {
    let record = extract_policy_decision_record(view, "Policy candidate assessment", None);
    crate::operator_output::decision_tier1(&record);
}

fn extract_policy_decision_record(
    view: &Value,
    title: &str,
    status_override: Option<safeyolo_operator_cli::decision_record::DecisionStatus>,
) -> safeyolo_operator_cli::decision_record::DecisionRecord {
    let has_named_service_changes = view["service_changes"].as_array().is_some_and(|items| {
        items
            .iter()
            .any(|item| item["service"].is_string() || item["name"].is_string())
    });
    if status_override.is_none()
        && let Some(raw) = view.get("decision_record")
        && let Ok(mut record) = serde_json::from_value::<
            safeyolo_operator_cli::decision_record::DecisionRecord,
        >(raw.clone())
        && record.acknowledgment["assessment_id"] == view["assessment_id"]
        && (!has_named_service_changes
            || matches!(
                &record.subject,
                safeyolo_operator_cli::decision_record::DecisionSubject::PolicyDiff {
                    changed_sections,
                    ..
                } if changed_sections.iter().any(|section| section == "services")
            ))
    {
        if !title.is_empty() {
            record.title = title.to_owned();
        }
        return record;
    }
    crate::decision_assessment::assess_policy_assessment_record(view, title, status_override)
}

/// Present a policy assessment (`policy assess` or `policy restore`) using
/// Tier-1 `DecisionRecord`, optional Tier-2 details (`--details`), optional
/// sanitized redacted TOML diff (`--diff`), or an interactive `d` Details &
/// TOML diff prompt when attached to a terminal.
pub fn present_policy_assessment(
    view: &Value,
    title: &str,
    status_override: Option<safeyolo_operator_cli::decision_record::DecisionStatus>,
    show_details: bool,
    show_diff: bool,
    interactive: bool,
) -> Result<(), Error> {
    let record = extract_policy_decision_record(view, title, status_override);
    let exact_diff_available = matches!(
        &record.subject,
        safeyolo_operator_cli::decision_record::DecisionSubject::PolicyDiff {
            exact_diff_available: true,
            ..
        }
    );
    crate::operator_output::decision_tier1(&record);

    if show_details || show_diff {
        println!();
        crate::operator_output::decision_tier2(&record);
        if show_diff && let Some(diff) = crate::decision_assessment::render_redacted_toml_diff(view)
        {
            println!("\n{diff}");
        }
        return Ok(());
    }

    if interactive {
        let prompt_text = if exact_diff_available {
            "  [d] Details & TOML diff   [q] Done [q]: "
        } else {
            "  [d] Details   [q] Done [q]: "
        };
        loop {
            let Some(answer) = crate::terminal_input::prompt(prompt_text)? else {
                break;
            };
            match answer.trim().to_ascii_lowercase().as_str() {
                "" | "q" => break,
                "d" => {
                    println!();
                    crate::operator_output::decision_tier2(&record);
                    if let Some(diff) = crate::decision_assessment::render_redacted_toml_diff(view)
                    {
                        println!("\n{diff}");
                    }
                    break;
                }
                _ => println!("  Choose d or q."),
            }
        }
    } else if exact_diff_available {
        println!("\n  Run with --details for breakdown or --diff for redacted TOML diff.");
    } else {
        println!("\n  Run with --details for breakdown.");
    }
    Ok(())
}

/// Values come only from the typed diagnostic projection.
pub fn publication_summary(item: &Value) -> String {
    let mut label = format!(
        "Coord {} after {} ms",
        text(&item["stage"]),
        item["elapsed_ms"]
    );
    if item["cancelled"] == true {
        label.push_str(" (interrupted)");
    }
    if let Some(id) = item["attempt_id"].as_str() {
        label.push_str(&format!(" | Attempt {id}"));
    }
    if let Some(id) = item["message_id"].as_str() {
        label.push_str(&format!(" | Message {id}"));
    }
    if let Some(sequence) = item["sequence"].as_u64() {
        label.push_str(&format!(" | Broker acknowledged sequence {sequence}"));
    }
    if let Some(state) = item["attention"].as_str() {
        label.push_str(&format!(" | Attention {state}"));
    }
    label.push_str(" | Sender receipt and peer visibility unknown");
    label
}

/// Keep JSON lossless while preventing terminal and direction controls
/// from acting on the display. serde_json already escapes ASCII controls.
pub fn json_text(value: &Value) -> Result<String, Error> {
    let mut output = String::new();
    for character in serde_json::to_string(value)?.chars() {
        if character.is_control()
            || matches!(
                character,
                '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            )
        {
            output.push_str(&format!("\\u{:04x}", character as u32));
        } else {
            output.push(character);
        }
    }
    output.push('\n');
    Ok(output)
}
