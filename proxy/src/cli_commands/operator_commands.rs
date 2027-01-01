//! One native operator session over existing instance, evidence and approval owners.

use std::{
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::Method;
use serde_json::{Value, json};

pub use safeyolo_proxy::operator_views::show_policy_assessment;
pub(crate) use safeyolo_proxy::operator_views::{approval, same_approval_review};
use safeyolo_proxy::{
    Error, host_platform, native_client, native_config,
    operator_views::{
        DecisionUnconfirmed, admin, configured_agents, encoded, publication_summary,
        resolve_preview, resolve_preview_with_lifetime, safe, selected_agent, show_evidence_fields,
        text,
    },
};

mod configure;
mod follow;
mod observations;
mod prompt_kit;
mod resources;
mod support;
mod watch;
pub(crate) use watch::run as watch_approvals;

/// Each command family owns its syntax and relevant evidence limits.
pub fn help(group: &str) -> String {
    safeyolo_proxy::cli_spec::help_for_path(group)
        .unwrap_or_else(|| safeyolo_proxy::cli_spec::usage::ROOT.into())
}

fn print_json(value: &Value) -> Result<(), Error> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn show_operator_result(kind: &str, value: &Value) -> Result<(), Error> {
    use safeyolo_proxy::operator_output::{field, rows, text};
    match kind {
        "approvals" => {
            if let Some(approvals) = value["approvals"].as_array() {
                if approvals.is_empty() {
                    println!("No pending approvals for this selection.");
                } else {
                    rows(
                        approvals,
                        &[
                            ("AGENT", "agent"),
                            ("DESTINATION", "target"),
                            ("STATE", "status"),
                            ("APPROVAL", "approval_id"),
                        ],
                    );
                    println!("Review and decide directly: safeyolo watch");
                }
            } else {
                field("Status", &value["status"]);
                field("Effect", &value["effect"]);
            }
        }
        "diagnose" => {
            field("Instance", &value["root"]);
            field("Saved policy", &value["local_policy"]);
            println!(
                "Active policy observation: {}",
                if value["admin"]["available"] == true {
                    text(&value["admin"]["status"])
                } else {
                    "unavailable".into()
                }
            );
            field(
                "Saved matches active",
                &value["admin"]["saved_matches_active"],
            );
            field("Observation failure", &value["admin"]["error"]);
            field("Next action", &value["admin"]["guidance"]);
            field("Audit log", &value["audit_log"]);
            if !value["last_recorded_launch"].is_null() {
                println!(
                    "Last recorded launch: {} (recorded state; current runtime not verified)",
                    text(&value["last_recorded_launch"]["state"])
                );
            }
        }
        "logs" => {
            field("Audit file", &value["file"]);
            let show = |events: &[Value]| -> Result<(), Error> {
                if events.is_empty() {
                    println!("No retained events in this selection.");
                }
                for event in events {
                    let event = event.get("record").unwrap_or(event);
                    show_log_record(event)?;
                }
                Ok(())
            };
            if let Some(events) = value["events"].as_array() {
                show(events)?;
            }
            if let Some(inputs) = value["inputs"].as_array() {
                for input in inputs {
                    field("Input", &input["file"]);
                    if let Some(events) = input["events"].as_array() {
                        show(events)?;
                    }
                }
                field("Limits", &value["limits"]);
            }
        }
        "traffic" => {
            if let Some(flows) = value["flows"].as_array() {
                if flows.is_empty() {
                    println!("No retained flows match this selection.");
                } else {
                    rows(
                        flows,
                        &[
                            ("ID", "id"),
                            ("AGENT", "agent"),
                            ("METHOD", "method"),
                            ("HOST", "host"),
                            ("STATUS", "status_code"),
                        ],
                    );
                }
            } else {
                for (label, key) in [
                    ("Flow", "id"),
                    ("Agent", "agent"),
                    ("Method", "method"),
                    ("Host", "host"),
                    ("Path", "path"),
                    ("Response", "status_code"),
                    ("Body", "text"),
                ] {
                    field(label, &value[key]);
                }
            }
            field("Evidence", &value["availability"]);
            field("Limit", &value["limits"]);
        }
        _ => {
            for (label, key) in [
                ("Status", "status"),
                ("Effect", "effect"),
                ("Next action", "next_action"),
                ("Error", "error"),
            ] {
                field(label, &value[key]);
            }
        }
    }
    println!("Select --json for complete evidence and identifiers.");
    Ok(())
}

fn body_text(body: &mut Value) -> Result<(), Error> {
    if let Some(encoded) = body["data_base64"].as_str() {
        let bytes = STANDARD.decode(encoded)?;
        // JSON quotes text and escapes terminal controls. Binary bytes remain
        // available in the original base64 field without a lossy conversion.
        body["text"] = String::from_utf8(bytes)
            .ok()
            .map_or(Value::Null, Value::String);
    }
    Ok(())
}

#[derive(Default)]
struct Options {
    headers: bool,
    body: bool,
    agent: Option<String>,
    factory: Option<String>,
    helper: Option<String>,
    filter: String,
    json: bool,
    raw_log: bool,
    deep: bool,
    lines: usize,
    instance: Option<String>,
    runtime: Option<String>,
    sandbox_run: Option<String>,
    offset: u64,
    socket: Option<PathBuf>,
    token: Option<PathBuf>,
    reason: Option<String>,
    option: Option<String>,
    until: Option<String>,
    for_work: Option<String>,
    delegation: Option<String>,
    files: Vec<PathBuf>,
    capture: Option<PathBuf>,
    home: Option<String>,
    initiator: Option<String>,
    since: u64,
    output: bool,
    scope: serde_json::Map<String, Value>,
    positional: Vec<String>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, Error> {
        let mut options = Self {
            lines: 100,
            ..Self::default()
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--json" => options.json = true,
                "--headers" => options.headers = true,
                "--body" => options.body = true,
                "--raw" => options.raw_log = true,
                "--deep" => options.deep = true,
                "--output" => options.output = true,
                "--unattributed" => {
                    options.scope.insert("unattributed".into(), json!(true));
                }
                "--agent" | "-a" | "--factory" | "--helper" | "--filter" | "--lines" | "--tail"
                | "-n" | "--offset" | "--socket" | "--token-file" | "--reason" | "--test"
                | "--intent" | "--role" | "--expect" | "--option" | "--until" | "--for-work"
                | "--delegation" | "--file" | "--instance" | "--runtime" | "--sandbox-run"
                | "--capture" | "--home" | "--since" | "--initiator" | "--event" | "-e"
                | "--request-id" | "-r" | "--severity" => {
                    let value = args
                        .next()
                        .ok_or_else(|| format!("{arg} requires a value"))?;
                    match arg.as_str() {
                        "--agent" | "-a" => options.agent = Some(value.clone()),
                        "--factory" => options.factory = Some(value.clone()),
                        "--helper" => options.helper = Some(value.clone()),
                        "--filter" => options.filter = value.clone(),
                        "--lines" | "--tail" | "-n" => options.lines = value.parse()?,
                        "--event" | "-e" => {
                            options.scope.insert("event".into(), json!(value));
                        }
                        "--request-id" | "-r" => {
                            options.scope.insert("request-id".into(), json!(value));
                        }
                        "--severity" => {
                            options.scope.insert("severity".into(), json!(value));
                        }
                        "--instance" => options.instance = Some(value.clone()),
                        "--runtime" => options.runtime = Some(value.clone()),
                        "--sandbox-run" => options.sandbox_run = Some(value.clone()),
                        "--offset" => options.offset = value.parse()?,
                        "--socket" => options.socket = Some(value.into()),
                        "--token-file" => options.token = Some(value.into()),
                        "--reason" => options.reason = Some(value.clone()),
                        "--option" => options.option = Some(value.clone()),
                        "--until" => options.until = Some(value.clone()),
                        "--for-work" => options.for_work = Some(value.clone()),
                        "--delegation" => options.delegation = Some(value.clone()),
                        "--file" => options.files.push(value.into()),
                        "--capture" => options.capture = Some(value.into()),
                        "--home" => options.home = Some(value.clone()),
                        "--since" => options.since = value.parse()?,
                        "--initiator" => options.initiator = Some(value.clone()),
                        key => {
                            options.scope.insert(
                                if key == "--test" {
                                    "test_id"
                                } else {
                                    &key[2..]
                                }
                                .into(),
                                json!(value),
                            );
                        }
                    }
                }
                value if value.starts_with('-') => {
                    return Err(format!("unknown option: {value}").into());
                }
                _ => options.positional.push(arg.clone()),
            }
        }
        if let Some(name) = &options.factory {
            validate_name(name)?;
        }
        if options.agent.is_some() && options.scope.get("unattributed") == Some(&json!(true)) {
            return Err("--agent and --unattributed are mutually exclusive".into());
        }
        Ok(options)
    }
}

fn validate_name(name: &str) -> Result<(), Error> {
    if !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        && !matches!(name, "." | "..")
    {
        Ok(())
    } else {
        Err("invalid agent or Factory name".into())
    }
}

fn factory_agents(root: &Path, name: &str) -> Result<Vec<String>, Error> {
    Ok(safeyolo_proxy::factory::approved(root, name)?.0.agents())
}

async fn explain(
    root: &Path,
    id: &str,
    agent: Option<&str>,
    option: Option<&str>,
) -> Result<Value, Error> {
    // Keep the existing selected-agent check before the operator endpoint.
    let view = approval(root, id, agent).await?;
    let id = view
        .get("approval_id")
        .unwrap_or(&view["request_id"])
        .as_str()
        .ok_or("approval identity unavailable")?;
    admin(
        root,
        &format!("/admin/approvals/{}/explain", encoded(id)),
        Method::POST,
        json!({"option":option}),
    )
    .await
}

async fn approval_context(
    root: &Path,
    id: &str,
    agent: Option<&str>,
    ask: bool,
) -> Result<Value, Error> {
    let view = approval(root, id, agent).await?;
    let id = view
        .get("approval_id")
        .unwrap_or(&view["request_id"])
        .as_str()
        .ok_or("approval identity unavailable")?;
    admin(
        root,
        &format!("/admin/approvals/{}/context", encoded(id)),
        if ask { Method::POST } else { Method::GET },
        if ask { json!({}) } else { Value::Null },
    )
    .await
}

// ASCII JSON quoting also contains bidi and Unicode line/paragraph controls.
// Plain rendering limits each field; --json retains the bounded full response.
fn context_json(value: &Value) -> Result<String, Error> {
    let encoded = serde_json::to_string_pretty(value)?;
    let mut output = String::new();
    for ch in encoded.chars() {
        if ch.is_ascii() && ch != '\u{7f}' {
            output.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut [0; 2]) {
                use std::fmt::Write;
                write!(output, "\\u{unit:04x}")?;
            }
        }
    }
    Ok(output)
}

fn render_context(view: &Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Agent-provided context — UNTRUSTED\n  Approval: {} ({})\n  From agent: {}\n  Status: {}  |  Delivery: {}",
        safe(text(&view["approval_id"])),
        safe(text(&view["approval_status"])),
        safe(text(&view["agent"])),
        safe(text(&view["context"]["status"])),
        safe(text(&view["context"]["delivery"])),
    );
    let width = safeyolo_proxy::operator_output::terminal_columns();
    for (label, key) in [
        ("Task", "task"),
        ("Reason", "reason"),
        ("Next step", "next_step"),
        ("Fallback", "fallback"),
    ] {
        if let Some(value) = view["context"]["response"][key]
            .as_str()
            .filter(|value| !value.is_empty())
        {
            let visible: String = value.chars().take(512).collect();
            let truncated = visible.len() < value.len();
            let _ = writeln!(out, "  {label}:");
            out.push_str(&safeyolo_proxy::operator_output::fence_untrusted(
                &visible, 4, width,
            ));
            if truncated {
                let _ = writeln!(out, "    [truncated; use --json]");
            }
        }
    }
    out
}

fn show_context(view: &Value) -> Result<(), Error> {
    print!("{}", render_context(view));
    Ok(())
}

// Decision facts have no display-length cap. Supporting model inputs and
// duplicate projections remain available through explain and explicit JSON.
fn show_review_fact(label: &str, value: &Value) {
    if value.as_object().is_some_and(|fields| fields.is_empty()) {
        return;
    }
    let display_label = safe(label);
    if value.is_object()
        || value
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item.is_object() || item.is_array()))
    {
        println!("{display_label}:");
        show_evidence_fields(value, label.len() - label.trim_start().len() + 2);
        return;
    }
    let rendered = match value {
        Value::Null => return,
        Value::Array(items) if items.is_empty() => return,
        Value::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| item.to_string())
            })
            .collect::<Vec<_>>()
            .join("; "),
        Value::String(value) if value.is_empty() => return,
        Value::String(value) => value.clone(),
        _ => value.to_string(),
    };
    println!("{display_label}: {}", safe(&rendered));
}

fn review_time(value: &Value) -> String {
    value
        .as_f64()
        .and_then(|seconds| {
            time::OffsetDateTime::from_unix_timestamp_nanos((seconds * 1e9) as i128).ok()
        })
        .and_then(|at| {
            at.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| format!("unavailable (recorded timestamp: {value})"))
}

fn show_approval_outcome(view: &Value) -> Result<(), Error> {
    let request_id = view["request_id"]
        .as_str()
        .or_else(|| view["approval_id"].as_str())
        .unwrap_or("unavailable");
    let status = view["status"].as_str().unwrap_or("unavailable");
    let deferred = view["permission_changed"] == false && status == "pending";
    if deferred {
        println!(
            "Request {}: deferred (remains pending; no permission changed)",
            safe(request_id)
        );
    } else {
        println!("Request {}: {}", safe(request_id), safe(status));
    }
    if !view["result"]["status"].is_null() && view["result"]["status"] != view["status"] {
        show_review_fact("Recorded outcome", &view["result"]["status"]);
    }
    show_review_fact("Selected option", &view["option"]);
    show_review_fact("Activation", &view["activation_status"]);
    if let Some(active) = view["grant_active"].as_bool() {
        println!("Grant active: {}", if active { "yes" } else { "no" });
    }
    show_review_fact("Audit", &view["audit_status"]);
    show_review_fact("Next action", &view["result"]["next_action"]);
    show_review_fact("Diagnostic", &view["result"]["diagnostic"]["message"]);
    if !deferred && !matches!(status, "approved" | "rejected") {
        show_review_fact("Decision not applied", &view["effect"]);
        println!(
            "Inspect this request again before deciding; no decision is retried automatically."
        );
    }
    if let Some(url) = view["operator_preview"]["url"].as_str() {
        println!(
            "Operator preview: {}\nUnlock code: {}",
            safe(url),
            safe(text(&view["operator_preview"]["unlock_code"]))
        );
    }
    Ok(())
}

fn show_explanation(view: &Value) -> Result<(), Error> {
    let record = watch::extract_decision_record(view);
    print!(
        "{}",
        safeyolo_proxy::operator_output::render_decision_tier2(&record)
    );
    if let Some(why) = view["why_stopped"].as_str().filter(|s| !s.is_empty()) {
        println!("\n  Why stopped:  {}", safe(why));
    }
    if view["selected_option"].is_object() {
        let selected = &view["selected_option"];
        println!(
            "  Option ({}):  {}",
            safe(text(&selected["id"])),
            safe(text(&selected["effect"]))
        );
    } else if let Some(options) = view["options"].as_array() {
        let human_opts: Vec<&Value> = options
            .iter()
            .filter(|opt| !matches!(opt["id"].as_str(), Some("run" | "delegated_once")))
            .collect();
        if !human_opts.is_empty() {
            println!("\n  Offered options:");
            for opt in human_opts {
                println!(
                    "    • {} ({}): {}",
                    safe(text(&opt["id"])),
                    safe(text(&opt["status"])),
                    safe(text(&opt["effect"]))
                );
            }
        }
    }
    if let Some(unknowns) = view["unknowns"].as_array()
        && !unknowns.is_empty()
    {
        println!("\n  Unknown or omitted:");
        for item in unknowns {
            println!("    • {}", safe(text(item)));
        }
    }
    Ok(())
}

pub(crate) fn show_approval(view: &Value) -> Result<(), Error> {
    print!("{}", watch::render_readonly_card(view));
    Ok(())
}

pub(crate) async fn resolve(
    root: &Path,
    id: &str,
    decision: &str,
    agent: Option<&str>,
) -> Result<Value, Error> {
    resolve_with_option(root, id, decision, agent, None, None, None, false).await
}

fn default_option_for_until(preview: &Value) -> Option<String> {
    let available = preview["options"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|opt| opt["status"] == "available")
        .filter_map(|opt| opt["id"].as_str())
        .collect::<Vec<_>>();
    if preview["action"]["kind"] == "gateway_route" && available.contains(&"remembered") {
        return Some("remembered".into());
    }
    let candidates: Vec<&str> = available
        .into_iter()
        .filter(|id| {
            !matches!(
                *id,
                "run" | "delegated_once" | "once" | "session" | "bind_only"
            )
        })
        .collect();
    (candidates.len() == 1).then(|| candidates[0].to_owned())
}

#[allow(clippy::too_many_arguments)]
async fn resolve_with_option(
    root: &Path,
    id: &str,
    decision: &str,
    agent: Option<&str>,
    option: Option<&str>,
    until: Option<&str>,
    for_work: Option<&str>,
    json_mode: bool,
) -> Result<Value, Error> {
    if until.is_some() && for_work.is_some() {
        return Err("Specify either --until or --for-work, not both.".into());
    }
    let preview = approval(root, id, agent).await?;
    let (expires_at, work_id, chosen_option) = if let Some(raw_work) = for_work {
        if decision != "approve" {
            return Err("--for-work applies only to approvals approve".into());
        }
        let trimmed = raw_work.trim();
        if trimmed.is_empty() {
            return Err("--for-work requires a Coord work ID".into());
        }
        if !json_mode {
            println!("Lifetime: while Coord work {} is active", safe(trimmed));
        }
        let opt = option
            .map(str::to_owned)
            .or_else(|| default_option_for_until(&preview));
        (None, Some(trimmed.to_owned()), opt)
    } else if let Some(raw_until) = until {
        if decision != "approve" {
            return Err("--until applies only to approvals approve".into());
        }
        let now_local = safeyolo_proxy::calendar_time::local_now();
        let parsed = safeyolo_proxy::calendar_time::parse_natural_time(
            raw_until,
            now_local,
            safeyolo_proxy::calendar_time::WorkHours::default(),
        )
        .map_err(|e| -> Error { e.into() })?;
        let expires = match parsed {
            safeyolo_proxy::calendar_time::ParsedTime::Never => {
                if !json_mode {
                    println!("Expires: never (until revoked)");
                }
                "never".to_owned()
            }
            safeyolo_proxy::calendar_time::ParsedTime::At(target) => {
                if !json_mode {
                    println!(
                        "Expires: {}",
                        safeyolo_proxy::calendar_time::format_local_echo(target, now_local)
                    );
                }
                safeyolo_proxy::calendar_time::format_rfc3339_utc(target)
                    .map_err(|e| -> Error { e.into() })?
            }
        };
        let opt = option
            .map(str::to_owned)
            .or_else(|| default_option_for_until(&preview));
        (Some(expires), None, opt)
    } else {
        (None, None, option.map(str::to_owned))
    };
    let resolved = resolve_preview_with_lifetime(
        root,
        &preview,
        decision,
        agent,
        chosen_option.as_deref(),
        expires_at.as_deref(),
        work_id.as_deref(),
    )
    .await?;
    if matches!(
        resolved["status"].as_str(),
        Some("stale" | "expired" | "superseded")
    ) {
        return Err(format!(
            "Approval is {}; make and inspect a new request.",
            text(&resolved["status"])
        )
        .into());
    }
    Ok(resolved)
}

async fn share(root: &Path, id: &str, helper: &str, agent: Option<&str>) -> Result<Value, Error> {
    let _ = approval(root, id, agent).await?;
    let selected = selected_agent(root, helper)?;
    let helper_id = selected["agent_id"]
        .as_str()
        .ok_or("Helper identity unavailable")?;
    let mut shared = admin(
        root,
        &format!("/admin/approvals/{}/readers", encoded(id)),
        Method::POST,
        json!({"helper":helper,"helper_id":helper_id}),
    )
    .await?;
    shared["helper_session"] = match state(root, helper).await {
        Ok(current) => json!({
            "available":current["agent_state"] == "running", "state":current,
            "guidance":"If Helper's model or command is unavailable, inspect its logs or decide through approvals approve/reject. Sharing reads never grants network permission."
        }),
        Err(error) => json!({
            "available":false,"state":"unverified","error":safe(&error.to_string()),
            "guidance":"Helper session unavailable. Check its model/launcher or use direct approval controls."
        }),
    };
    Ok(shared)
}

pub(crate) async fn pending(root: &Path, agent: Option<&str>) -> Result<Value, Error> {
    let mut value = native_client::pending_approvals(&host_platform::config_path()).await?;
    let approvals = value["approvals"]
        .as_array_mut()
        .ok_or("pending approvals unavailable")?;
    if let Some(name) = agent {
        let current = selected_agent(root, name)?;
        approvals.retain(|view| {
            view["agent"] == name
                && (view["event"] != "security.credential_guard"
                    || view["action"]
                        .get("agent_id")
                        .unwrap_or(&view["details"]["agent_id"])
                        == &current["agent_id"])
        });
    }
    // Routine projections contain only the canonical summary and identity.
    for view in approvals {
        *view = json!({"approval_id":view.get("approval_id").unwrap_or(&view["request_id"]),"request_id":view["request_id"],"status":view.get("status").unwrap_or(&json!("pending")),"agent":view["agent"],"summary":view["summary"],"target":view["approval"]["target"],"action":view["action"],"options":view["options"],"request_history":view["request_history"],"attention":view["attention"]});
    }
    Ok(value)
}

/// Review this agent's requests through the same terminal and resolver as watch.
pub(crate) async fn review_pending(_root: &Path, agent: &str) -> Result<(), Error> {
    if !std::io::stdin().is_terminal() {
        return Err("approval review requires a host terminal; direct approvals show/approve/reject remain available".into());
    }
    watch::run_scoped(&host_platform::config_path(), Some(agent.to_owned()), true).await
}

async fn flows(root: &Path, options: &Options) -> Result<Value, Error> {
    let mut pairs = options
        .scope
        .iter()
        .map(|(key, value)| {
            format!(
                "{key}={}",
                encoded(value.as_str().unwrap_or(if value == &json!(true) {
                    "true"
                } else {
                    "false"
                }))
            )
        })
        .collect::<Vec<_>>();
    if let Some(agent) = &options.agent {
        pairs.push(format!("agent={}", encoded(agent)));
    }
    pairs.push(format!("filter={}", encoded(&options.filter)));
    admin(
        root,
        &format!("/admin/traffic/flows?{}", pairs.join("&")),
        Method::GET,
        Value::Null,
    )
    .await
}

pub(crate) async fn flow(root: &Path, id: &str, agent: Option<&str>) -> Result<Value, Error> {
    let value = admin(
        root,
        &format!("/admin/traffic/flows/{}", encoded(id)),
        Method::GET,
        Value::Null,
    )
    .await?;
    if agent.is_some_and(|agent| value["agent"] != agent) {
        return Err("flow is unavailable for the selected agent".into());
    }
    Ok(value)
}

async fn traffic(root: &Path, options: &Options) -> Result<Value, Error> {
    match options
        .positional
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["list"] => flows(root, options).await,
        ["show", id] => flow(root, id, options.agent.as_deref()).await,
        ["export", id, format, destination] => {
            if safeyolo_proxy::traffic_view::ExportFormat::parse(format).is_none() {
                return Err(
                    "format must be raw, raw_request, raw_response, curl, httpie, har or zhar"
                        .into(),
                );
            }
            flow(root, id, options.agent.as_deref()).await?;
            let bytes = native_client::export(
                &host_platform::config_path(),
                &format!(
                    "/admin/traffic/flows/{}/export?format={format}&{}",
                    encoded(id),
                    options.agent.as_deref().map_or_else(
                        || "selection=all".to_owned(),
                        |agent| format!("agent={}", encoded(agent)),
                    )
                ),
                Path::new(destination),
            )
            .await?;
            Ok(
                json!({"flow_id":id,"format":format,"file":destination,"bytes":bytes,"generated_commands_executed":false}),
            )
        }
        ["body", id, side] if matches!(*side, "request" | "response") => {
            flow(root, id, options.agent.as_deref()).await?;
            let mut body = admin(
                root,
                &format!("/admin/traffic/flows/{}/body?side={side}", encoded(id)),
                Method::GET,
                Value::Null,
            )
            .await?;
            body_text(&mut body)?;
            Ok(body)
        }
        ["websocket", id] => {
            flow(root, id, options.agent.as_deref()).await?;
            admin(
                root,
                &format!("/admin/traffic/flows/{}/websocket/messages", encoded(id)),
                Method::GET,
                Value::Null,
            )
            .await
        }
        ["message", id, number] => {
            let number: u64 = number.parse()?;
            flow(root, id, options.agent.as_deref()).await?;
            let mut body = admin(
                root,
                &format!(
                    "/admin/traffic/flows/{}/websocket/messages/{number}/body?offset={}",
                    encoded(id),
                    options.offset
                ),
                Method::GET,
                Value::Null,
            )
            .await?;
            body_text(&mut body)?;
            Ok(body)
        }
        _ => Err(safeyolo_proxy::cli_spec::usage::TRAFFIC.into()),
    }
}

fn logs(_root: &Path, options: &Options) -> Result<Value, Error> {
    let severity_rank = |name: &str| {
        ["low", "medium", "high", "critical"]
            .iter()
            .position(|entry| *entry == name)
    };
    let minimum = options
        .scope
        .get("severity")
        .map(|value| {
            let value = text(value);
            severity_rank(value).ok_or_else(|| {
                format!("Invalid severity {value}. Choose low, medium, high or critical.")
            })
        })
        .transpose()?;
    let prefix = options.scope.get("event").and_then(Value::as_str);
    let request_id = options.scope.get("request-id").and_then(Value::as_str);
    if !options.positional.is_empty()
        && (options.raw_log || minimum.is_some() || prefix.is_some() || request_id.is_some())
    {
        return Err(
            "Use --raw, --severity, --event and --request-id with ordinary logs reads.".into(),
        );
    }
    let retained = |row: &Value| {
        prefix.is_none_or(|prefix| {
            row["event"]
                .as_str()
                .is_some_and(|event| event.starts_with(prefix))
        }) && request_id.is_none_or(|id| row["request_id"] == id)
            && minimum.is_none_or(|limit| {
                row["severity"]
                    .as_str()
                    .and_then(severity_rank)
                    .is_some_and(|rank| rank >= limit)
            })
    };
    if options.capture.is_some()
        && !matches!(options.positional.as_slice(), [kind, _] if matches!(kind.as_str(), "connection" | "request"))
    {
        return Err("--capture requires logs connection ID or logs request ID".into());
    }
    if options.positional.is_empty() && options.sandbox_run.is_some() {
        return Err("--sandbox-run requires logs list, logs connection or logs request".into());
    }
    let explicit = !options.files.is_empty();
    let paths = if explicit {
        options.files.clone()
    } else {
        vec![
            native_config::read(&host_platform::config_path())?
                .audit_log_path
                .ok_or("audit log path is unavailable")?,
        ]
    };
    let tails = if explicit {
        safeyolo_proxy::audit::selected_tails(&paths, options.agent.as_deref(), options.lines)?
    } else {
        vec![safeyolo_proxy::audit::local_tail(
            &paths[0],
            options.agent.as_deref(),
            options.lines,
        )?]
    };
    match options.positional.as_slice() {
        [command] if command == "list" => safeyolo_proxy::audit::pivot::list(
            &paths,
            tails,
            explicit,
            options.lines,
            options.instance.as_deref(),
            options.runtime.as_deref(),
            options.agent.as_deref(),
            options.sandbox_run.as_deref(),
        ),
        [] if !explicit => {
            let rows: Vec<_> = tails
                .into_iter()
                .flat_map(|tail| tail.rows.into_iter().map(|(_, row)| row))
                .filter(retained)
                .collect();
            Ok(json!({"file":paths[0],"events":rows}))
        }
        [] => {
            let inputs: Vec<_> = paths.iter().zip(tails).enumerate().map(|(index, (path, tail))| {
                json!({"input":index + 1,"file":path,"lines_read":tail.lines_read,
                    "agent_rows":tail.agent_rows,"omitted_rows":tail.agent_rows - tail.rows.len(),
                    "events":tail.rows.into_iter().filter(|(_, row)| retained(row)).map(|(line, record)| json!({"line":line,"record":record})).collect::<Vec<_>>()})
            }).collect();
            Ok(json!({"inputs":inputs,"line_limit_per_input":options.lines,
                "limits":"Each selected file is validated to EOF and retains at most --lines selected-agent rows. Input order is not chronological order. Selection and schema validation do not authenticate the producer."}))
        }
        [kind, id] if matches!(kind.as_str(), "connection" | "request") => {
            let query = safeyolo_proxy::audit::pivot::Query {
                instance: options
                    .instance
                    .as_deref()
                    .ok_or("logs pivot requires --instance ID")?,
                runtime: options
                    .runtime
                    .as_deref()
                    .ok_or("logs pivot requires --runtime ID")?,
                kind,
                id,
                agent: options.agent.as_deref(),
                sandbox_run: options.sandbox_run.as_deref(),
                lines: options.lines,
            };
            let mut result = safeyolo_proxy::audit::pivot::read(&paths, tails, explicit, &query)?;
            if let Some(path) = &options.capture {
                let capture =
                    safeyolo_proxy::audit::pivot::capture::read(path, &mut result, &query);
                result["capture"] = capture;
            }
            Ok(result)
        }
        _ => Err(safeyolo_proxy::cli_spec::usage::LOGS.into()),
    }
}

fn show_log_listing(value: &Value) -> Result<(), Error> {
    println!("Retained NSM evidence (not live inventory)");
    for input in value["inputs"].as_array().into_iter().flatten() {
        println!(
            "Input {}: {}\n  Searched {} retained rows, physical lines {}..{}; {} selected-agent rows omitted ({} file rows read).",
            input["input"],
            context_json(&input["file"])?,
            input["retained_rows"],
            input["first_line"],
            input["last_line"],
            input["omitted_rows"],
            input["lines_read"]
        );
    }
    let search = &value["search"];
    println!(
        "Selected NSM records: {} distinct, {} duplicate copies, {} conflicting; {} non-NSM retained rows excluded.\n{}",
        search["distinct_nsm_records"],
        search["duplicate_nsm_rows"],
        search["conflicting_nsm_records"],
        search["non_nsm_rows"],
        text(&search["limits"])
    );
    let namespaces = value["namespaces"]
        .as_array()
        .ok_or("NSM listing unavailable")?;
    if namespaces.is_empty() {
        println!("No NSM records in the selected retained window.");
    }
    for namespace in namespaces {
        println!(
            "\nInstance: {} | Runtime: {}",
            context_json(&namespace["instance_id"])?,
            context_json(&namespace["runtime_id"])?
        );
        for group in namespace["agents"].as_array().into_iter().flatten() {
            println!(
                "Agent: {} | Context: {}",
                context_json(&group["agent"])?,
                text(&group["context"])
            );
            show_log_run(&group["sandbox_run"], &group["run_context"])?;
            for record in group["records"].as_array().into_iter().flatten() {
                show_log_record(record)?;
                println!(
                    "    Locations: {}",
                    log_record_locations(&record["locations"])
                );
                for reference in record["references"].as_array().into_iter().flatten() {
                    println!(
                        "    {} {} via {}",
                        text(&reference["kind"]),
                        context_json(&reference["id"])?,
                        text(&reference["field"])
                    );
                }
                if record.get("indicator").is_some() {
                    println!(
                        "    Indicator: {}",
                        escaped_log_text(text(&record["indicator"]["indicator_type"]))?
                    );
                }
            }
        }
    }
    println!(
        "{}",
        safeyolo_proxy::cli_spec::template("logs", "pivots", &[])
    );
    Ok(())
}

fn escaped_log_text(value: &str) -> Result<String, Error> {
    let encoded = context_json(&json!(value))?;
    // context_json always returns an ASCII JSON string for this scalar input.
    Ok(encoded[1..encoded.len() - 1].to_owned())
}

fn show_log_run(run: &Value, context: &Value) -> Result<(), Error> {
    print!("Run context: {}", escaped_log_text(text(context))?);
    if let Some(id) = run["run_id"].as_str() {
        print!(" | Sandbox run: {}", escaped_log_text(id)?);
    }
    if let Some(id) = run["agent_id"].as_str() {
        print!(" | Agent ID: {}", escaped_log_text(id)?);
    }
    println!();
    Ok(())
}

fn log_record_line(line: &Value) -> String {
    if let (Some(input), Some(line)) = (line["input"].as_u64(), line["line"].as_u64()) {
        format!("input {input} line {line}")
    } else {
        line.as_u64()
            .map(|line| line.to_string())
            .unwrap_or_else(|| "unavailable".into())
    }
}

fn log_record_locations(locations: &Value) -> String {
    let Some(locations) = locations.as_array() else {
        return "unavailable".into();
    };
    if locations.is_empty() {
        return "none".into();
    }
    locations
        .iter()
        .map(log_record_line)
        .collect::<Vec<_>>()
        .join(", ")
}

fn show_log_record(record: &Value) -> Result<(), Error> {
    print!(
        "  {}  {} - {}",
        escaped_log_text(text(&record["ts"]))?,
        escaped_log_text(text(&record["event"]))?,
        escaped_log_text(text(&record["summary"]))?
    );
    if let Some(agent) = record["agent"].as_str() {
        print!(" | Agent: {}", escaped_log_text(agent)?);
    }
    if let Some(decision) = record["decision"].as_str() {
        print!(" | Decision: {}", escaped_log_text(decision)?);
    }
    let details = &record["details"];
    match record["event"].as_str() {
        Some("traffic.flow") => {
            print!(
                " | Request: {} | Prepared HTTP: {} | Next hop HTTP: {}",
                escaped_log_text(text(&record["request_id"]))?,
                details["prepared_status"],
                details["upstream_status"],
            );
            for (label, key) in [("Route", "route"), ("CONNECT", "connect_request_id")] {
                if let Some(value) = details[key].as_str() {
                    print!(" | {label}: {}", escaped_log_text(value)?);
                }
            }
            if let Some(failure) = details
                .get("first_failure")
                .filter(|value| value.is_object())
            {
                print!(
                    "\n    First setup/header failure: {} / {} / {} | Hop HTTP: {} | Elapsed: {} ms",
                    escaped_log_text(text(&failure["component"]))?,
                    escaped_log_text(text(&failure["stage"]))?,
                    escaped_log_text(text(&failure["category"]))?,
                    failure["hop_status"],
                    failure["elapsed_ms"],
                );
            }
        }
        Some("network.connection") => {
            for (label, key) in [
                ("State", "state"),
                ("Error", "error"),
                ("Target", "requested_target"),
            ] {
                if let Some(value) = details[key].as_str() {
                    print!(" | {label}: {}", escaped_log_text(value)?);
                }
            }
            if let Some(progress) = details.get("socket_progress") {
                print!(
                    "\n    Socket totals: read {} B, wrote {} B | Last read/write: {}/{} ms | Read EOF: {} ms | Write shutdown: {} ms | Observed for: {} ms",
                    progress["read_bytes"],
                    progress["written_bytes"],
                    progress["last_read_ms"],
                    progress["last_write_ms"],
                    progress["read_eof_ms"],
                    progress["write_shutdown_ms"],
                    progress["elapsed_ms"],
                );
            }
        }
        Some("coord.send_received") => {
            print!(
                " | Attempt {}",
                escaped_log_text(text(&details["attempt_id"]))?
            );
        }
        Some("coord.publish_progress") => {
            if let Some(item) = safeyolo_audit_log::diagnostic::project(record) {
                print!("\n    {}", publication_summary(&item));
            }
        }
        Some("traffic.response_progress") => {
            print!(
                " | {} | Upstream HTTP: {} | Prepared HTTP: {}\n    Upstream body: {} B, {} | Downstream body: {} B, {} | Client receipt: {}\n    Headers: {} Unix ms | First/last data: {}/{} ms after headers | Last progress age: {} ms at observation",
                escaped_log_text(text(&details["phase"]))?,
                details["upstream_status"],
                details["prepared_status"],
                details["upstream_body_bytes"],
                escaped_log_text(text(&details["upstream_protocol"]))?,
                details["downstream_body_bytes"],
                escaped_log_text(text(&details["downstream_body"]))?,
                escaped_log_text(text(&details["client_receipt"]))?,
                details["headers_unix_ms"],
                details["first_data_ms"],
                details["last_data_ms"],
                details["last_progress_age_ms"],
            );
        }
        Some("security.network_guard.evaluated" | "security.credential_guard.evaluated") => {
            if let Some(outcome) = details["outcome"].as_str() {
                print!(" | Guard evaluation: {}", escaped_log_text(outcome)?);
            }
        }
        Some("traffic.request_outcome") => {
            if let Some(status) = details["status"].as_u64() {
                print!(" | HTTP status: {status}");
            }
            if let Some(request) = record["request_id"].as_str() {
                print!(" | Request: {}", escaped_log_text(request)?);
            }
        }
        _ => {}
    }
    println!();
    if let Some(id) = record["event_id"].as_str() {
        println!("    Event ID: {}", escaped_log_text(id)?);
    }
    Ok(())
}

fn show_log_pivot(value: &Value) -> Result<(), Error> {
    let query = &value["query"];
    let search = &value["search"];
    println!(
        "Local audit: {}\nInstance: {}\nRuntime: {}\n{}: {}\nAgent: {}",
        value["file"]
            .as_str()
            .map(safe)
            .unwrap_or_else(|| "explicitly selected files".into()),
        escaped_log_text(text(&query["instance_id"]))?,
        escaped_log_text(text(&query["runtime_id"]))?,
        escaped_log_text(text(&query["kind"]))?,
        escaped_log_text(text(&query["id"]))?,
        query["agent"]
            .as_str()
            .map(safe)
            .unwrap_or_else(|| "all".into())
    );
    if let Some(run) = query["sandbox_run_id"].as_str() {
        println!("Sandbox run selection: {}", escaped_log_text(run)?);
    }
    if let Some(inputs) = value["inputs"].as_array() {
        for input in inputs {
            println!("Input {}: {}", input["input"], safe(text(&input["file"])));
            println!(
                "  Searched {} retained rows, physical lines {}..{}; {} selected-agent rows omitted ({} file rows read).",
                input["retained_rows"],
                input["first_line"],
                input["last_line"],
                input["omitted_rows"],
                input["lines_read"]
            );
        }
        println!(
            "Total: {} retained copies, {} unique namespace records, {} duplicate copies, {} conflicting records; --lines {} per input.",
            search["retained_rows"],
            search["unique_namespace_rows"],
            search["duplicate_namespace_rows"],
            search["conflicting_namespace_rows"],
            search["line_limit_per_input"]
        );
    } else {
        println!(
            "Searched {} retained rows, physical lines {}..{}; {} selected-agent rows omitted by --lines {} ({} total file rows read).",
            search["retained_rows"],
            search["first_line"],
            search["last_line"],
            search["omitted_rows"],
            search["line_limit"],
            search["lines_read"]
        );
    }
    if let Some(notice) = search["notice"].as_str() {
        println!("{notice}");
    }
    for item in value["diagnoses"].as_array().into_iter().flatten() {
        let run = item["sandbox_run_id"]
            .as_str()
            .map_or_else(String::new, |id| format!(" (sandbox run {id})"));
        println!(
            "Recorded at {} for {}{run}\n  {}\n  {}",
            escaped_log_text(text(&item["ts"]))?,
            escaped_log_text(text(&item["agent"]))?,
            text(&item["conclusion"]),
            text(&item["next"])
        );
    }
    println!("{}", text(&search["limits"]));
    for correlation in value["correlations"].as_array().into_iter().flatten() {
        if correlation["warning"]["status"] == "investigate" {
            println!(
                "\nInvestigation warning: {}",
                escaped_log_text(text(&correlation["warning"]["reason"]))?
            );
        }
        println!(
            "\nPrompt exposure correlation from line {} ({}):",
            log_record_line(&correlation["exposure_line"]),
            text(&correlation["status"])
        );
        println!("{}", escaped_log_text(text(&correlation["reason"]))?);
        println!("{}", escaped_log_text(text(&correlation["meaning"]))?);
        println!(
            "Source indication: {} | Novelty evidence: {}",
            escaped_log_text(text(&correlation["source"]["status"]))?,
            escaped_log_text(text(&correlation["novelty_status"]))?
        );
        for (label, key) in [
            ("Source transport", "source_transport"),
            ("Model transport", "model_transport"),
        ] {
            println!(
                "{label}: {} - {}",
                escaped_log_text(text(&correlation[key]["status"]))?,
                escaped_log_text(text(&correlation[key]["reason"]))?
            );
        }
    }
    for entry in value["records"].as_array().into_iter().flatten() {
        println!(
            "\nLine {} ({}):",
            log_record_line(&entry["line"]),
            text(&entry["selection"])
        );
        show_log_run(&entry["sandbox_run"], &entry["run_context"])?;
        if let Some(locations) = entry.get("locations") {
            println!(
                "Locations: {}; conflicting copy or owner: {}",
                log_record_locations(locations),
                entry["conflicting"]
            );
        }
        show_log_record(&entry["record"])?;
    }
    if value["records"].as_array().is_some_and(Vec::is_empty) {
        println!("No related validated NSM records in the searched window.");
    }
    for link in value["links"].as_array().into_iter().flatten() {
        println!(
            "Link from line {} {} to {} {}: {} (supporting lines {})",
            log_record_line(&link["from_line"]),
            escaped_log_text(text(&link["field"]))?,
            escaped_log_text(text(&link["event"]))?,
            escaped_log_text(text(&link["connection_id"]))?,
            escaped_log_text(text(&link["status"]))?,
            log_record_locations(&link["record_lines"])
        );
        if let Some(lines) = link["conflicting_record_lines"]
            .as_array()
            .filter(|lines| !lines.is_empty())
        {
            println!(
                "  Conflicting supporting lines: {}",
                lines
                    .iter()
                    .map(log_record_line)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    if let Some(capture) = value.get("capture") {
        println!(
            "\nSelected capture metadata ({}):",
            text(&capture["status"])
        );
        println!("File: {}", escaped_log_text(text(&capture["file"]))?);
        println!(
            "Scan: {}",
            escaped_log_text(text(&capture["scan"]["status"]))?
        );
        if let Some(reason) = capture["scan"]["reason"].as_str() {
            println!("{}", escaped_log_text(reason)?);
        }
        if let Some(reason) = capture["reason"].as_str() {
            println!("{}", escaped_log_text(reason)?);
        }
        println!(
            "Retained observations: {} | Runtime loss records: {}\nOmitted observations: {} | Omitted loss records: {}",
            capture["observations"].as_array().map_or(0, Vec::len),
            capture["loss"].as_array().map_or(0, Vec::len),
            capture["omitted_connection_observations"],
            capture["omitted_runtime_loss_records"]
        );
        println!("{}", escaped_log_text(text(&capture["limits"]))?);
    }
    println!(
        "\nSelect --json for complete original records, attribution, links and capture metadata."
    );
    Ok(())
}

async fn state(root: &Path, agent: &str) -> Result<Value, Error> {
    let selected = selected_agent(root, agent)?;
    let inventory = admin(root, "/admin/agents", Method::GET, Value::Null).await?;
    inventory["agents"]
        .as_array()
        .ok_or("agent inventory unavailable")?
        .iter()
        .find(|current| current["name"] == agent && current["agent_id"] == selected["agent_id"])
        .cloned()
        .ok_or_else(|| "selected agent identity is no longer in the live inventory".into())
}

async fn diagnose(root: &Path, options: &Options) -> Result<Value, Error> {
    let config = native_config::read(&host_platform::config_path())?;
    let local = config
        .policy_file
        .as_ref()
        .ok_or("policy path is unavailable")?;
    let policy = match safeyolo_proxy::policy::Policy::from_native_path(local) {
        Ok(_) => "valid".to_owned(),
        Err(error) => format!("invalid: {error}"),
    };
    let active = match admin(root, "/admin/policy/baseline", Method::GET, Value::Null).await {
        Ok(value) => {
            json!({"available":true,"status":value["status"],"saved_matches_active":value["saved_matches_active"]})
        }
        Err(error) => {
            json!({"available":false,"error":safe(&error.to_string()),"guidance":"Local logs remain available. Restore the Admin API, then read policy show; active state is unverified."})
        }
    };
    let mut value = json!({"root":root,"local_policy":policy,"admin":active,"audit_log":config.audit_log_path,
            "diagnostic_commands":safeyolo_host_lifecycle::host_commands::diagnostic_commands(options.agent.as_deref())});
    if let Some(name) = &options.agent {
        validate_name(name)?;
        let last = root.join("agents").join(name).join("current-launch.json");
        match std::fs::read(last) {
            Ok(bytes) => {
                let record: Value = serde_json::from_slice(&bytes)?;
                value["last_recorded_launch"] = json!({"agent":name,"agent_id":record["agent_id"],"state":record["state"],"exit_code":record["exit_code"],"live_state_verified":false});
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                value["last_recorded_launch"] = json!({"available":false})
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(value)
}

async fn helper(options: &Options) -> Result<Value, Error> {
    let parts = options
        .positional
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let token = options
        .token
        .as_deref()
        .unwrap_or(Path::new("/app/agent_token"));
    if parts.as_slice() == ["list"] {
        return native_client::helper(
            options.socket.as_deref(),
            token,
            "/approvals",
            Method::GET,
            Value::Null,
        )
        .await;
    }
    let [operation, id] = parts.as_slice() else {
        return Err(safeyolo_proxy::cli_spec::usage::HELPER.into());
    };
    if !safeyolo_proxy::approvals::pending::valid_id(id) {
        return Err("invalid request ID".into());
    }
    let token = options
        .token
        .as_deref()
        .unwrap_or(Path::new("/app/agent_token"));
    let approval = format!("/approvals/{}", encoded(id));
    let path = if *operation == "diagnostic" {
        format!("/explain?request_id={}", encoded(id))
    } else {
        approval.clone()
    };
    if matches!(*operation, "context" | "respond") {
        let path = format!("{approval}/context");
        let current = native_client::helper(
            options.socket.as_deref(),
            token,
            &path,
            Method::GET,
            Value::Null,
        )
        .await?;
        if *operation == "context" {
            return Ok(current);
        }
        let reason = options
            .reason
            .as_ref()
            .ok_or("respond requires --reason; context is untrusted text")?;
        return native_client::helper(
            options.socket.as_deref(),
            token,
            &path,
            Method::POST,
            json!({"context_id":current["context"]["context_id"],"context":{"reason":reason}}),
        )
        .await;
    }
    if matches!(*operation, "approve" | "reject" | "defer") {
        return native_client::helper(options.socket.as_deref(),token,&format!("{approval}/resolve"),Method::POST,
            json!({"decision":operation,"delegation":options.delegation.as_deref().ok_or("review decision requires --delegation NAME")?,
                "option":options.option.as_deref().ok_or("review decision requires --option from the canonical choices")?})).await;
    }
    if !matches!(*operation, "show" | "diagnostic" | "prepare") {
        return Err("Helper supports show, diagnostic, prepare, context and respond".into());
    }
    let read = native_client::helper(
        options.socket.as_deref(),
        token,
        &path,
        Method::GET,
        Value::Null,
    )
    .await?;
    if *operation != "prepare" {
        return Ok(read);
    }
    let reason = options
        .reason
        .as_ref()
        .ok_or("prepare requires --reason; the reason is untrusted text")?;
    if read["status"] != "pending" {
        return Err("request is no longer pending; read canonical state".into());
    }
    native_client::helper(
        options.socket.as_deref(),
        token,
        &format!("{approval}/prepare"),
        Method::POST,
        json!({"action":read["action"],"reason":reason}),
    )
    .await
}

async fn attach(root: &Path, agent: &str) -> Result<(), Error> {
    let current = state(root, agent).await?;
    if current["attachable"] != true {
        return Err(
            "the selected agent has no existing attachable terminal; use state or logs".into(),
        );
    }
    // #817 owns this fixed native transport. Do not derive argv from evidence,
    // implement another terminal owner, or fall back to the Python CLI.
    let status = tokio::process::Command::new(std::env::current_exe()?)
        .arg("--config")
        .arg(host_platform::config_path())
        .args(["agent", "attach", agent])
        .status()
        .await?;
    if !status.success() {
        return Err("terminal attachment failed or is unavailable; the selected target is retained. #817 owns the host attach operation".into());
    }
    Ok(())
}

async fn inspect(root: &Path, options: &Options) -> Result<(), Error> {
    if !std::io::stdin().is_terminal() {
        return Err(
            "inspect requires a terminal; use direct commands with explicit --agent and --json"
                .into(),
        );
    }
    let mut agents = configured_agents()?;
    if let Some(factory) = &options.factory {
        let names = factory_agents(root, factory)?;
        agents.retain(|agent| names.iter().any(|name| agent["name"] == *name));
    }
    if agents.is_empty() {
        return Err("no configured agents in this workflow".into());
    }
    let mut selected = options.agent.clone();
    if selected
        .as_ref()
        .is_some_and(|name| !agents.iter().any(|agent| agent["name"] == *name))
    {
        return Err("selected agent is not in this workflow".into());
    }
    loop {
        let mut retry = false;
        let mut observed = Value::Null;
        let prompt = if let Some(name) = selected.as_deref() {
            let agent = safeyolo_proxy::host_agents::list()?
                .into_iter()
                .find(|agent| agent.name == name)
                .ok_or("Selected agent is no longer configured.")?;
            observed = safeyolo_host_lifecycle::host_lifecycle::runtime(&agent).await?;
            retry = observed["runtime_state"] == "running"
                && matches!(
                    observed["agent_state"].as_str(),
                    Some("stopped" | "failed" | "exited")
                );
            let pending = pending(root, Some(name))
                .await
                .ok()
                .and_then(|value| {
                    value["approvals"]
                        .as_array()
                        .map(|items| items.len().to_string())
                })
                .unwrap_or_else(|| "unavailable".into());
            println!(
                "{}",
                safeyolo_proxy::cli_spec::template(
                    "inspect",
                    "menu",
                    &[
                        ("name", name),
                        (
                            "sandbox",
                            &safeyolo_proxy::operator_output::text(&observed["runtime_state"])
                        ),
                        (
                            "agent_state",
                            &safeyolo_proxy::operator_output::text(&observed["agent_state"])
                        ),
                        ("pending", &pending)
                    ]
                )
            );
            if retry {
                println!(
                    "{}",
                    safeyolo_proxy::cli_spec::template("inspect", "retry", &[])
                );
            }
            safeyolo_proxy::cli_spec::template("inspect", "prompt", &[])
        } else {
            println!(
                "{}",
                safeyolo_proxy::cli_spec::template("inspect", "choose", &[])
            );
            for (index, agent) in agents.iter().enumerate() {
                println!("  {}  {}", index + 1, safe(text(&agent["name"])));
            }
            safeyolo_proxy::cli_spec::template("inspect", "selection", &[])
        };
        let mut input = String::new();
        if safeyolo_proxy::terminal_input::read_line(&mut input, || {
            print!("{prompt}");
            std::io::stdout().flush()
        })? == 0
        {
            break;
        }
        let (command, rest) = input
            .trim()
            .split_once(' ')
            .map_or((input.trim(), ""), |(command, rest)| (command, rest.trim()));
        if matches!(command, "quit" | "q") {
            break;
        }
        if command == "back" {
            selected = None;
            continue;
        }
        if command == "select" || selected.is_none() {
            let choice = if command == "select" { rest } else { command };
            if let Some(agent) = choice
                .parse::<usize>()
                .ok()
                .and_then(|index| index.checked_sub(1))
                .and_then(|index| agents.get(index))
                .or_else(|| agents.iter().find(|agent| agent["name"] == choice))
            {
                selected = agent["name"].as_str().map(str::to_owned);
            } else {
                eprintln!("Agent is unavailable in this workflow.");
            }
            continue;
        }
        let command = match command {
            "a" => "review",
            "d" => "diagnostics",
            "l" => "logs",
            "t" => "traffic",
            "r" if retry => "retry",
            other => other,
        };
        let Some(name) = selected.as_deref() else {
            eprintln!("Select an agent once.");
            continue;
        };
        let result: Result<(), Error> = async {
            let local = Options {
                agent: Some(name.into()),
                lines: options.lines,
                ..Options::default()
            };
            match command {
                "retry" => {
                    let agent = safeyolo_proxy::host_agents::list()?.into_iter().find(|agent| agent.name == name).ok_or("Selected agent is no longer configured.")?;
                    let current = safeyolo_host_lifecycle::host_lifecycle::runtime(&agent).await?;
                    if current["run_id"] != observed["run_id"] || current["launch_id"] != observed["launch_id"] || current["agent_state"] != observed["agent_state"] { return Err("Agent state changed. No retry started; review its current state.".into()); }
                    let result = Box::pin(safeyolo_host_lifecycle::host_commands::run(host_platform::config_path(), &["agent".into(), "start".into(), name.into(), "--background".into()])).await?;
                    if result == 0 { Ok(()) } else { Err("The coding harness did not report a successful start; inspect its current state before retrying.".into()) }
                }
                "state" => safeyolo_host_lifecycle::host_commands::print(&state(root, name).await?),
                "diagnostics" => {
                    let current = safeyolo_proxy::host_agents::list()?;
                    let agent = current.iter().find(|agent| agent.name == *name).ok_or("selected agent is no longer configured")?;
                    safeyolo_host_lifecycle::host_commands::print(&safeyolo_host_lifecycle::host_commands::diagnostics(agent).await?)
                }
                "doctor" => {
                    let code = Box::pin(safeyolo_host::run_host(&host_platform::config_path(), &["doctor".into()])).await?;
                    if code == 0 { Ok(()) } else { Err("doctor reported a failed check; follow its findings".into()) }
                }
                "traffic" => show_operator_result("traffic",
                    &flows(
                        root,
                        &Options {
                            filter: rest.into(),
                            ..local
                        },
                    )
                    .await?,
                ),
                "show" | "body" | "websocket" | "message" | "export" => {
                    let mut parts = vec![command.to_owned()];
                    if command == "export" {
                        parts.extend(rest.splitn(3, ' ').map(str::to_owned));
                    } else {
                        parts.extend(rest.split_whitespace().map(str::to_owned));
                    }
                    let mut evidence = Options::parse(&parts)?;
                    evidence.agent = Some(name.into());
                    print_json(&traffic(root, &evidence).await?)
                }
                "pending" => show_operator_result("approvals", &pending(root, Some(name)).await?),
                "approval" => show_approval(&approval(root, rest, Some(name)).await?),
                "explain" => {
                    let parts: Vec<_> = rest.split_whitespace().map(str::to_owned).collect();
                    let explanation = Options::parse(&parts)?;
                    let [id] = explanation.positional.as_slice() else {
                        return Err("explain requires ID [--option ID]".into());
                    };
                    show_explanation(
                        &explain(root, id, Some(name), explanation.option.as_deref()).await?,
                    )
                }
                "review" => review_pending(root, name).await,
                "ask" | "context" => show_context(
                    &approval_context(root, rest.trim(), Some(name), command == "ask").await?,
                ),
                "approve" | "reject" => {
                    let view = approval(root, rest, Some(name)).await?;
                    show_approval(&view)?;
                    show_approval_outcome(&resolve_preview(root, &view, command, Some(name), None).await?)
                }
                "share" => {
                    let (id, helper) = rest.split_once(' ').ok_or("share requires ID HELPER")?;
                    print_json(&share(root, id, helper.trim(), Some(name)).await?)
                }
                "logs" => show_operator_result("logs", &logs(root, &local)?),
                "receipts" => support::run(root,&Options { positional:vec!["receipts".into()],..local }).await,
                "receipt" | "recover" => support::run(root,&Options { positional:vec![command.into(),rest.into()],..local }).await,
                "verify" | "notices" => {
                    let mut parts: Vec<_> = rest.split_whitespace().map(str::to_owned).collect();
                    let count = if command=="verify" {2}else{0};
                    if parts.len() < count || parts.len()>count+1 {return Err("use verify GRANT TARGET [HOME] or notices [HOME] with the selected support agent".into());}
                    let home = (parts.len()>count).then(|| parts.pop().unwrap());
                    parts.insert(0,command.into());
                    support::run(root,&Options {positional:parts,home,..local}).await
                }
                "diagnose" => show_operator_result("diagnose", &diagnose(root, &local).await?),
                "attach" => attach(root, name).await,
                _ => Err("unknown inspect action".into()),
            }
        }
        .await;
        if let Err(error) = result {
            eprintln!("Unavailable: {}", safe(&error.to_string()));
        }
    }
    Ok(())
}

pub async fn run(config: &Path, args: &[String]) -> Result<(), Error> {
    let root = config
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    host_platform::in_config(config.to_owned(), run_inner(root, args)).await
}

async fn run_inner(root: &Path, args: &[String]) -> Result<(), Error> {
    if args[0] == "configure" {
        return configure::run(root, &args[1..]).await;
    }
    if args.iter().any(|arg| arg == "--help") {
        println!("{}", help(&args[0]));
        return Ok(());
    }
    if args[0] == "observations" {
        return observations::run(&args[1..]).await;
    }
    let mut options = Options::parse(&args[1..])?;
    options.json |= safeyolo_proxy::operator_output::json_requested();
    if args[0] != "logs"
        && (options.raw_log
            || ["event", "request-id", "severity"]
                .iter()
                .any(|key| options.scope.contains_key(*key)))
    {
        return Err("These event filters apply to logs.".into());
    }
    if args[0] == "traffic" && options.positional == ["follow"] {
        return follow::run(&options).await;
    }
    if args[0] == "resources" {
        let stream = match options
            .positional
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            [] => None,
            ["stream", name] => Some((*name).to_owned()),
            _ => {
                return Err(safeyolo_proxy::cli_spec::usage::RESOURCES.into());
            }
        };
        let mut path = format!(
            "/admin/resources?deep={}&offset={}",
            options.deep || stream.is_some(),
            options.offset
        );
        if let Some(stream) = &stream {
            path.push_str(&format!("&stream={}", encoded(stream)));
        }
        let value = admin(root, &path, Method::GET, Value::Null).await?;
        if options.json {
            return print_json(&value);
        }
        if options.deep || stream.is_some() {
            resources::show(&value);
        } else {
            resources::summary(&value);
        }
        return Ok(());
    }
    if args[0] == "support" && support::handles(&options) {
        return support::run(root, &options).await;
    }
    let value = match args[0].as_str() {
        "inspect" => return inspect(root, &options).await,
        "traffic" => traffic(root, &options).await?,
        "logs" => logs(root, &options)?,
        "diagnose" => diagnose(root, &options).await?,
        "support" => match options
            .positional
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["grants"] => admin(root, "/admin/support-grants", Method::GET, Value::Null).await?,
            [
                operation @ ("preview" | "apply" | "revoke" | "report"),
                name,
            ] => {
                let input = options
                    .files
                    .last()
                    .ok_or("support grant requires --file PROPOSAL.json")?;
                let proposal = serde_json::from_slice(&std::fs::read(input)?)?;
                admin(
                    root,
                    &format!("/admin/support-grants/{}/{operation}", encoded(name)),
                    Method::POST,
                    proposal,
                )
                .await?
            }
            _ => {
                return Err(safeyolo_proxy::cli_spec::usage::SUPPORT.into());
            }
        },
        "helper" => helper(&options).await?,
        "approvals" => {
            match options
                .positional
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice()
            {
                ["review"] => {
                    return review_pending(
                        root,
                        options
                            .agent
                            .as_deref()
                            .ok_or("approval review requires --agent NAME")?,
                    )
                    .await;
                }
                ["delegations"] => {
                    admin(
                        root,
                        "/admin/approval-delegations",
                        Method::GET,
                        Value::Null,
                    )
                    .await?
                }
                [
                    "delegation",
                    operation @ ("preview" | "check" | "apply" | "revoke"),
                    name,
                ] => {
                    let input = options
                        .files
                        .last()
                        .ok_or("delegation requires --file PROPOSAL.json")?;
                    let proposal: Value = serde_json::from_slice(&std::fs::read(input)?)?;
                    let operation = if *operation == "check" {
                        "preview"
                    } else {
                        operation
                    };
                    admin(
                        root,
                        &format!("/admin/approval-delegations/{}/{operation}", encoded(name)),
                        Method::POST,
                        proposal,
                    )
                    .await?
                }
                [] | ["list"] => pending(root, options.agent.as_deref()).await?,
                ["show", id] => approval(root, id, options.agent.as_deref()).await?,
                ["narrow-diagnostics", id] => {
                    let input = options
                        .files
                        .last()
                        .ok_or("diagnostic narrowing requires --file SELECTION.json")?;
                    let selection = serde_json::from_slice(&std::fs::read(input)?)?;
                    admin(
                        root,
                        &format!("/admin/approvals/{}/diagnostic-selection", encoded(id)),
                        Method::POST,
                        selection,
                    )
                    .await?
                }
                [command @ ("ask" | "context"), id] => {
                    approval_context(root, id, options.agent.as_deref(), *command == "ask").await?
                }
                ["explain", id] => {
                    explain(
                        root,
                        id,
                        options.agent.as_deref(),
                        options.option.as_deref(),
                    )
                    .await?
                }
                [decision @ ("approve" | "reject"), id] => {
                    resolve_with_option(
                        root,
                        id,
                        decision,
                        options.agent.as_deref(),
                        options.option.as_deref(),
                        options.until.as_deref(),
                        options.for_work.as_deref(),
                        options.json,
                    )
                    .await?
                }
                ["share", id] => {
                    share(
                        root,
                        id,
                        options
                            .helper
                            .as_deref()
                            .ok_or("share requires --helper NAME")?,
                        options.agent.as_deref(),
                    )
                    .await?
                }
                _ => return Err(safeyolo_proxy::cli_spec::usage::APPROVALS.into()),
            }
        }
        _ => return Err(safeyolo_proxy::cli_spec::usage::INSPECT.into()),
    };
    if args[0] == "logs" && options.raw_log && !options.json {
        if let Some(events) = value["events"].as_array() {
            for event in events {
                println!(
                    "{}",
                    crate::coord_operator::signals::json_text(event)?.trim_end()
                );
            }
        }
        for input in value["inputs"].as_array().into_iter().flatten() {
            for event in input["events"].as_array().into_iter().flatten() {
                println!(
                    "{}",
                    crate::coord_operator::signals::json_text(&event["record"])?.trim_end()
                );
            }
        }
        Ok(())
    } else if value.get("context").is_some() && value["trust"] == "untrusted" {
        if options.json {
            println!("{}", context_json(&value)?);
            Ok(())
        } else {
            show_context(&value)
        }
    } else if args[0] == "logs" && value.get("namespaces").is_some() {
        if options.json {
            println!("{}", context_json(&value)?);
            Ok(())
        } else {
            show_log_listing(&value)
        }
    } else if args[0] == "logs" && !options.json && value.get("query").is_some() {
        show_log_pivot(&value)
    } else if args[0] == "helper" {
        if options.json {
            print_json(&value)
        } else {
            let operation = options.positional.first().map(String::as_str).unwrap_or("");
            show_helper_result(operation, &value)
        }
    } else if !options.json && value.get("why_stopped").is_some() {
        show_explanation(&value)
    } else if !options.json && value.get("acknowledgment").is_some() {
        print!(
            "{}",
            render_authority_preview(args[0] == "support", &value)?
        );
        Ok(())
    } else if !options.json && value.get("impact_summary").is_some() {
        print!("{}", render_authority_report(&value));
        Ok(())
    } else if !options.json && value["revoked"] == true {
        print!("{}", render_revocation_result(args[0] == "support", &value));
        Ok(())
    } else if !options.json && (value.get("grants").is_some() || value.get("delegations").is_some())
    {
        print!("{}", render_authority_list(&value)?);
        Ok(())
    } else if args[0] == "approvals" && !options.json && value.get("action").is_some() {
        if matches!(
            options.positional.first().map(String::as_str),
            Some("approve" | "reject")
        ) {
            show_approval_outcome(&value)
        } else {
            show_approval(&value)
        }
    } else if options.json {
        print_json(&value)
    } else {
        show_operator_result(&args[0], &value)
    }
}

pub(super) fn principal_label_map(
    value: &Value,
) -> std::collections::BTreeMap<(String, String), String> {
    let mut map = std::collections::BTreeMap::new();
    for owner in value["authority"]["considered"]["snapshots"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let fallback_inst = owner["owner_instance_id"]
            .as_str()
            .or_else(|| owner["owner"]["instance_id"].as_str())
            .unwrap_or("")
            .to_owned();
        for binding in owner["bindings"].as_array().into_iter().flatten() {
            let inst = binding["principal"]["instance_id"]
                .as_str()
                .unwrap_or(&fallback_inst);
            if let (Some(id), Some(name)) = (
                binding["principal"]["agent_id"].as_str(),
                binding["name"].as_str(),
            ) && !name.is_empty()
            {
                map.insert((inst.to_owned(), id.to_owned()), name.to_owned());
            }
        }
    }
    for container in [&value["before"], &value["after"]] {
        let inst = container["instance_id"].as_str().unwrap_or("").to_owned();
        if let (Some(id), Some(name)) = (
            container["support"]["agent_id"].as_str(),
            container["support"]["name"].as_str(),
        ) {
            let support_inst = container["support_instance_id"]
                .as_str()
                .unwrap_or(&inst)
                .to_owned();
            map.insert((support_inst, id.to_owned()), name.to_owned());
        }
        for list_key in ["targets", "reviewers", "beneficiaries"] {
            for agent in container[list_key].as_array().into_iter().flatten() {
                if let (Some(id), Some(name)) = (agent["agent_id"].as_str(), agent["name"].as_str())
                {
                    let agent_inst = agent["instance_id"].as_str().unwrap_or(&inst).to_owned();
                    map.insert((agent_inst, id.to_owned()), name.to_owned());
                }
            }
        }
    }
    map
}

pub(super) fn format_principal_ref(
    node: &Value,
    local_owner: Option<&str>,
    names: &std::collections::BTreeMap<(String, String), String>,
) -> String {
    let inst = node["instance_id"].as_str().unwrap_or("");
    let id = node["agent_id"].as_str().unwrap_or("");
    let name = node["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| names.get(&(inst.to_owned(), id.to_owned())).cloned());
    match (name, local_owner) {
        (Some(n), Some(local)) if inst.is_empty() || inst == local => safe(&n),
        (Some(n), _) if !inst.is_empty() => format!("{}@{}", safe(&n), safe(inst)),
        (Some(n), _) => safe(&n),
        (None, _) if !inst.is_empty() && !id.is_empty() => {
            format!("{}:{}", safe(inst), safe(id))
        }
        (None, _) => safe(if !id.is_empty() { id } else { "unknown" }),
    }
}

pub(super) fn replace_principal_uuids(
    text_in: &str,
    local_owner: Option<&str>,
    names: &std::collections::BTreeMap<(String, String), String>,
) -> String {
    let mut rendered = text_in.to_owned();
    for ((inst, id), name) in names {
        let raw_pair = format!("{inst}:{id}");
        let label = match local_owner {
            Some(local) if inst == local => name.clone(),
            _ => format!("{name}@{inst}"),
        };
        if rendered.contains(&raw_pair) {
            rendered = rendered.replace(&raw_pair, &label);
        }
    }
    safe(&rendered)
}

fn format_independent_access_item(item: &Value) -> Option<String> {
    if let Some(s) = item.as_str().filter(|s| !s.is_empty()) {
        return Some(safe(s));
    }
    let obj = item.as_object()?;
    let beneficiary = obj
        .get("beneficiary")
        .and_then(|b| b["name"].as_str().or_else(|| b["agent_id"].as_str()))
        .map(safe);
    let kind = obj
        .get("type")
        .and_then(Value::as_str)
        .map(|s| safe(&s.replace('_', " ")));
    let mut subject = Vec::new();
    if let Some(b) = beneficiary {
        subject.push(b);
    }
    if let Some(k) = kind {
        subject.push(k);
    }
    if let Some(host) = obj.get("host").and_then(Value::as_str) {
        let port = obj
            .get("port")
            .and_then(Value::as_u64)
            .map(|p| format!(":{p}"))
            .unwrap_or_default();
        let action = obj
            .get("action")
            .and_then(Value::as_str)
            .map(|a| format!(" ({})", safe(a)))
            .unwrap_or_default();
        subject.push(format!("{}{port}{action}", safe(host)));
    }
    if let Some(service) = obj.get("service").and_then(Value::as_str) {
        let cap = obj
            .get("capability")
            .and_then(Value::as_str)
            .map(|c| format!("/{}", safe(c)))
            .unwrap_or_default();
        subject.push(format!("{}{cap}", safe(service)));
    }
    if let Some(room) = obj.get("room_id").and_then(Value::as_str) {
        subject.push(format!("room {}", safe(room)));
    }
    let detail = if let Some(effect) = obj.get("independent_effect_at_example_root_path")
        && !effect.is_null()
    {
        if let Some(decision) = effect["decision"].as_str() {
            Some(format!("existing policy decision: {}", safe(decision)))
        } else {
            effect.as_str().map(safe)
        }
    } else if let Some(access) = obj.get("independent_access") {
        if let Some(s) = access.as_str().filter(|s| !s.is_empty()) {
            Some(safe(s))
        } else if let Some(basis) = access.as_object() {
            let parts: Vec<String> = basis
                .iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        safe(&k.replace('_', " ")),
                        safeyolo_proxy::operator_output::text(v)
                    )
                })
                .collect();
            (!parts.is_empty()).then(|| parts.join(", "))
        } else {
            None
        }
    } else {
        obj.get("summary")
            .or_else(|| obj.get("explanation"))
            .and_then(Value::as_str)
            .map(safe)
    };
    let head = subject.join(" — ");
    match (head.is_empty(), detail) {
        (false, Some(d)) => Some(format!("{head}: {d}")),
        (false, None) => Some(head),
        (true, Some(d)) => Some(d),
        (true, None) => None,
    }
}

pub(super) fn render_independent_access(out: &mut String, remaining: &Value) {
    use std::fmt::Write;
    if remaining.is_null() {
        return;
    }
    if let Some(items) = remaining.as_array() {
        let lines: Vec<String> = items
            .iter()
            .filter_map(format_independent_access_item)
            .collect();
        if lines.is_empty() {
            return;
        }
        let _ = writeln!(out, "\nIndependent access remaining after revocation:");
        for line in lines {
            let _ = writeln!(out, "  • {line}");
        }
    } else if let Some(line) = format_independent_access_item(remaining) {
        let _ = writeln!(out, "\nIndependent access remaining after revocation:");
        let _ = writeln!(out, "  • {line}");
    }
}

fn render_revocation_result(is_support: bool, value: &Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let kind = if is_support {
        "Support grant"
    } else {
        "Approval delegation"
    };
    let name = value["name"].as_str().map(safe).unwrap_or_default();
    let _ = writeln!(out, "{kind} {name} revoked.");
    if let Some(prev) = value["previous_revision"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "  Previous revision: {}", safe(prev));
    }
    if let Some(state) = value["audit_status"]["state"]
        .as_str()
        .filter(|s| !matches!(*s, "recorded" | "delivered" | "complete"))
    {
        let _ = writeln!(out, "  Audit delivery: {}", safe(state));
    } else if let Some(status) = value["audit_status"]
        .as_str()
        .filter(|s| !s.is_empty() && !matches!(*s, "recorded" | "delivered" | "complete"))
    {
        let _ = writeln!(out, "  Audit delivery: {}", safe(status));
    }
    out
}

fn render_authority_preview(is_support: bool, value: &Value) -> Result<String, Error> {
    use std::fmt::Write;
    let mut out = String::new();
    if let Some(record_value) = value.get("decision_record").filter(|v| v.is_object())
        && let Ok(record) = serde_json::from_value::<safeyolo_proxy::decision_record::DecisionRecord>(
            record_value.clone(),
        )
    {
        out.push_str(&safeyolo_proxy::operator_output::render_decision_tier1(
            &record,
        ));
    } else {
        let kind = if is_support {
            "Support grant"
        } else {
            "Approval delegation"
        };
        let approvals = !is_support;
        let _ = writeln!(out, "{kind}: {}", safe(text(&value["name"])));
        if let Some(rev) = value["revision"].as_str().filter(|s| !s.is_empty()) {
            let _ = writeln!(out, "  Revision: {}", safe(rev));
        }
        if !value["before"].is_null() {
            let _ = writeln!(out, "\nBefore");
            out.push_str(&configure::format_record(
                &value["before"],
                approvals,
                "  ",
            )?);
        } else {
            let _ = writeln!(out, "\nBefore: not configured");
        }
        if !value["after"].is_null() {
            let _ = writeln!(out, "\nAfter");
            out.push_str(&configure::format_record(&value["after"], approvals, "  ")?);
        } else {
            let _ = writeln!(out, "\nAfter: removed");
        }
    }

    let warnings: Vec<&str> = value["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    if !warnings.is_empty() {
        let _ = writeln!(out, "\nAcknowledge:");
        for warning in warnings {
            let _ = writeln!(out, "  • {}", safe(warning));
        }
    }

    if let Some(summary) = value["impact_summary"].as_str().filter(|s| !s.is_empty()) {
        let local_owner = value["after"]["instance_id"]
            .as_str()
            .or_else(|| value["before"]["instance_id"].as_str());
        let names = principal_label_map(value);
        let _ = writeln!(out, "\nAuthority impact: {}", safe(summary));
        for effect in value["authority"]["considered"]["added"]
            .as_array()
            .into_iter()
            .flatten()
            .take(8)
        {
            let who = format_principal_ref(&effect["controller"], local_owner, &names);
            let explanation =
                replace_principal_uuids(text(&effect["explanation"]), local_owner, &names);
            let _ = writeln!(out, "  Added or changed effect for {who}: {explanation}");
        }
        for conflict in value["authority"]["considered"]["after"]["common_control"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let controller = format_principal_ref(&conflict["controller"], local_owner, &names);
            let reviewer = format_principal_ref(&conflict["reviewer"], local_owner, &names);
            let beneficiary = format_principal_ref(&conflict["beneficiary"], local_owner, &names);
            let _ = writeln!(
                out,
                "  Reviewer conflict: {controller} controls both reviewer {reviewer} and beneficiary {beneficiary}"
            );
        }
        if let Some(report_id) = value["authority"]["considered"]["report_id"]
            .as_str()
            .filter(|s| !s.is_empty())
        {
            let _ = writeln!(
                out,
                "  Report: {} (use --json for full paths)",
                safe(report_id)
            );
        }
    }
    if let Some(remaining) = value.get("independent_access") {
        render_independent_access(&mut out, remaining);
    }
    Ok(out)
}

fn render_authority_report(value: &Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let considered = &value["authority"]["considered"];
    let local_owner = considered["snapshots"]
        .as_array()
        .and_then(|s| s.first())
        .and_then(|first| first["owner_instance_id"].as_str());
    let names = principal_label_map(value);
    let _ = writeln!(out, "Authority report");
    if let Some(summary) = value["impact_summary"].as_str().filter(|s| !s.is_empty()) {
        let _ = writeln!(out, "  Summary: {}", safe(summary));
    }
    if considered.get("added").is_some_and(Value::is_null) {
        let _ = writeln!(
            out,
            "  Warning: evaluation budget reached; effect delta is incomplete."
        );
    } else {
        for effect in considered["added"].as_array().into_iter().flatten().take(8) {
            let who = format_principal_ref(&effect["controller"], local_owner, &names);
            let explanation =
                replace_principal_uuids(text(&effect["explanation"]), local_owner, &names);
            let _ = writeln!(out, "  + {who}: {explanation}");
        }
    }
    for effect in considered["removed"]
        .as_array()
        .into_iter()
        .flatten()
        .take(8)
    {
        let who = format_principal_ref(&effect["controller"], local_owner, &names);
        let explanation =
            replace_principal_uuids(text(&effect["explanation"]), local_owner, &names);
        let _ = writeln!(out, "  - {who}: {explanation}");
    }
    for conflict in considered["after"]["common_control"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let controller = format_principal_ref(&conflict["controller"], local_owner, &names);
        let reviewer = format_principal_ref(&conflict["reviewer"], local_owner, &names);
        let beneficiary = format_principal_ref(&conflict["beneficiary"], local_owner, &names);
        let _ = writeln!(
            out,
            "  ! Reviewer conflict: {controller} controls both reviewer {reviewer} and beneficiary {beneficiary}"
        );
    }
    for gap in considered["unresolved_frontier"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let detail = gap
            .as_str()
            .or_else(|| gap["reason"].as_str())
            .map(safe)
            .unwrap_or_else(|| safeyolo_proxy::operator_output::text(gap));
        let _ = writeln!(out, "  ? Unresolved frontier: {detail}");
    }
    if let Some(report_id) = considered["report_id"].as_str().filter(|s| !s.is_empty()) {
        let _ = writeln!(
            out,
            "  Report: {} (use --json for full paths)",
            safe(report_id)
        );
    }
    out
}

fn render_authority_list(value: &Value) -> Result<String, Error> {
    use std::fmt::Write;
    let approvals = value.get("delegations").is_some();
    let rows = value[if approvals { "delegations" } else { "grants" }]
        .as_array()
        .ok_or("authority list unavailable")?;
    let mut out = String::new();
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "No configured {}.",
            if approvals {
                "approval delegations"
            } else {
                "support grants"
            }
        );
        return Ok(out);
    }
    for (idx, row) in rows.iter().enumerate() {
        if idx > 0 {
            let _ = writeln!(out);
        }
        let status = if row["active"] == true {
            "active"
        } else {
            row["status"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("inactive")
        };
        let _ = writeln!(out, "{} ({})", safe(text(&row["name"])), safe(status));
        out.push_str(&configure::format_record(
            &row[if approvals { "delegation" } else { "grant" }],
            approvals,
            "  ",
        )?);
        let target_rows = support::format_binding_rows(&row["target_status"], "name");
        let any_inactive_target = target_rows.iter().any(|r| r[1] != "active");
        if !target_rows.is_empty() {
            let summary: Vec<String> = target_rows
                .iter()
                .map(|r| {
                    if r[2].is_empty() {
                        format!("{} ({})", r[0], r[1])
                    } else {
                        format!("{} ({}: {})", r[0], r[1], r[2])
                    }
                })
                .collect();
            let _ = writeln!(out, "  Targets: {}", summary.join(", "));
        }
        let factory_rows = support::format_binding_rows(&row["factory_status"], "factory");
        let any_stale_factory = factory_rows.iter().any(|r| r[1] != "current");
        if !factory_rows.is_empty() {
            let summary: Vec<String> = factory_rows
                .iter()
                .map(|r| {
                    if r[2].is_empty() {
                        format!("{} ({})", r[0], r[1])
                    } else {
                        format!("{} ({}: {})", r[0], r[1], r[2])
                    }
                })
                .collect();
            let _ = writeln!(out, "  Factories: {}", summary.join(", "));
        }
        let healthy = row["active"] == true
            && matches!(row["status"].as_str(), None | Some("current" | "active"))
            && !any_inactive_target
            && !any_stale_factory;
        if !healthy && let Some(next) = row["next_action"].as_str().filter(|s| !s.is_empty()) {
            let _ = writeln!(out, "  Next action: {}", safe(next));
        }
    }
    Ok(out)
}

fn helper_row_agent(item: &Value) -> String {
    item.pointer("/observed/agent")
        .or_else(|| item.pointer("/action/agent"))
        .or_else(|| item.get("agent"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(safe)
        .unwrap_or_else(|| "-".into())
}

fn helper_row_destination(item: &Value) -> String {
    for ptr in [
        "/observed/host",
        "/observed/target",
        "/observed/service",
        "/observed/room_name",
        "/action/host",
        "/action/target",
        "/action/service",
        "/target",
    ] {
        if let Some(s) = item.pointer(ptr).and_then(Value::as_str)
            && !s.is_empty()
        {
            return safe(s);
        }
    }
    "-".into()
}

fn render_helper_list(value: &Value, columns: usize) -> String {
    let Some(approvals) = value["approvals"].as_array() else {
        return format!(
            "Status: {}\n",
            safeyolo_proxy::operator_output::text(&value["status"])
        );
    };
    if approvals.is_empty() {
        return "No approval requests available to this helper.\n".into();
    }
    let rows: Vec<Vec<String>> = approvals
        .iter()
        .map(|item| {
            let delegations: Vec<String> = item["choices"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c["delegation"].as_str())
                .map(safe)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            let id = item["approval_id"]
                .as_str()
                .or_else(|| item["request_id"].as_str())
                .map(safe)
                .unwrap_or_else(|| "-".into());
            let state = item["status"]
                .as_str()
                .map(safe)
                .unwrap_or_else(|| "-".into());
            vec![
                helper_row_agent(item),
                helper_row_destination(item),
                state,
                if delegations.is_empty() {
                    "-".into()
                } else {
                    delegations.join(", ")
                },
                id,
            ]
        })
        .collect();
    safeyolo_proxy::operator_output::render_table(
        &["AGENT", "DESTINATION", "STATE", "DELEGATION", "APPROVAL"],
        &rows,
        columns,
    )
}

fn render_helper_diagnostic(value: &Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let diag = if value["diagnostic"].is_object() {
        &value["diagnostic"]
    } else {
        value
    };
    let req_id = value["request_id"]
        .as_str()
        .or_else(|| diag["request_id"].as_str())
        .or_else(|| value["approval_id"].as_str());
    let decision = diag["decision"]
        .as_str()
        .or_else(|| value["status"].as_str())
        .unwrap_or("diagnostic");
    match req_id {
        Some(id) => {
            let _ = writeln!(out, "Diagnostic {} ({})", safe(id), safe(decision));
        }
        None => {
            let _ = writeln!(out, "Diagnostic ({})", safe(decision));
        }
    }
    for (label, entry) in [
        ("Agent", &diag["agent"]),
        ("Target", &diag["target"]),
        ("Host", &diag["host"]),
        ("Method", &diag["method"]),
        ("Path", &diag["path"]),
        ("Service", &diag["service"]),
        ("Capability", &diag["capability"]),
        ("Reason", &diag["reason"]),
        ("Summary", &diag["summary"]),
        ("Effect", &diag["effect"]),
        ("Next action", &diag["next_action"]),
    ] {
        if let Some(s) = entry.as_str().filter(|s| !s.is_empty()) {
            let _ = writeln!(out, "  {label}: {}", safe(s));
        }
    }
    if let Some(port) = diag["port"].as_u64() {
        let _ = writeln!(out, "  Port: {port}");
    }
    if let Some(details) = diag["details"].as_object() {
        for (k, v) in details {
            if v.is_null() {
                continue;
            }
            let rendered = safeyolo_proxy::operator_output::text(v);
            if !rendered.is_empty() {
                let _ = writeln!(out, "  {}: {rendered}", safe(&k.replace('_', " ")));
            }
        }
    }
    if let Some(diagnoses) = value["diagnoses"].as_array()
        && !diagnoses.is_empty()
    {
        let _ = writeln!(out, "\nDiagnoses:");
        for d in diagnoses {
            let msg = d["summary"]
                .as_str()
                .or_else(|| d["message"].as_str())
                .or_else(|| d["reason"].as_str())
                .or_else(|| d["kind"].as_str())
                .or_else(|| d.as_str())
                .map(safe)
                .unwrap_or_else(|| safeyolo_proxy::operator_output::text(d));
            let _ = writeln!(out, "  • {msg}");
        }
    }
    if let Some(facts) = value["facts"].as_array()
        && !facts.is_empty()
    {
        let _ = writeln!(out, "\nObserved facts ({}):", facts.len());
        for fact in facts.iter().take(10) {
            let summary = fact["summary"]
                .as_str()
                .or_else(|| fact["event"].as_str())
                .or_else(|| fact["decision"].as_str())
                .map(safe)
                .unwrap_or_else(|| safeyolo_proxy::operator_output::text(fact));
            let _ = writeln!(out, "  • {summary}");
        }
    }
    if let Some(events) = value["events"].as_array()
        && !events.is_empty()
    {
        let _ = writeln!(out, "\nAudit events ({}):", events.len());
        for ev in events.iter().take(10) {
            let kind = ev["event"]
                .as_str()
                .map(safe)
                .unwrap_or_else(|| "event".into());
            let summary = ev["summary"]
                .as_str()
                .map(|s| format!(": {}", safe(s)))
                .unwrap_or_default();
            let _ = writeln!(out, "  • {kind}{summary}");
        }
    }
    if let Some(pending) = value["pending_request"].as_object()
        && let Some(id) = pending
            .get("approval_id")
            .or_else(|| pending.get("request_id"))
            .and_then(Value::as_str)
    {
        let status = pending
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        let _ = writeln!(out, "\nPending approval: {} ({})", safe(id), safe(status));
    }
    out
}

fn show_helper_result(operation: &str, value: &Value) -> Result<(), Error> {
    use safeyolo_proxy::operator_output::{field, render_table, terminal_columns};
    let columns = terminal_columns();
    match operation {
        "list" => {
            print!("{}", render_helper_list(value, columns));
            Ok(())
        }
        "show" => {
            if value.get("action").is_some() {
                show_approval(value)?;
                if let Some(choices) = value["choices"].as_array()
                    && !choices.is_empty()
                {
                    let rows: Vec<Vec<String>> = choices
                        .iter()
                        .map(|choice| {
                            let delegation = choice["delegation"]
                                .as_str()
                                .map(safe)
                                .unwrap_or_else(|| "-".into());
                            let opt = choice["option"]
                                .as_str()
                                .map(safe)
                                .unwrap_or_else(|| "-".into());
                            let expires = choice["grant_expires_if_issued_now"]
                                .as_str()
                                .map(safe)
                                .unwrap_or_else(|| "worker run".into());
                            vec![delegation, opt, expires]
                        })
                        .collect();
                    println!("\nDelegated choices (use --delegation NAME --option ID):");
                    print!(
                        "{}",
                        render_table(&["DELEGATION", "OPTION", "GRANT EXPIRES"], &rows, columns)
                    );
                } else if let Some(options) = value["options"].as_array() {
                    let available: Vec<Vec<String>> = options
                        .iter()
                        .filter_map(|opt| {
                            let id = opt["id"].as_str()?;
                            let status = opt["status"].as_str().unwrap_or("available");
                            let effect = opt["effect"].as_str().unwrap_or("");
                            Some(vec![safe(id), safe(status), safe(effect)])
                        })
                        .collect();
                    if !available.is_empty() {
                        println!("\nOptions (for --option ID):");
                        print!(
                            "{}",
                            render_table(&["OPTION", "STATUS", "EFFECT"], &available, columns)
                        );
                    }
                }
                Ok(())
            } else {
                field("Status", &value["status"]);
                field("Effect", &value["effect"]);
                Ok(())
            }
        }
        "diagnostic" => {
            if value.get("why_stopped").is_some() {
                show_explanation(value)
            } else {
                print!("{}", render_helper_diagnostic(value));
                Ok(())
            }
        }
        "prepare" => {
            let id = value["request_id"]
                .as_str()
                .or_else(|| value["approval_id"].as_str())
                .unwrap_or("request");
            let status = value["status"].as_str().unwrap_or("pending");
            println!(
                "Request {}: {} — helper explanation recorded for operator review.",
                safe(id),
                safe(status)
            );
            Ok(())
        }
        "approve" | "reject" | "defer" => show_approval_outcome(value),
        "context" | "respond" => {
            if value.get("context").is_some() {
                show_context(value)
            } else {
                field("Status", &value["status"]);
                Ok(())
            }
        }
        _ => show_operator_result("approvals", value),
    }
}

#[cfg(test)]
mod operator_output_tests {
    use super::*;

    #[test]
    fn authority_report_resolves_snapshot_bindings_and_surfaces_gaps_and_removed() {
        let report = json!({
            "impact_summary": "1 added, 1 removed",
            "authority": {
                "considered": {
                    "report_id": "rep-77",
                    "snapshots": [{
                        "owner_instance_id": "sy-11111111111111111111111111111111",
                        "bindings": [
                            {"principal": {"instance_id": "sy-11111111111111111111111111111111", "agent_id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, "name": "codey"},
                            {"principal": {"instance_id": "sy-11111111111111111111111111111111", "agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, "name": "dron"}
                        ]
                    }],
                    "added": [{
                        "controller": {
                            "instance_id": "sy-11111111111111111111111111111111",
                            "agent_id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        },
                        "explanation": "sy-11111111111111111111111111111111:ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa controls sy-11111111111111111111111111111111:ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    }],
                    "removed": [{
                        "controller": {
                            "instance_id": "sy-11111111111111111111111111111111",
                            "agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                        },
                        "explanation": "prior read access"
                    }],
                    "unresolved_frontier": ["remote owner buildbox unreachable"],
                    "after": {"common_control": []}
                }
            }
        });
        let rendered = render_authority_report(&report);
        assert!(
            rendered.contains("+ codey: codey controls dron"),
            "{rendered}"
        );
        assert!(rendered.contains("- dron: prior read access"), "{rendered}");
        assert!(
            rendered.contains("Unresolved frontier: remote owner buildbox unreachable"),
            "{rendered}"
        );
        assert!(!rendered.contains("ag-aaaa"), "{rendered}");
    }

    #[test]
    fn independent_access_and_revocation_render_real_backend_shapes() {
        let mut out = String::new();
        let remaining = json!([
            {
                "beneficiary": {"name": "dron", "agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
                "type": "network_egress",
                "host": "api.github.com",
                "port": 443,
                "action": "request",
                "independent_effect_at_example_root_path": {"decision": "allow"}
            },
            {
                "beneficiary": {"name": "dron", "agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
                "type": "service_authorization",
                "service": "github",
                "capability": "read_repo",
                "independent_access": "Existing operator service authorization survives revocation."
            }
        ]);
        render_independent_access(&mut out, &remaining);
        assert!(out.contains("dron — network egress — api.github.com:443 (request): existing policy decision: allow"), "{out}");
        assert!(
            out.contains("dron — service authorization — github/read_repo"),
            "{out}"
        );
        assert!(!out.contains("details available with --json"), "{out}");

        let revoked = render_revocation_result(
            true,
            &json!({"name": "incident", "revoked": true, "previous_revision": "rev-9", "audit_status": {"state": "pending"}}),
        );
        assert!(
            revoked.contains("Support grant incident revoked."),
            "{revoked}"
        );
        assert!(revoked.contains("Audit delivery: pending"), "{revoked}");
    }

    #[test]
    fn helper_list_diagnostic_and_context_match_real_backend_payloads() {
        let list_payload = json!({
            "approvals": [{
                "approval_id": "apr-42",
                "status": "pending",
                "observed": {"agent": "worker", "host": "api.github.com"},
                "choices": [{"delegation": "local", "option": "once"}]
            }]
        });
        let list_out = render_helper_list(&list_payload, 100);
        assert!(list_out.contains("worker"), "{list_out}");
        assert!(list_out.contains("api.github.com"), "{list_out}");
        assert!(list_out.contains("local"), "{list_out}");
        assert!(!list_out.contains("unavailable"), "{list_out}");

        let explain_payload = json!({
            "request_id": "req-9",
            "status": "complete",
            "diagnoses": [{"summary": "blocked by network policy"}],
            "events": [{"event": "traffic.blocked", "summary": "403 api.github.com"}],
            "pending_request": {"approval_id": "apr-42", "status": "pending"}
        });
        let diag_out = render_helper_diagnostic(&explain_payload);
        assert!(diag_out.contains("blocked by network policy"), "{diag_out}");
        assert!(
            diag_out.contains("traffic.blocked: 403 api.github.com"),
            "{diag_out}"
        );
        assert!(
            diag_out.contains("Pending approval: apr-42 (pending)"),
            "{diag_out}"
        );

        let ctx = json!({
            "approval_id": "apr-1",
            "approval_status": "pending",
            "agent": "worker",
            "trust": "untrusted",
            "context": {
                "status": "answered",
                "delivery": "delivered",
                "response": {"reason": "word ".repeat(30)}
            }
        });
        let ctx_rendered = render_context(&ctx);
        for line in ctx_rendered.lines().skip(4) {
            if !line.trim().starts_with("Reason:") {
                assert!(
                    line.starts_with("    | "),
                    "unwrapped/unfenced line: {line}"
                );
            }
        }
    }
}
