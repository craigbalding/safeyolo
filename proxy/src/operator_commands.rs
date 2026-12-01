//! One native operator session over existing instance, evidence and approval owners.

use std::{
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::Method;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};

use crate::{Error, host_platform, native_client, native_config, network_guard};

mod configure;
mod observations;
mod resources;
mod support;
mod watch;
pub(crate) use watch::run as watch_approvals;

/// Each command family owns its syntax and relevant evidence limits.
pub fn help(group: &str) -> &'static str {
    match group {
        "resources" => {
            "safeyolo [--instance-dir PATH] resources [stream NAME] [--offset NUMBER] [--deep] [--json]\nRead ranked retained-data owners, capture backlog, temporary work, separate proxy/NATS process evidence and recent observations for this instance. --deep explicitly compares at most 64 MiB/4096 retained HTTP body references and reads bounded NATS detail. Use stream NAME for its paged consumer detail; --offset continues the selected stream or broker page. No payload content or repair is returned. Allocator walks remain a separate explicit stats?allocator=true read."
        }
        "inspect" => {
            "safeyolo [--instance-dir PATH] inspect [--factory NAME] [--agent NAME]\ninspect keeps selection only in this session; it never changes a script's target.\nFactory roles come from the existing selected snapshot; live state supplies readiness.\nSharing permits selected diagnostic/approval reads only. A named approval delegation separately permits bounded Helper decisions. Other Helper work prepares a human decision.\nIf evidence or the model is unavailable, direct policy controls and local logs/diagnose remain usable."
        }
        "traffic" => {
            "safeyolo [--instance-dir PATH] traffic list [--agent NAME] [--filter EXPRESSION] [--json]\nsafeyolo [--instance-dir PATH] traffic show ID|body ID request|response|websocket ID|message ID NUMBER [--offset BYTES] [--agent NAME] [--json]\nsafeyolo [--instance-dir PATH] traffic export ID FORMAT FILE [--agent NAME]\nExports: raw, raw_request, raw_response, curl, httpie, har, zhar.\nGenerated commands are saved or displayed as evidence, never executed.\nIf evidence or the model is unavailable, direct policy controls and local logs/diagnose remain usable."
        }
        "approvals" => {
            "safeyolo [--instance-dir PATH] approvals list [--agent NAME] [--json]\nsafeyolo [--instance-dir PATH] approvals show|explain|approve|reject ID [--option ID] [--agent NAME] [--json]\nsafeyolo [--instance-dir PATH] approvals narrow-diagnostics ID --file SELECTION.json [--json]\nsafeyolo [--instance-dir PATH] approvals ask|context ID [--agent NAME] [--json]\nsafeyolo [--instance-dir PATH] approvals delegations [--json]\nsafeyolo [--instance-dir PATH] approvals delegation check|preview|apply|revoke NAME --file PROPOSAL.json [--json]\nsafeyolo [--instance-dir PATH] approvals review --agent NAME\nsafeyolo [--instance-dir PATH] approvals share ID --helper NAME [--agent NAME]\nSharing permits selected diagnostic/approval reads only. A named approval delegation separately permits bounded Helper decisions. Other Helper work prepares a human decision.\nEach approval shows its fixed permission and options. Inspect leaves it pending.\nExplain shows SafeYolo facts, the selected option's effect, non-grants and unknown scope. It records an audit event and leaves the approval unchanged.\nAsk sends a fixed context question to the requesting agent's existing Coord room. Context reads its untrusted reply separately. Neither changes approval authority. Delivery failure or the 120-second reply deadline leaves approve/reject usable. Repeating ask reads the same exchange while it is open; ask again after a timeout to send a new question.\nPersistent network approval is reusable for the selected agent and host/port. Persistent credential approval changes shared policy. The run option instead binds supported access to the current worker run.\nGateway risk approval defaults to once; --option selects an offered lifetime. A missing-route challenge offers a finite run-bound exception only after explicit escalation. Service access can require an offered credential option.\nReject records a refusal without adding a policy deny rule. Terminal decisions cannot grant again.\nIf evidence or the model is unavailable, direct policy controls and local logs/diagnose remain usable."
        }
        "support" => {
            "safeyolo [--instance-dir PATH] support grants [--json]\nsafeyolo [--instance-dir PATH] support verify GRANT TARGET --agent SUPPORT [--home HOME] [--json]\nsafeyolo [--instance-dir PATH] support notices --agent SUPPORT [--home HOME] [--since CURSOR] [--lines NUMBER] [--json]\nsafeyolo [--instance-dir PATH] support result OPERATION_ID --agent SUPPORT [--home HOME] [--output] [--json]\nsafeyolo [--instance-dir PATH] support receipts [--agent TARGET] [--lines NUMBER] [--json]\nsafeyolo [--instance-dir PATH] support receipt|recover OPERATION_ID [--initiator PRINCIPAL] [--output] [--json]\nsafeyolo [--instance-dir PATH] support preview|apply|revoke|report NAME --file PROPOSAL.json [--json]\nSharing permits selected diagnostic/approval reads only. A named approval delegation separately permits bounded Helper decisions. Other Helper work prepares a human decision.\nIf evidence or the model is unavailable, direct policy controls and local logs/diagnose remain usable."
        }
        "logs" => {
            "safeyolo [--instance-dir PATH] logs [--file PATH ...] [--agent NAME] [--tail NUMBER] [--event PREFIX] [--request-id ID] [--severity LEVEL] [--raw|--json]\nsafeyolo [--instance-dir PATH] logs list [--instance ID] [--runtime ID] [--sandbox-run ID] [--file PATH ...] [--agent NAME] [--lines NUMBER] [--json]\nsafeyolo [--instance-dir PATH] logs connection ID --instance ID --runtime ID [--sandbox-run ID] [--file PATH ...] [--capture FILE] [--agent NAME] [--lines NUMBER] [--json]\nsafeyolo [--instance-dir PATH] logs request ID --instance ID --runtime ID [--sandbox-run ID] [--file PATH ...] [--capture FILE] [--agent NAME] [--lines NUMBER] [--json]\nOrdinary log views summarize retained evidence. Guard evaluation is stage evidence, not final authorization or a granted permission. Select --json on ordinary logs or pivots for complete original records, attribution, links and capture metadata. Logs list --json provides complete listing metadata and navigation references. Logs connection/request accept --capture FILE to read existing current pcap:compat metadata. Matches require the selected audit namespace, connection and recorded agent attribution; request observations require the selected request ID. Lower-layer ancestry can be shared input, not exclusive request bytes. Results include audit lines, one-based packet numbers and PCAP packet-header byte offsets. --lines also bounds retained matching connection observations and runtime loss records separately. Missing/unsupported captures remain unavailable; malformed/truncated input and omissions can leave partial evidence. Loss is runtime-wide with unknown connection/request attribution. Synthetic headers are representation, not measured wire behaviour. No payload is returned or capture enabled. EOF does not prove complete evidence.\nWith --capture, prompt-exposure source/model transports also show retained stream chunk counts, observed-byte sums, size ranges and monotonic intervals, grouped by connection/point/layer/direction. Chunk references preserve observation IDs, packet/byte offsets and audit lines. The same observation limit covers selected and correlated connections together. These are connection-wide retained measurements, not exclusive request bytes, anomaly scores or complete coverage. Layers must not be added as application bytes.\nLogs use the configured local audit file unless --file PATH is supplied. Repeat --file for explicitly selected offline inputs; no installed config or API is needed. Each file is validated to EOF and retains the last --lines selected-agent rows (default 100 per file), so total retention is at most input count times --lines. Selected-file pivots identify every input/physical line and duplicate copy, and refuse conflicting event copies or transport owners as join evidence. Input order is not chronological order. Selection and schema validation do not authenticate the producer. Use logs list to discover retained namespaces, agent context, and connection/request/indicator references; --instance and --runtime optionally narrow that listing. It is not live inventory. Unknown attribution and conflicting copies stay distinct from recorded resolved agent context. Pivots require instance and runtime; only validated NSM records can join. Results report the searched line range and available/unavailable recorded links. Prompt exposure correlations explain exact source and source/model transport novelty support, including partial or unavailable evidence. These are connection-wide relationships, not proof of malicious intent or model receipt. Rotation, drops, queued writes and the window can omit evidence. Supporting links are followed once; no bodies are fetched.\nIf evidence or the model is unavailable, direct policy controls and local logs/diagnose remain usable."
        }
        "observations" => {
            "safeyolo [--instance-dir PATH] observations [--instance ID] [--runtime ID] [--details] [--json]\nObservations summarizes current runtime aggregates. Use --details for all counters and histograms, or --json for complete structured records. --instance and --runtime check a retained namespace; they do not retrieve historical or per-agent measurements. Reload preserves counters; restart changes the runtime. Reading observations does not enable payload capture or content storage."
        }
        "diagnose" => {
            "safeyolo [--instance-dir PATH] diagnose [--agent NAME] [--json]\nDiagnostics: diagnose reads saved/current policy and audit availability without test traffic.\nagent diagnostics NAME probes the selected runtime/control and reports its next_action.\ndoctor probes host prerequisites and each configured policy pipeline; it does not prove coding-agent readiness.\nIf evidence or the model is unavailable, direct policy controls and local logs/diagnose remain usable."
        }
        "helper" => {
            "safeyolo helper show ID|diagnostic ID|prepare ID --reason TEXT [--socket PATH] [--token-file FILE]\nsafeyolo helper list\nsafeyolo helper approve|reject|defer ID --delegation NAME --option ID\nsafeyolo helper context|respond ID [--reason TEXT] [--socket PATH] [--token-file FILE]\nSharing permits selected diagnostic/approval reads only. A named approval delegation separately permits bounded Helper decisions. Other Helper work prepares a human decision.\nEach approval shows its fixed permission and options. Inspect leaves it pending.\nExplain shows SafeYolo facts, the selected option's effect, non-grants and unknown scope. It records an audit event and leaves the approval unchanged.\nAsk sends a fixed context question to the requesting agent's existing Coord room. Context reads its untrusted reply separately. Neither changes approval authority. Delivery failure or the 120-second reply deadline leaves approve/reject usable. Repeating ask reads the same exchange while it is open; ask again after a timeout to send a new question.\nPersistent network approval is reusable for the selected agent and host/port. Persistent credential approval changes shared policy. The run option instead binds supported access to the current worker run.\nGateway risk approval defaults to once; --option selects an offered lifetime. A missing-route challenge offers a finite run-bound exception only after explicit escalation. Service access can require an offered credential option.\nReject records a refusal without adding a policy deny rule. Terminal decisions cannot grant again.\nHelper uses its Agent API token (default /app/agent_token) and the existing guest proxy route.\nIf evidence or the model is unavailable, direct policy controls and local logs/diagnose remain usable."
        }
        _ => "Use COMMAND --help to choose an operator action.",
    }
}

pub fn handles(args: &[String]) -> bool {
    args.first().is_some_and(|arg| {
        matches!(
            arg.as_str(),
            "inspect"
                | "resources"
                | "traffic"
                | "approvals"
                | "helper"
                | "logs"
                | "diagnose"
                | "observations"
                | "support"
                | "configure"
        )
    })
}

fn encoded(value: &str) -> String {
    const URI_COMPONENT: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    utf8_percent_encode(value, URI_COMPONENT).to_string()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("unavailable")
}
fn safe(value: &str) -> String {
    network_guard::sanitize_with_limit(value, usize::MAX)
}
fn print_json(value: &Value) -> Result<(), Error> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn show_operator_result(kind: &str, value: &Value) -> Result<(), Error> {
    use crate::operator_output::{field, rows, text};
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
                "--raw" => options.raw_log = true,
                "--deep" => options.deep = true,
                "--output" => options.output = true,
                "--unattributed" => {
                    options.scope.insert("unattributed".into(), json!(true));
                }
                "--agent" | "-a" | "--factory" | "--helper" | "--filter" | "--lines" | "--tail"
                | "-n" | "--offset" | "--socket" | "--token-file" | "--reason" | "--test"
                | "--intent" | "--role" | "--expect" | "--option" | "--delegation" | "--file"
                | "--instance" | "--runtime" | "--sandbox-run" | "--capture" | "--home"
                | "--since" | "--initiator" | "--event" | "-e" | "--request-id" | "-r"
                | "--severity" => {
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

fn configured_agents() -> Result<Vec<Value>, Error> {
    Ok(crate::host_agents::list()?
        .into_iter()
        .map(|agent| json!({"name":agent.name,"agent_id":agent.id}))
        .collect())
}

fn factory_agents(root: &Path, name: &str) -> Result<Vec<String>, Error> {
    Ok(crate::factory::approved(root, name)?.0.agents())
}

fn selected_agent(_root: &Path, name: &str) -> Result<Value, Error> {
    configured_agents()?
        .into_iter()
        .find(|agent| agent["name"] == name)
        .ok_or_else(|| format!("agent unavailable: {name}").into())
}

async fn admin(_root: &Path, path: &str, method: Method, body: Value) -> Result<Value, Error> {
    native_client::admin(
        &host_platform::config_path(),
        path,
        method,
        body,
        Duration::from_secs(5),
    )
    .await
}

pub(crate) async fn approval(root: &Path, id: &str, agent: Option<&str>) -> Result<Value, Error> {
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

fn show_context(view: &Value) -> Result<(), Error> {
    println!(
        "Agent-provided context — UNTRUSTED\nApproval: {} | Status: {}\nFrom agent: {} ({})\nContext: {} | Delivery: {}",
        safe(text(&view["approval_id"])),
        safe(text(&view["approval_status"])),
        safe(text(&view["agent"])),
        safe(text(&view["agent_id"])),
        safe(text(&view["context"]["status"])),
        safe(text(&view["context"]["delivery"]))
    );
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
            println!(
                "  Untrusted {label}: {}{}",
                context_json(&json!(visible))?,
                if visible.len() < value.len() {
                    " [truncated; use --json]"
                } else {
                    ""
                }
            );
        }
    }
    println!(
        "Agent text does not change SafeYolo's explanation or authority. Approve/reject remains available while the approval is pending."
    );
    Ok(())
}

// Render canonical decision facts as readable fields, including nested effects,
// alternatives and uncertainty. Requester prose is rendered separately below.
fn show_evidence_fields(value: &Value, indent: usize) {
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

fn show_decision_evidence(view: &Value) {
    for (label, field) in [
        ("SafeYolo assessment (includes request data)", "assessment"),
        ("Policy and reviewed guidance", "guidance"),
        ("Assessment changed since request", "assessment_changed"),
        ("Recorded outcome", "result"),
        ("Selected option", "option"),
    ] {
        if let Some(value) = view.get(field).filter(|value| !value.is_null()) {
            println!("{label}:");
            let mut value = value.clone();
            if field == "guidance"
                && let Some(fields) = value.as_object_mut()
            {
                if fields.get("assessment") == view.get("assessment") {
                    fields.remove("assessment");
                }
                if fields.get("alternatives") == view["assessment"].get("alternatives") {
                    fields.remove("alternatives");
                }
            }
            show_evidence_fields(&value, 2);
        }
    }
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

fn show_review_time(label: &str, value: &Value) {
    if !value.is_null() {
        println!("{label}: {} (UTC)", safe(&review_time(value)));
    }
}

// Native effect summaries carry concrete JSON values inside explanatory prose.
// Render those values with the existing field renderer, preserving every fact.
fn show_execution_authority(value: &Value) {
    let Some(mut remaining) = value.as_str() else {
        return;
    };
    println!("    Execution authority statement:");
    while let Some(start) = remaining.find(['{', '[']) {
        let mut values =
            serde_json::Deserializer::from_str(&remaining[start..]).into_iter::<Value>();
        let Some(Ok(fact)) = values.next() else { break };
        let prefix = remaining[..start]
            .trim()
            .trim_start_matches(". ")
            .trim_end_matches(':');
        let label = format!("      {prefix}");
        if fact.as_array().is_some_and(|items| items.is_empty()) {
            show_review_fact(&label, &json!("none declared"));
        } else {
            show_review_fact(&label, &fact);
        }
        remaining = &remaining[start + values.byte_offset()..];
    }
    if !matches!(remaining.trim(), "" | ".") {
        println!("      {}", safe(remaining.trim()));
    }
}

fn review_certificate(value: &Value) -> String {
    match value.as_str() {
        Some(pem) => {
            let digest = ring::digest::digest(&ring::digest::SHA256, pem.as_bytes());
            let hash = digest
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!("pinned certificate; SHA256 of PEM: {hash} (full certificate in explicit JSON)")
        }
        None => "no certificate recorded".into(),
    }
}

fn show_host_operation_bounds(scope: &Value, definition: &Value) {
    show_review_fact("    Allowed resources", &scope["resources"]);
    show_review_fact("    Allowed argument values", &scope["arguments"]);
    for (label, key) in [
        ("Call limit", "calls"),
        ("Concurrent job limit", "concurrent"),
        ("Timeout (seconds)", "timeout_seconds"),
        ("Output limit (bytes)", "output_bytes"),
    ] {
        show_review_fact(&format!("    {label}"), &scope["budgets"][key]);
    }
    let updates = &scope["updates"];
    if !updates.is_null() {
        println!("    Standing adoption permits:");
        for (label, key) in [
            ("Narrower operations", "allow_narrower"),
            (
                "Implementation replacements",
                "allow_implementation_updates",
            ),
            ("Agent-written code", "allow_agent_code"),
            ("Dependency allowance (bytes)", "agent_dependency_bytes"),
        ] {
            show_review_fact(&format!("      {label}"), &updates[key]);
        }
    }
    let ceiling = updates.get("ceiling").unwrap_or(definition);
    let execution = &ceiling["execution"];
    for (label, value) in [
        ("Target account / UID", &execution["identity"]["principal"]),
        ("Target groups", &execution["identity"]["groups"]),
        ("Executable", &execution["executable"]),
        ("Arguments", &execution["argv"]),
        ("Environment", &execution["environment"]),
        ("Dependencies", &execution["dependencies"]),
        ("Working directory", &execution["working_directory"]),
        ("Read paths", &execution["filesystem"]["read"]),
        ("Write paths", &execution["filesystem"]["write"]),
        (
            "Outbound destinations",
            &execution["network"]["destinations"],
        ),
        ("Listeners", &execution["network"]["listeners"]),
        ("IPC channels", &execution["network"]["ipc"]),
        ("Broader native exceptions", &execution["broader"]),
        ("Process and resource ceilings", &execution["resources"]),
        ("Delegated services", &execution["delegated_services"]),
        (
            "Authored enforcement declarations (not a current observation)",
            &ceiling["enforcement"],
        ),
        ("Declared program effects", &ceiling["effects"]),
        ("Required checks", &ceiling["required_checks"]),
        ("Grant checks", &scope["checks"]),
    ] {
        show_review_fact(&format!("    {label}"), value);
    }
}

// Policy fields can contain JSON-encoded native definitions. Compare their
// values too, so changing one grant does not print the complete target twice.
fn show_policy_value_change(
    path: &str,
    before: &Value,
    after: &Value,
    native_definitions: &std::collections::BTreeSet<String>,
) {
    if before == after {
        return;
    }
    let decoded = |value: &Value| {
        value.as_str().and_then(|source| {
            serde_json::from_str::<Value>(source)
                .ok()
                .filter(|value| value.is_object() || value.is_array())
        })
    };
    let old = decoded(before);
    let new = decoded(after);
    let before = old.as_ref().unwrap_or(before);
    let after = new.as_ref().unwrap_or(after);
    if before.is_null() && native_definitions.contains(path) {
        let kind = if path.starts_with("/host_bindings/") {
            "binding"
        } else {
            "catalogue"
        };
        let name = path
            .rsplit('/')
            .next()
            .unwrap_or(path)
            .replace("~1", "/")
            .replace("~0", "~");
        println!(
            "  Add host {kind} {}: selected authority and bounds below; complete definition in explicit details/JSON.",
            safe(&name)
        );
        return;
    }
    if (before.is_object() && (after.is_object() || after.is_null()))
        || (before.is_null() && after.is_object())
    {
        let empty = serde_json::Map::new();
        let old = before.as_object().unwrap_or(&empty);
        let new = after.as_object().unwrap_or(&empty);
        let keys = old
            .keys()
            .chain(new.keys())
            .collect::<std::collections::BTreeSet<_>>();
        if keys.is_empty() {
            println!("  {}: {before} -> {after}", safe(path));
        }
        for key in keys {
            let key_path = format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"));
            show_policy_value_change(
                &key_path,
                old.get(key).unwrap_or(&Value::Null),
                new.get(key).unwrap_or(&Value::Null),
                native_definitions,
            );
        }
    } else if (before.is_array() && (after.is_array() || after.is_null()))
        || (before.is_null() && after.is_array())
    {
        let empty = Vec::new();
        let old = before.as_array().unwrap_or(&empty);
        let new = after.as_array().unwrap_or(&empty);
        if old.is_empty() && new.is_empty() {
            println!("  {}: {before} -> {after}", safe(path));
        }
        for index in 0..old.len().max(new.len()) {
            show_policy_value_change(
                &format!("{path}/{index}"),
                old.get(index).unwrap_or(&Value::Null),
                new.get(index).unwrap_or(&Value::Null),
                native_definitions,
            );
        }
    } else {
        println!("  {}", safe(path));
        let render = |value: &Value| {
            if path.ends_with("/certificate_pem") {
                review_certificate(value)
            } else if [
                "/not_before",
                "/expires_at",
                "/valid_until",
                "/enrolled_at",
                "/observed_at",
            ]
            .iter()
            .any(|key| path.ends_with(key))
                && value.is_number()
            {
                format!("{} (UTC)", review_time(value))
            } else {
                value.to_string()
            }
        };
        println!(
            "    Before: {}",
            safe(&if before.is_null() {
                "absent".into()
            } else {
                render(before)
            })
        );
        println!(
            "    After: {}",
            safe(&if after.is_null() {
                "absent".into()
            } else {
                render(after)
            })
        );
    }
}

fn show_policy_decision_summary(assessment: &Value) {
    println!("SafeYolo policy assessment:");
    show_review_fact("  Candidate valid", &assessment["valid"]);
    let state = &assessment["current_state"];
    for (label, key) in [
        (
            "Saved policy matches running policy",
            "saved_matches_active",
        ),
        (
            "Proposal base matches running policy",
            "base_matches_active",
        ),
        ("Proposal base matches saved policy", "base_matches_saved"),
        (
            "Assessment inputs match running policy",
            "captured_inputs_match_active",
        ),
    ] {
        show_review_fact(&format!("  {label}"), &state[key]);
    }
    if let Some(ms) = state["observed_at_ms"].as_f64() {
        show_review_time("  Policy observed at", &json!(ms / 1000.0));
    }
    show_review_fact("  Assessment basis", &state["assessment_inputs"]);
    show_review_fact("  Decision revalidation", &state["final_revalidation"]);
    for consequence in assessment["consequences"].as_array().into_iter().flatten() {
        show_review_fact("  Consequence", &consequence["consequence"]);
    }
    println!("configured agents:");
    show_evidence_fields(&assessment["configured_agents"], 2);
    println!("Exact policy changes (parsed values; paths use JSON Pointer escaping):");
    let native_definitions = assessment["host_operations"]["after"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|binding| binding["binding"].as_str())
        .flat_map(|name| {
            let name = name.replace('~', "~0").replace('/', "~1");
            [
                format!("/host_bindings/{name}"),
                format!("/host_catalogues/{name}"),
            ]
        })
        .collect::<std::collections::BTreeSet<_>>();
    for change in assessment["structural_changes"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let path = change["path"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|part| part.replace('~', "~0").replace('/', "~1"))
            .collect::<Vec<_>>()
            .join("/");
        show_policy_value_change(
            &format!("/{path}"),
            &change["before"],
            &change["after"],
            &native_definitions,
        );
    }
    // These are the existing deterministic owners' changed projections, not
    // another assessment or a copy of their full before/after snapshots.
    for key in ["effective", "services"] {
        let report = &assessment[key];
        show_policy_value_change(
            key,
            &report["before"],
            &report["after"],
            &native_definitions,
        );
        show_review_fact("  Limits", &report["limitations"]);
    }
    for case in assessment["network"]["cases"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if case["before"] != case["after"] {
            show_review_fact("  Network decision change", case);
        }
    }
    show_review_fact(
        "  Network assessment coverage",
        &assessment["network"]["coverage"],
    );
    if assessment["network"]["truncated"] == true {
        println!("  Network assessment is incomplete: its case budget was reached.");
    }
    println!("authority:");
    for key in ["added", "removed", "warnings", "limitations"] {
        show_review_fact(
            &format!("  {}", key.replace('_', " ")),
            &assessment["authority"][key],
        );
    }
    for binding in assessment["host_operations"]["after"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let previous = assessment["host_operations"]["before"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|old| old["binding"] == binding["binding"]);
        if previous == Some(binding) {
            continue;
        }
        println!("Proposed host authority:");
        for key in [
            "binding",
            "target_id",
            "issuer_id",
            "grant_id",
            "credential_custody",
            "limitations",
        ] {
            show_review_fact(&format!("  {}", key.replace('_', " ")), &binding[key]);
        }
        let principal = &binding["principal"];
        println!(
            "  Authority recipient: agent {} ({}), run {}, task {}",
            safe(text(&principal["run"]["agent"])),
            safe(text(&principal["run"]["agent_id"])),
            safe(text(&principal["run"]["run_id"])),
            safe(text(&principal["task_id"]))
        );
        let endpoint = &binding["target_transport"];
        match endpoint["transport"].as_str() {
            Some("https") => {
                println!(
                    "  Target control channel: HTTPS to {}:{}",
                    safe(text(&endpoint["host"])),
                    endpoint["port"]
                );
                println!(
                    "  Target trust: {}",
                    review_certificate(&endpoint["certificate_pem"])
                );
                println!(
                    "  Control-channel TLS does not establish application authentication or reachable audience."
                );
            }
            Some("unix") => println!(
                "  Target control channel: Unix socket {}; checked executor UID {}",
                safe(text(&endpoint["socket"])),
                endpoint["executor_uid"]
            ),
            _ => show_review_fact("  Target control channel (unrecognised)", endpoint),
        }
        show_review_fact(
            "  Agent interpretation of intent (untrusted context)",
            &binding["agent_interpretation_of_intent"],
        );
        let enforcement = &binding["recorded_target_network_enforcement"];
        show_review_time(
            "  Target enforcement recorded at",
            &enforcement["enrolled_at"],
        );
        show_review_fact("  Target enforcement source", &enforcement["source"]);
        show_review_fact(
            "  Recorded network enforcement by operation",
            &enforcement["operations"],
        );
        println!("  Service observations:");
        for key in ["binding", "application", "audience_reach", "authentication"] {
            show_review_fact(
                &format!("    {}", key.replace('_', " ")),
                &binding["service_readiness_and_reach"][key],
            );
        }
        for key in ["not_before", "expires_at"] {
            show_review_time(
                &format!("  {}", key.replace('_', " ")),
                &binding["full_grant"][key],
            );
        }
        show_review_fact("  Permitted actions", &binding["full_grant"]["verbs"]);
        if let Some(refresh) = binding["full_grant"]["allow_run_refresh"].as_bool() {
            println!(
                "  Covered run refresh: {}",
                if refresh {
                    "permitted for the same eligible agent, task and target; expiry and scope still apply"
                } else {
                    "not granted"
                }
            );
        }
        for (operation, scope) in binding["full_grant"]["operations"]
            .as_object()
            .into_iter()
            .flatten()
        {
            println!("  Granted operation {}:", safe(operation));
            show_host_operation_bounds(scope, &binding["target_ceiling"][operation]);
        }
        for family in binding["full_grant"]["families"]
            .as_array()
            .into_iter()
            .flatten()
        {
            show_review_fact("  Standing operation prefix", &family["prefix"]);
            show_review_fact("    Excluded operations", &family["excluded"]);
            let same_operation = binding["full_grant"]["operations"]
                .as_object()
                .into_iter()
                .flatten()
                .find(|(_, scope)| *scope == &family["scope"] && scope["updates"].is_object());
            if let Some((operation, _)) = same_operation {
                println!(
                    "    Same grant scope as operation {} above; authority for future operations is assessed below.",
                    safe(operation)
                );
            } else {
                show_host_operation_bounds(&family["scope"], &family["rule"]["ceiling"]);
            }
        }
        let assessment = &binding["enforcement_and_effects"];
        show_review_fact("  Native assessment", &assessment["status"]);
        show_review_fact("  Reason", &assessment["reason"]);
        show_review_time(
            "  Authority valid until",
            &assessment["authority_valid_until"],
        );
        let mut facts = std::collections::BTreeSet::new();
        for kind in [
            "effective_authority",
            "standing_potential_authority",
            "full_proposed_authority",
        ] {
            let authority = &assessment[kind];
            if authority.is_null() {
                continue;
            }
            println!("  {}:", kind.replace('_', " "));
            for (label, model) in [
                (
                    "Native authority potential",
                    &authority["native_authority"]["model"],
                ),
                ("Program effect annotations", &authority["model"]),
            ] {
                println!("    {label}:");
                // Repeated model projections and rule inputs belong in explain;
                // retain each distinct consequence and execution bound here.
                let previous_facts = facts.len();
                for direct in model["direct"].as_array().into_iter().flatten() {
                    for key in [
                        "execution_authority",
                        "possible_effects",
                        "persistent_effects",
                        "unresolved_effects",
                        "unresolved_conditions",
                    ] {
                        if let Some(value) = direct.get(key)
                            && facts.insert((label, key.to_owned(), value.to_string()))
                        {
                            if key == "execution_authority" {
                                show_execution_authority(value);
                            } else {
                                show_review_fact(&format!("  {}", key.replace('_', " ")), value);
                            }
                        }
                    }
                }
                for (name, rule) in model["rules"].as_object().into_iter().flatten() {
                    if rule["status"] != "non_match" {
                        for key in ["status", "consequence", "unverified_prerequisites", "gaps"] {
                            if facts.insert((label, format!("{name}/{key}"), rule[key].to_string()))
                            {
                                show_review_fact(
                                    &format!(
                                        "      {} — {}",
                                        name.replace('_', " "),
                                        key.replace('_', " ")
                                    ),
                                    &rule[key],
                                );
                            }
                        }
                    }
                }
                for key in ["status", "reason", "unresolved_conditions", "limitations"] {
                    if let Some(value) = model.get(key)
                        && facts.insert((label, key.to_owned(), value.to_string()))
                    {
                        show_review_fact(&format!("      {}", key.replace('_', " ")), value);
                    }
                }
                if previous_facts == facts.len() {
                    println!("      Same displayed decision facts as above.");
                }
            }
            show_review_fact("  Limits", &authority["limitations"]);
        }
        for key in ["configuration_owner", "composed_authority", "limitation"] {
            show_review_fact(
                &format!("  {}", key.replace('_', " ")),
                &binding["independent_task_action_checks"][key],
            );
        }
        show_review_fact(
            "  Limits",
            &binding["enforcement_and_effects"]["limitations"],
        );
    }
    for key in ["alternatives", "limitations"] {
        show_review_fact(&format!("  {}", key.replace('_', " ")), &assessment[key]);
    }
}

fn show_decision_summary(view: &Value) {
    let assessment = &view["assessment"];
    if view["action"]["kind"] == "policy_change" {
        show_policy_decision_summary(assessment);
        if view["assessment_changed"] == true {
            println!("Assessment changed since request. Review current state before deciding.");
        }
        return;
    }
    if assessment.get("risk_policy").is_none() && assessment.get("availability").is_none() {
        // Other assessment owners retain their existing decision evidence.
        for (label, field) in [
            ("SafeYolo assessment (includes request data)", "assessment"),
            ("Policy and reviewed guidance", "guidance"),
        ] {
            if let Some(value) = view.get(field).filter(|value| !value.is_null()) {
                println!("{label}:");
                show_evidence_fields(value, 2);
            }
        }
        if view["assessment_changed"] == true {
            println!("Assessment changed since request. Review current state before deciding.");
        }
        return;
    }
    println!("SafeYolo assessment:");
    show_review_fact("  Availability", &assessment["availability"]);
    show_review_fact("  Assessment", &assessment["message"]);
    show_review_fact(
        "  Current risk policy",
        &assessment["risk_policy"]["effect"],
    );
    show_review_fact("  Possible effects", &assessment["enables"]);
    for direct in assessment["model"]["direct"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if direct["permission"]["proposed"] != true {
            continue;
        }
        show_review_fact("  Proposed operation", &direct["permission"]["operation"]);
        show_review_fact("  Coverage", &direct["coverage"]);
        show_review_fact("  Persistent effects", &direct["persistent_effects"]);
        show_review_fact("  Execution authority", &direct["execution_authority"]);
        show_review_fact("  Unresolved effects", &direct["unresolved_effects"]);
        show_review_fact("  Unresolved conditions", &direct["unresolved_conditions"]);
    }
    for (name, rule) in assessment["model"]["rules"]
        .as_object()
        .into_iter()
        .flatten()
    {
        println!(
            "  Combined effect {}: {}",
            safe(name),
            safe(text(&rule["status"]))
        );
        if rule["status"] != "non_match" {
            show_review_fact("    Consequence", &rule["consequence"]);
            show_review_fact(
                "    Unverified prerequisites",
                &rule["unverified_prerequisites"],
            );
            show_review_fact("    Limits", &rule["gaps"]);
        }
    }
    for source in [assessment, &assessment["model"]] {
        show_review_fact("  Unresolved conditions", &source["unresolved_conditions"]);
        show_review_fact("  Limits", &source["limitations"]);
    }
    if let Some(authority) = assessment.get("docker_authority") {
        println!("  Docker authority:");
        show_evidence_fields(authority, 4);
    }
    println!("Policy and reviewed guidance:");
    for field in ["other_controls", "uncertainty"] {
        show_review_fact(
            &format!("  {}", field.replace('_', " ")),
            &view["guidance"][field],
        );
    }
    show_review_fact(
        "  Reviewed risk",
        &view["guidance"]["reviewed_risk"]["description"],
    );
    if view["guidance"]["reviewed_risk"]["irreversible"] == true {
        println!("  Reviewed risk: irreversible effects are possible.");
    }
    for alternative in assessment["alternatives"].as_array().into_iter().flatten() {
        println!(
            "  Alternative {} (goal suitability unverified):",
            safe(text(&alternative["id"]))
        );
        for step in alternative["required_access"]
            .as_array()
            .into_iter()
            .flatten()
        {
            println!(
                "    {}: {}",
                safe(text(&step["operation"])),
                safe(text(&step["access"]))
            );
        }
        // Native recipes use access/steps rather than required_access.
        show_review_fact("    Access", &alternative["access"]);
        show_review_fact(
            "    Unverified prerequisites",
            &alternative["unverified_prerequisites"],
        );
        show_review_fact("    Limits", &alternative["limitations"]);
    }
    if view["assessment_changed"] == true {
        println!("Assessment changed since request. Review current state before deciding.");
    }
}

fn show_approval_outcome(view: &Value) -> Result<(), Error> {
    println!(
        "Request {}: {}",
        safe(text(&view["request_id"])),
        safe(text(&view["status"]))
    );
    if view["result"]["status"] != view["status"] {
        show_review_fact("Recorded outcome", &view["result"]["status"]);
    }
    show_review_fact("Selected option", &view["option"]);
    show_review_fact("Next action", &view["result"]["next_action"]);
    show_review_fact("Diagnostic", &view["result"]["diagnostic"]["message"]);
    if !matches!(view["status"].as_str(), Some("approved" | "rejected")) {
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

/// Reuse the canonical approval renderer and its display-control escaping.
pub fn show_policy_assessment(view: &Value) {
    println!("Trusted policy consequences:");
    for key in [
        "summary",
        "assessment_id",
        "base",
        "current_state",
        "consequences",
        "configured_agents",
        "authority",
        "services",
        "host_operations",
        "network",
        "alternatives",
        "limitations",
        "exact_diff",
        "dependencies",
        "input_identity",
    ] {
        if let Some(value) = view.get(key) {
            println!("{}:", safe(&key.replace('_', " ")));
            show_evidence_fields(value, 2);
        }
    }
    println!(
        "Authored source and requester rationale are untrusted. Assessment grants no permission."
    );
}

fn show_explanation(view: &Value) -> Result<(), Error> {
    println!(
        "Approval: {} | Status: {}\nObserved by SafeYolo:",
        safe(text(&view["approval_id"])),
        safe(text(&view["status"]))
    );
    show_request_history(view)?;
    show_decision_evidence(view);
    if view["action"]["route_exception"] == true {
        println!("Host-recorded route scope:");
        show_evidence_fields(&view["action"], 2);
    }
    let facts = &view["observed"];
    if let Some(snapshot) = facts.get("snapshot") {
        println!("  Full authored policy snapshot:");
        show_evidence_fields(snapshot, 4);
    }
    for (label, key) in [
        ("Agent", "agent"),
        ("Agent ID", "agent_id"),
        ("Worker run", "run_id"),
        ("Room", "room_name"),
        ("Room ID", "room_id"),
        ("Deadline", "expires_at"),
        ("Destination", "destination"),
        ("Method", "request_method"),
        ("Service", "service"),
        ("Capability", "capability"),
        ("Request source", "request_source"),
    ] {
        if let Some(value) = facts[key].as_str() {
            println!("  {label}: {}", safe(value));
        }
    }
    if let Some(port) = facts["port"].as_u64() {
        println!("  Port: {port}");
    }
    if facts.get("room_id").is_some() {
        for (label, key) in [
            ("Requested rights", "permissions"),
            ("New rights", "new_permissions"),
            ("Decision audience", "participants"),
            ("Current participants", "current_participants"),
        ] {
            if let Some(value) = facts.get(key) {
                println!("  {label}: {}", context_json(value)?);
            }
        }
        println!("  {}", safe(text(&facts["authority_delta"])));
        if let Some(topic) = facts.get("topic") {
            println!(
                "  Topic (requester-selected data): {}",
                context_json(topic)?
            );
        }
    }
    if facts.get("requested_disclosure").is_some() {
        println!("Requested diagnostic disclosure:");
        show_evidence_fields(&facts["requested_disclosure"], 2);
        resources::show_disclosure_categories(&facts["requested_disclosure"]);
        if !facts["operator_selection"].is_null() {
            println!("Narrowed operator selection:");
            show_evidence_fields(&facts["operator_selection"], 2);
            resources::show_disclosure_categories(&facts["operator_selection"]);
        }
    }
    if let Some(routes) = facts["configured_routes"].as_array() {
        for route in routes.iter().take(3) {
            println!(
                "  Configured route: {} {}",
                serde_json::to_string(&route["methods"])?,
                safe(text(&route["path_pattern"]))
            );
        }
        if routes.len() > 3 {
            println!(
                "  {} more configured routes (use --json).",
                routes.len() - 3
            );
        }
    }
    if let Some(credentials) = facts["credential_fingerprints"].as_array() {
        println!(
            "  Credential fingerprints: {} (use --json for fingerprints)",
            credentials.len()
        );
        if let Some(observations) = facts["credential_observations"].as_array() {
            println!(
                "  Credential detection: {}",
                observations
                    .iter()
                    .map(|observation| format!(
                        "{} in {} (rule {})",
                        safe(text(&observation["credential_type"])),
                        safe(text(&observation["header"])),
                        safe(text(&observation["rule"]))
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        for key in ["credential_classification_limit", "refusal_effect"] {
            if let Some(value) = facts[key].as_str() {
                println!("  {}", safe(value));
            }
        }
    }
    println!(
        "Why was this stopped?\n  {}\nCurrent policy:\n  {}",
        safe(text(&view["why_stopped"])),
        safe(text(&view["current_policy"]))
    );
    println!("What approval would grant:");
    if view["selected_option"].is_object() {
        let selected = &view["selected_option"];
        println!(
            "  Option {} ({}): {}",
            safe(text(&selected["id"])),
            safe(text(&selected["status"])),
            safe(text(&selected["effect"]))
        );
        if let Some(expiry) = selected["credential_expires_at"].as_str() {
            println!("  Selected credential expires: {}", safe(expiry));
        }
    } else {
        println!("  Select one of the offered options:");
        for option in view["options"].as_array().into_iter().flatten() {
            println!(
                "  {} ({}): {}",
                safe(text(&option["id"])),
                safe(text(&option["status"])),
                safe(text(&option["effect"]))
            );
        }
    }
    for (label, field) in [
        ("What approval would NOT grant", "non_grants"),
        ("Unknown or omitted", "unknowns"),
    ] {
        println!("{label}:");
        for item in view[field].as_array().into_iter().flatten() {
            println!("  {}", safe(text(item)));
        }
    }
    println!(
        "Interpretation:\n  {}\nEvidence: {}",
        safe(text(&view["interpretation"])),
        safe(text(&view["evidence"]["details_command"]))
    );
    Ok(())
}

fn show_credential_detection(action: &Value) {
    let observations = action["credential_observations"]
        .as_array()
        .map(|observations| {
            observations
                .iter()
                .map(|observation| {
                    format!(
                        "{} in {} (rule {})",
                        safe(text(&observation["credential_type"])),
                        safe(text(&observation["header"])),
                        safe(text(&observation["rule"]))
                    )
                })
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|observations| !observations.is_empty())
        .unwrap_or_else(|| "unknown (not recorded)".into());
    println!(
        "Detected credential: {observations}. Pattern classification does not verify the account, credential origin or connector intent."
    );
    println!(
        "Refusal keeps this request blocked; the client may lose this operation or need a retry. Later approval does not replay an ended request. Use ask/context for the agent's explanation (untrusted)."
    );
}

pub(crate) fn show_approval(view: &Value) -> Result<(), Error> {
    println!(
        "Instance configuration: {}",
        safe(&host_platform::config_path().display().to_string())
    );
    println!(
        "Request: {}\nStatus: {}\nAgent: {} | Destination: {}",
        safe(text(&view["request_id"])),
        safe(text(&view["status"])),
        safe(text(&view["agent"])),
        safe(text(&view["approval"]["target"]))
    );
    if let Some(id) = view["approval_id"].as_str() {
        println!("Approval: {}", safe(id));
    }
    show_request_history(view)?;
    show_decision_summary(view);
    let effect_is_option = view["options"].as_array().is_some_and(|options| {
        options
            .iter()
            .any(|option| option["effect"] == view["effect"])
    });
    if !effect_is_option {
        show_review_fact("SafeYolo effect", &view["effect"]);
    }

    if view["action"]["kind"] == "diagnostic_disclosure" {
        println!("Local read-only diagnostic disclosure:");
        let selected = view["result"]
            .get("diagnostic_selection")
            .unwrap_or(&view["action"]["grant"]);
        show_evidence_fields(selected, 2);
        resources::show_disclosure_categories(selected);
        println!(
            "Fixed results retain at most 2000 rows / 4 MiB for seven days. Audit history is independent of access expiry. Current runtime/membership observations are not reconstructed history. No room send, guest administration, lifecycle or policy change is granted. Use approvals narrow-diagnostics APPROVAL_ID --file SELECTION.json to prepare a narrower scope before deciding; inspect its returned preview."
        );
    }
    if view["action"]["kind"] == "policy_change" {
        println!(
            "Exact policy adoption: inspect the trusted consequences and changed authority above. Prior content remains available through approvals explain and explicit JSON; restore prepares a new decision against the current base."
        );
    }
    if view["action"]["kind"] == "policy_snapshot" {
        println!("Full authored policy snapshot:");
        show_evidence_fields(&view["snapshot"], 2);
    }

    if view["action"]["kind"] == "operator_action" {
        if let Some(audit) = view["audit_status"].as_str() {
            println!("Audit: {}", safe(audit));
        }
        if view["action"]["action_id"] == crate::operator_actions::WEB_PRESENT {
            println!("SafeYolo operator action: Publish agent web port");
            show_review_fact("Guest port", &view["action"]["parameters"]["guest_port"]);
            show_review_fact("Audience", &view["action"]["parameters"]["audience"]);
            show_review_fact(
                "Tailnet port",
                &view["action"]["parameters"]["tailnet_port"],
            );
        } else {
            println!("SafeYolo operator action: Present agent desktop");
            show_review_fact("Presentation", &view["action"]["presentation"]);
        }
        println!(
            "Target: {}\nPreview lifetime: {} seconds",
            safe(text(&view["action"]["agent"])),
            view["action"]["parameters"]["ttl_seconds"]
        );
        if let Some(url) = view["action"]["parameters"]["browser_url"].as_str() {
            println!(
                "Guest browser URL (agent-selected data): {}",
                context_json(&json!(url))?
            );
        }
        if let Some(status) = view["result"]["status"].as_str() {
            println!("Preview result: {}", safe(status));
        }
        if let Some(message) = view["result"]["diagnostic"]["message"].as_str() {
            println!("{}", safe(message));
        }
        if let Some(url) = view["operator_preview"]["url"].as_str() {
            println!(
                "Operator preview: {}\nUnlock code: {}",
                safe(url),
                safe(text(&view["operator_preview"]["unlock_code"]))
            );
        }
    }
    if view["action"]["kind"] == "coord_access" {
        for (label, field) in [
            ("Room", "room_name"),
            ("Room ID", "room_id"),
            ("Worker run", "run"),
            ("Rights", "permissions"),
            ("Participants", "participants"),
        ] {
            println!("{label}: {}", context_json(&view["action"][field])?);
        }
        println!(
            "Receive exposes retained history and native room objects. Send plus receive permits native work and signal mutations. page_operator permits paging. The offered run lifetime ends when the trusted worker run ends; delegation and grant expiry can end it earlier."
        );
    }
    if view["action"]["kind"] == "coord_collaboration" {
        for (label, field) in [
            ("Room", "room_name"),
            ("Participant audience", "participants"),
            ("Topic (requester-selected data)", "topic"),
        ] {
            println!("{label}: {}", context_json(&view["action"][field])?);
        }
        println!(
            "Deadline: {}",
            context_json(&view["authority"]["expires_at"])?
        );
        println!(
            "Rights: receive, send. The host operator retains ordinary room access. This request requires an operator decision."
        );
        if let Some(active) = view.get("active_participant_ids") {
            println!(
                "Currently active participant IDs: {}",
                context_json(active)?
            );
        }
    }
    if let Some(options) = view["options"].as_array() {
        for option in options {
            println!(
                "Option {} ({}): {}",
                safe(text(&option["id"])),
                safe(text(&option["status"])),
                safe(text(&option["effect"]))
            );
        }
    }
    if view["action"]["kind"] == "credential_allow" {
        show_credential_detection(&view["action"]);
        println!(
            "Credential fingerprints: {}",
            serde_json::to_string(&view["action"]["credentials"])?
        );
        println!(
            "Reject records a refusal and keeps the current policy denial. It grants no access."
        );
    }
    if let Some(reason) = view["untrusted_reason_text"].as_str() {
        // Escalation records wrap the agent's reason with source/context data.
        // The ordinary view shows that reason; explicit JSON retains the wrapper.
        let parsed = serde_json::from_str::<Value>(reason).ok();
        let reason = parsed
            .as_ref()
            .and_then(|value| value["context"]["reason"].as_str())
            .unwrap_or(reason);
        // A quoted JSON string stays visibly separate, including forged
        // Markdown/HTML headings and all terminal controls.
        println!(
            "{} (untrusted text): {}",
            if view["action"]["kind"] == "operator_action"
                || view["action"]["route_exception"] == true
            {
                "Agent-provided reason"
            } else {
                "Helper reason"
            },
            context_json(&json!(reason))?
        );
    }
    if !view["result"].is_null() {
        if view["result"]["status"] != view["status"] {
            show_review_fact("Recorded outcome", &view["result"]["status"]);
        }
        show_review_fact("Next action", &view["result"]["next_action"]);
    }
    if let Some(id) = view["approval_id"].as_str() {
        println!(
            "Full evidence: safeyolo --config {} approvals explain {} (or show {} --json).",
            safe(&crate::host_lifecycle::shell_quote(
                &host_platform::config_path().display().to_string()
            )),
            safe(id),
            safe(id)
        );
    }
    Ok(())
}

fn show_request_history(view: &Value) -> Result<(), Error> {
    show_review_time("Requested at", &view["created_at"]);
    if let Some(expiry) = view["expires_at"]
        .as_i64()
        .or_else(|| view["authority"]["expires_at"].as_i64())
    {
        show_review_time("Request expires at", &json!(expiry));
    }
    if let Some(count) = view["request_history"]["equivalent_request_count"].as_u64() {
        println!(
            "Equivalent requests: {count} | Approvals: {} | First requested: {} | Last requested: {} (UTC)",
            view["request_history"]["approval_count"],
            review_time(&view["request_history"]["first_requested_at"]),
            review_time(&view["request_history"]["last_requested_at"])
        );
        if let Some(id) = view["request_history"]["last_refusal"]["approval_id"].as_str() {
            println!(
                "Last equivalent refusal: {} at {} (UTC)",
                safe(id),
                review_time(&view["request_history"]["last_refusal"]["decided_at"])
            );
        }
    }
    if let Some(status) = view["attention"]["operator"]["status"].as_str() {
        println!("Operator attention: {}", safe(status));
    }
    Ok(())
}

pub(crate) async fn resolve(
    root: &Path,
    id: &str,
    decision: &str,
    agent: Option<&str>,
) -> Result<Value, Error> {
    resolve_with_option(root, id, decision, agent, None).await
}

async fn resolve_with_option(
    root: &Path,
    id: &str,
    decision: &str,
    agent: Option<&str>,
    option: Option<&str>,
) -> Result<Value, Error> {
    let preview = approval(root, id, agent).await?;
    let resolved = resolve_preview(root, &preview, decision, agent, option).await?;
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

async fn resolve_preview(
    root: &Path,
    inspected: &Value,
    decision: &str,
    agent: Option<&str>,
    option: Option<&str>,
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
    if ["approval_id", "request_id", "authority_digest", "action"]
        .iter()
        .any(|field| preview[*field] != inspected[*field])
    {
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
    if let Some(option) = option {
        input["option"] = json!(option);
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
                _ => Err(format!("decision not confirmed: {error}; read approvals show before deciding again. Direct policy controls remain available").into()),
            }
        }
    }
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
    let mut value = admin(root, "/admin/approvals", Method::GET, Value::Null).await?;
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

fn approval_decision_commands(view: &Value) -> String {
    let mut commands: Vec<_> = view["options"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|option| option["status"] == "available")
        .filter_map(|option| option["id"].as_str())
        .map(|id| format!("approve {}", safe(id)))
        .collect();
    commands.push("reject".into());
    commands.join(" / ")
}

#[cfg(test)]
#[test]
fn decision_commands_show_current_offered_options_including_single_actions() {
    for (options, commands) in [
        (
            json!([{"id":"once","status":"available"}]),
            "approve once / reject",
        ),
        (
            json!([{"id":"persistent","status":"available"},{"id":"run","status":"available"}]),
            "approve persistent / approve run / reject",
        ),
        (
            json!([{"id":"persistent","status":"available"},{"id":"run","status":"superseded"},{"id":"session","status":"expired"}]),
            "approve persistent / reject",
        ),
        (json!([]), "reject"),
    ] {
        assert_eq!(
            approval_decision_commands(&json!({"options":options})),
            commands
        );
    }
    let escaped = approval_decision_commands(
        &json!({"options":[{"id":"credential-\u{1b}[31m","status":"available"}]}),
    );
    assert!(!escaped.contains('\u{1b}'), "{escaped:?}");
}

/// Select canonical requests without copying a request ID or fingerprint.
/// The guest terminal has returned before this host-owned interaction begins.
pub(crate) async fn review_pending(root: &Path, agent: &str) -> Result<(), Error> {
    if !std::io::stdin().is_terminal() {
        return Err("approval review requires a host terminal; direct approvals show/approve/reject remain available".into());
    }
    loop {
        let listed = pending(root, Some(agent)).await?;
        let entries = listed["approvals"]
            .as_array()
            .ok_or("pending approvals unavailable")?;
        if entries.is_empty() {
            println!("No pending requests for {}.", safe(agent));
            return Ok(());
        }
        println!("SafeYolo host — pending requests for {}", safe(agent));
        for (index, entry) in entries.iter().enumerate() {
            println!("{}: {}", index + 1, safe(text(&entry["summary"])));
            show_request_history(entry)?;
        }
        let Some(answer) = crate::host_launch::input(
            "Type a displayed request number (for example, 1; Enter returns): ",
        )?
        else {
            return Ok(());
        };
        if answer.is_empty() {
            return Ok(());
        }
        let Some(entry) = answer
            .parse::<usize>()
            .ok()
            .and_then(|number| number.checked_sub(1))
            .and_then(|index| entries.get(index))
        else {
            println!("Choose a displayed request number.");
            continue;
        };
        let id = entry
            .get("approval_id")
            .unwrap_or(&entry["request_id"])
            .as_str()
            .ok_or("request ID unavailable")?;
        let view = match approval(root, id, Some(agent)).await {
            Ok(view) => view,
            Err(error) => {
                let refreshed = pending(root, Some(agent)).await?;
                if !refreshed["approvals"]
                    .as_array()
                    .ok_or("pending approvals unavailable")?
                    .iter()
                    .any(|entry| entry["request_id"] == id)
                {
                    println!(
                        "Request is no longer pending. Inspect the refreshed requests before deciding."
                    );
                    continue;
                }
                return Err(error);
            }
        };
        if !entry["action"].is_null() && entry["action"] != view["action"] {
            println!("Request scope changed. Inspect the refreshed requests before deciding.");
            continue;
        }
        show_approval(&view)?;
        if view["status"] != "pending" {
            continue;
        }
        let mut selected_option: Option<String> = None;
        loop {
            let prompt = format!(
                "{} / explain [OPTION] (e) / ask agent (a) / context (c) / Enter to leave unchanged: ",
                approval_decision_commands(&view)
            );
            let Some(answer) = crate::host_launch::input(&prompt)? else {
                return Ok(());
            };
            let parts: Vec<_> = answer.split_whitespace().collect();
            let (decision, option) = match parts.as_slice() {
                [] => {
                    println!("Request unchanged.");
                    break;
                }
                ["reject"] => ("reject", None),
                [decision @ ("ask" | "a" | "context" | "c")] => (*decision, None),
                [decision @ ("approve" | "explain" | "e")] => (*decision, selected_option.clone()),
                [decision @ ("approve" | "explain" | "e"), option] => {
                    (*decision, Some((*option).into()))
                }
                _ => {
                    println!(
                        "Choose approve, reject, explain, ask or context, with an offered option when needed."
                    );
                    continue;
                }
            };
            if matches!(decision, "ask" | "a" | "context" | "c") {
                match approval_context(root, id, Some(agent), matches!(decision, "ask" | "a")).await
                {
                    Ok(context) => show_context(&context)?,
                    Err(error) => eprintln!(
                        "Agent context unavailable: {}. Approve/reject remains available.",
                        safe(&error.to_string())
                    ),
                }
                continue;
            }
            if matches!(decision, "explain" | "e") {
                match explain(root, id, Some(agent), option.as_deref()).await {
                    Ok(explanation) => {
                        show_explanation(&explanation)?;
                        selected_option = explanation["selected_option"]["id"]
                            .as_str()
                            .map(str::to_owned);
                        if explanation["status"] != "pending" {
                            break;
                        }
                    }
                    Err(error) => {
                        eprintln!("Explanation unavailable: {}", safe(&error.to_string()))
                    }
                }
                continue;
            }
            let option = if decision == "approve"
                && option.is_none()
                && view["action"]["kind"] == "service_authorize"
                && view["options"]
                    .as_array()
                    .is_some_and(|options| options.len() > 1)
            {
                crate::host_launch::input("Option ID (Enter leaves pending): ")?
            } else {
                option
            };
            if option.as_deref() == Some("") {
                continue;
            }
            show_approval_outcome(
                &resolve_preview(root, &view, decision, Some(agent), option.as_deref()).await?,
            )?;
            break;
        }
    }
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
            if crate::traffic_view::ExportFormat::parse(format).is_none() {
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
        _ => Err("usage: safeyolo traffic --help".into()),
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
        crate::audit::selected_tails(&paths, options.agent.as_deref(), options.lines)?
    } else {
        vec![crate::audit::local_tail(
            &paths[0],
            options.agent.as_deref(),
            options.lines,
        )?]
    };
    match options.positional.as_slice() {
        [command] if command == "list" => crate::audit::pivot::list(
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
            let query = crate::audit::pivot::Query {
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
            let mut result = crate::audit::pivot::read(&paths, tails, explicit, &query)?;
            if let Some(path) = &options.capture {
                let capture = crate::audit::pivot::capture::read(path, &mut result, &query);
                result["capture"] = capture;
            }
            Ok(result)
        }
        _ => Err("usage: safeyolo logs --help".into()),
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
        "\nUse logs connection ID or logs request ID with the listed --instance ID --runtime ID, optional --agent NAME --sandbox-run RUN_ID, and the same --file/--lines selection. IDs above use JSON escaping; decode escapes when supplying an argument. Select --json for complete listing metadata. Pivots include complete original records and evidence with --json."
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
    let policy = match crate::policy::Policy::from_native_path(local) {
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
            "diagnostic_commands":crate::host_commands::diagnostic_commands(options.agent.as_deref())});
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
        return Err("usage: safeyolo helper --help".into());
    };
    if !crate::approvals::pending::valid_id(id) {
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
    let instance = std::fs::read_to_string(
        native_config::read(&host_platform::config_path())?
            .data_dir()
            .join("instance_id"),
    )?;
    let mut selected = options.agent.clone();
    if selected
        .as_ref()
        .is_some_and(|name| !agents.iter().any(|agent| agent["name"] == *name))
    {
        return Err("selected agent is not in this workflow".into());
    }
    let workflow = options.factory.as_deref().unwrap_or("instance agents");
    loop {
        println!(
            "\nInstance: {} | Workflow: {} | Agent: {}",
            safe(instance.trim()),
            safe(workflow),
            selected
                .as_deref()
                .map(safe)
                .unwrap_or_else(|| "select once".into())
        );
        if selected.is_none() {
            for agent in &agents {
                println!(
                    "{} ({})",
                    safe(text(&agent["name"])),
                    safe(text(&agent["agent_id"]))
                );
            }
        }
        println!(
            "select NAME | state | diagnose (policy/audit; no traffic probes) | diagnostics (agent runtime/control probes) | doctor (host/pipeline probes) | traffic [FILTER] | show ID | body ID SIDE | websocket ID | message ID NUMBER [--offset BYTES] | export ID FORMAT FILE | pending | approval ID | explain ID [--option ID] | ask ID | context ID | review | share ID HELPER | approve ID | reject ID | verify GRANT TARGET [HOME] | notices [HOME] | receipts | receipt ID | recover ID | logs | attach | back | quit"
        );
        print!("inspect> ");
        std::io::stdout().flush()?;
        let mut input = String::new();
        if crate::terminal_input::read_line(&mut input)? == 0 {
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
            println!("Returned to workflow {workflow}; selected agent retained.");
            continue;
        }
        if command == "select" {
            if agents.iter().any(|agent| agent["name"] == rest) {
                selected = Some(rest.into());
            } else {
                eprintln!("Agent is unavailable in this workflow.");
            }
            continue;
        }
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
                "state" => crate::host_commands::print(&state(root, name).await?),
                "diagnostics" => {
                    let current = crate::host_agents::list()?;
                    let agent = current.iter().find(|agent| agent.name == *name).ok_or("selected agent is no longer configured")?;
                    crate::host_commands::print(&crate::host_commands::diagnostics(agent).await?)
                }
                "doctor" => {
                    let code = Box::pin(crate::host_commands::run(host_platform::config_path(), &["doctor".into()])).await?;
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
    println!(
        "Returned to workflow {}; Agent: {}",
        safe(workflow),
        selected
            .as_deref()
            .map(safe)
            .unwrap_or_else(|| "none".into())
    );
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
    options.json |= crate::operator_output::json_requested();
    if args[0] != "logs"
        && (options.raw_log
            || ["event", "request-id", "severity"]
                .iter()
                .any(|key| options.scope.contains_key(*key)))
    {
        return Err("These event filters apply to logs.".into());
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
                return Err(
                    "use resources [stream NAME] [--offset NUMBER] [--deep] [--json]".into(),
                );
            }
        };
        let mut path = format!(
            "/admin/resources?deep={}&offset={}",
            options.deep || stream.is_some(),
            options.offset
        );
        if let Some(stream) = stream {
            path.push_str(&format!("&stream={}", encoded(&stream)));
        }
        let value = admin(root, &path, Method::GET, Value::Null).await?;
        if options.json {
            return print_json(&value);
        }
        resources::show(&value);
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
                return Err(
                    "use support grants or support preview|apply|revoke|report NAME --file PROPOSAL.json"
                        .into(),
                );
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
                _ => return Err("usage: safeyolo approvals --help".into()),
            }
        }
        _ => return Err("usage: safeyolo inspect --help".into()),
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
        if options.json || args[0] == "helper" {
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
        print_json(&value)
    } else if !options.json && value.get("why_stopped").is_some() {
        show_explanation(&value)
    } else if !options.json && value.get("acknowledgment").is_some() {
        println!(
            "{}: {}\nRevision / acknowledgment: {}\n{}\nBefore: {}\nAfter: {}",
            if args[0] == "support" {
                "Support grant"
            } else {
                "Delegation"
            },
            safe(text(&value["name"])),
            safe(text(&value["revision"])),
            safe(text(&value["effect"])),
            context_json(&value["before"])?,
            context_json(&value["after"])?
        );
        for warning in value["warnings"].as_array().into_iter().flatten() {
            println!("Acknowledge: {}", safe(text(warning)));
        }
        if let Some(summary) = value["impact_summary"].as_str() {
            println!("Authority impact: {}", safe(summary));
            for effect in value["authority"]["considered"]["added"]
                .as_array()
                .into_iter()
                .flatten()
                .take(8)
            {
                println!(
                    "Added or changed effect for {}:{}: {}",
                    safe(text(&effect["controller"]["instance_id"])),
                    safe(text(&effect["controller"]["agent_id"])),
                    safe(text(&effect["explanation"]))
                );
            }
            println!(
                "Report: {}. Use --json to inspect owner facts, deciding scopes, coverage and supporting paths.",
                safe(text(&value["authority"]["considered"]["report_id"]))
            );
        }
        if let Some(remaining) = value.get("independent_access") {
            println!(
                "Independent access that remains after revocation: {}",
                context_json(remaining)?
            );
        }
        if let Some(revocation) = value["revocation"].as_str() {
            println!("{}", safe(revocation));
        }
        Ok(())
    } else if !options.json && value.get("impact_summary").is_some() {
        println!(
            "{}\nReport: {}\nUse --json to inspect typed effects, paths, owner revisions and gaps.",
            safe(text(&value["impact_summary"])),
            safe(text(&value["authority"]["considered"]["report_id"]))
        );
        Ok(())
    } else if !options.json && (value.get("grants").is_some() || value.get("delegations").is_some())
    {
        let approvals = value.get("delegations").is_some();
        if let Some(owner) = value["instance_id"].as_str() {
            println!("Owning instance: {}", safe(owner));
        }
        let rows = value[if approvals { "delegations" } else { "grants" }]
            .as_array()
            .ok_or("authority list unavailable")?;
        if rows.is_empty() {
            println!(
                "No configured {}.",
                if approvals {
                    "approval delegations"
                } else {
                    "support grants"
                }
            );
        }
        for row in rows {
            println!(
                "{}: {}",
                safe(text(&row["name"])),
                if row["active"] == true {
                    "active"
                } else {
                    "inactive; inspect expiry, durable identities, peer trust and scope dependencies on this owner"
                }
            );
            configure::show_record(
                &row[if approvals { "delegation" } else { "grant" }],
                approvals,
            )?;
            if let Some(targets) = row.get("target_status") {
                println!("Current target bindings: {}", context_json(targets)?);
            }
            for (label, key) in [
                ("Authority status", "status"),
                ("Factory bindings", "factory_status"),
                ("Next action", "next_action"),
            ] {
                if let Some(value) = row.get(key) {
                    println!("{label}: {}", context_json(value)?);
                }
            }
        }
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
